package deploy

import (
	"context"
	"errors"

	"kedgr/internal/engine"
	"kedgr/internal/manifest"
	"kedgr/internal/nodeproto"
	"kedgr/internal/reason"
)

// composeHost runs Compose commands on one server (4d). A registered server's engine.Host is one: it ships the run's
// files to the server's kedgr node, which runs Compose there.
type composeHost interface {
	RunCompose(ctx context.Context, r engine.ComposeRun) (stdout, stderr []byte, err error)
}

// composeSite is where an app's Compose commands run: the server's composeHost, and the directories a run there resolves
// relative paths in. A run's Dir is always the agent's own directory, whose files a remote Host ships.
type composeSite struct {
	composeHost
	// host is the server's Docker host, which every Docker read of the app's project uses: its containers, volumes and
	// images are that daemon's. It is nil when the agent's server has none.
	host   Host
	remote bool
	server string
	// stage and dir are, on a registered server, the node's ComposeStageDir and ComposeDir of the project: config and hash
	// resolve relative paths against stage, up against dir. On the agent's server stage is "", for each plan stages in a
	// directory of its own, and dir is c.composeDir.
	stage, dir string
	// root is the Compose root of the server, which holds dir and stage: a bind inside it is replaced by the next deploy.
	root string
}

// agentCompose is the agent's own Host for Compose: the controller's Compose, which the agent also gives its engine's
// in-process Host (engine.Hosts.UseCompose), run in the agent's directories as Kedgr always ran it.
type agentCompose struct{ ComposeRunner }

func (a agentCompose) RunCompose(ctx context.Context, r engine.ComposeRun) ([]byte, []byte, error) {
	if a.ComposeRunner == nil {
		return nil, nil, errComposeUnavailable
	}
	return a.Run(ctx, r)
}

// composeOn is where every Compose command of app in m runs: appHost's server (4d, S35-10). An app placed anywhere, or
// on the agent's server, runs on the agent's server; one on another server runs through that server's Host. A failed
// lookup is returned as it is, with its 4b text; a Host that cannot run Compose is errComposeUnavailable.
func (c *Controller) composeOn(ctx context.Context, m manifest.Manifest, app string) (composeSite, error) {
	site, err := c.dockerSite(ctx, m, app)
	if err != nil || !site.remote {
		return site, err
	}
	h, ok := site.host.(composeHost)
	if !ok {
		return composeSite{}, errComposeUnavailable
	}
	site.composeHost = h
	return site, nil
}

// dockerSite is composeOn's site for the Docker reads of app's project alone, such as an exec's, which runs no Compose
// command: a server whose node is one protocol behind still serves Docker, so it is not refused. On a registered server
// the site has no composeHost; only composeOn's runs Compose.
func (c *Controller) dockerSite(ctx context.Context, m manifest.Manifest, app string) (composeSite, error) {
	project := m.ComposeProject(c.Environment, app)
	agent := c.agentSite(project)
	switch m.RoleWhere(app, "").(type) {
	case manifest.OnServer, manifest.OnLabels:
	default:
		return agent, nil
	}
	found, server, err := c.appHost(ctx, m, app)
	if err != nil {
		return composeSite{}, err
	}
	if server == c.hosts().AgentServer() {
		agent.server = server
		return agent, nil
	}
	return composeSite{host: found, remote: true, server: server, stage: nodeproto.ComposeStageDir(project), dir: nodeproto.ComposeDir(project), root: nodeproto.ComposeRoot}, nil
}

// agentSite is the agent's server as a project's site.
func (c *Controller) agentSite(project string) composeSite {
	return composeSite{composeHost: agentCompose{c.Compose}, host: c.agentHostOr(), dir: c.composeDir(project), root: c.composeRoot()}
}

// composeSiteOnHost builds a composeSite for project on a known server and Host (used by retained-volume cleanup).
func (c *Controller) composeSiteOnHost(project, server string, host Host, remote bool) (composeSite, error) {
	if !remote {
		site := c.agentSite(project)
		site.server = server
		if host != nil {
			site.host = host
		}
		return site, nil
	}
	ch, ok := host.(composeHost)
	if !ok {
		return composeSite{}, errComposeUnavailable
	}
	return composeSite{composeHost: ch, host: host, remote: true, server: server, stage: nodeproto.ComposeStageDir(project), dir: nodeproto.ComposeDir(project), root: nodeproto.ComposeRoot}, nil
}

// fault is the refusal of err, a failed call on the site: on a registered server, a call that got no answer leaves the
// server unreachable, with its ServerError text; anything else is nil, for the caller's own failure. A call on another
// server never falls back to the agent's.
func (s composeSite) fault(err error) error {
	var classified siteFault
	switch {
	case errors.As(err, &classified):
		return classified
	case s.remote && errors.Is(err, engine.ErrTransport):
		return siteFault{serverRefusal(&engine.ServerError{Server: s.server, Fault: engine.ServerUnreachable})}
	}
	return nil
}

// siteFault is a registered server's transport fault as fault classifies it: the server's refusal, which a caller
// carries out as it is (errors.As finds its Refusal), and which fault passes through when it meets it again, however many
// helpers it crossed. Every Compose command and Docker read of a site goes through fault or failure, so a fault on the
// app's server is classified in that one place and never turns into another step's fixed text (4d review F8).
type siteFault struct{ error }

func (f siteFault) Unwrap() error { return f.error }

// failure is s.fault(err), or fallback when err is no fault of the server.
func (s composeSite) failure(err, fallback error) error {
	if f := s.fault(err); f != nil {
		return f
	}
	return fallback
}

// replaceFailure is failure for an up or install, whose stderr says when a node refused to replace the project's directory.
func (s composeSite) replaceFailure(err error, stderr []byte, fallback error) error {
	var exit *engine.ComposeExitError
	if s.remote && errors.As(err, &exit) && exit.Code == 1 {
		switch string(stderr) {
		case nodeproto.ComposeForeignFiles:
			return reason.ComposeForeignFiles(s.dir)
		case nodeproto.ComposeDirUnread:
			return errComposeFiles
		}
	}
	return s.failure(err, fallback)
}
