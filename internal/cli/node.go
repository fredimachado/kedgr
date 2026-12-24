package cli

import (
	"context"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net"
	"path/filepath"
	"runtime"
	"strings"
	"time"

	"kedgr/internal/agentclient"
	"kedgr/internal/engine"
	"kedgr/internal/metrics"
	"kedgr/internal/node"
	"kedgr/internal/nodeproto"
	"kedgr/internal/trivy"
	"kedgr/internal/trivyscan"
	"kedgr/internal/version"
)

const nodeUsage = "usage: kedgr node --config PATH"

// nodeArgs checks the whole kedgr node line: help flags, and at most one --config PATH, which is required without help.
// -- ends the arguments wherever it stands, so it is never the path and never allowed; a repeated --config would drop one
// of the paths the operator typed. A help flag never excuses the rest of the line. refusal is "" for a line that can run.
func nodeArgs(args []string) (config string, help bool, refusal string) {
	for i := 0; i < len(args); i++ {
		switch {
		case isHelpFlag(args[i]):
			help = true
		case args[i] == "--config" && config == "" && i+1 < len(args) && args[i+1] != "" && args[i+1] != "--":
			i++
			config = args[i]
			if refusal := agentclient.FlagValueRefusal("--config", config, func(word string) bool { return word == "--config" }); refusal != "" {
				return "", false, refusal
			}
		default:
			return "", false, nodeUsage
		}
	}
	if !help && config == "" {
		return "", false, nodeUsage
	}
	return config, help, ""
}

// runNode is kedgr node --config PATH: it serves this server's Docker to the control agent, filtered by the node
// protocol's allowlist, on the address node.json names. It checks its arguments before it reads any file.
func runNode(args []string, out, errout io.Writer) (code int) {
	config, help, refusal := nodeArgs(args)
	if refusal != "" {
		return refuseUsage(errout, refusal, nodeUsage, false)
	}
	if help {
		// The synopsis is the usage line's: --config is required, not one of optional [flags].
		printCommandHelp(out, "node", strings.TrimPrefix(nodeUsage, "usage: kedgr "), []string{"--config"}, func(string) bool { return true })
		return 0
	}
	if runtime.GOOS != "linux" {
		fmt.Fprintln(errout, "node requires Linux")
		return 1
	}
	allow, err := nodeproto.NewAllowlist(nodeproto.Routes)
	if err != nil {
		// TestShippedAllowlistIsValid keeps this unreachable in a release.
		fmt.Fprintln(errout, "node: invalid route table")
		return 1
	}
	f, err := node.LoadFile(config)
	if err != nil {
		fmt.Fprintln(errout, err)
		return 1
	}
	return serveNode(f, allow, nodeproto.ComposeRoot, slog.New(slog.NewTextHandler(errout, nil)))
}

func nodeTrivyDir(composeRoot string) string {
	return filepath.Join(filepath.Dir(filepath.Clean(composeRoot)), "trivy")
}

// serveNode serves f's node with composeRoot as its Compose root. It binds the listener first: a second node started
// with the same address stops there, before it recovers a Compose root the serving node is working in (4d review r3
// F16). The handler recovers the root next; a root it cannot recover closes the listener and stops the node, which
// never serves with ownership recovery did not settle. It serves only after both.
func serveNode(f node.File, allow nodeproto.Allowlist, composeRoot string, logger *slog.Logger) (code int) {
	socket := f.DockerSocket
	docker := func(ctx context.Context) (net.Conn, error) {
		var dialer net.Dialer
		return dialer.DialContext(ctx, "unix", socket)
	}
	ln, err := net.Listen("tcp", f.Listen)
	if err != nil {
		logger.Error(listenFailure(f.Listen, err))
		return 1
	}
	defer ln.Close() //nolint:errcheck // Serve's result, or the recovery's, determines the exit code.
	ctx, cancel := commandContext()
	defer finishInterrupt(ctx, cancel, &code)
	return serveNodeOn(ctx, ln, f, allow, composeRoot, docker, nil, nil, logger)
}

func serveNodeOn(ctx context.Context, ln net.Listener, f node.File, allow nodeproto.Allowlist, composeRoot string, docker node.DialFunc, localHost engine.Host, scanner trivyscan.Scanner, logger *slog.Logger) int {
	var (
		scans    node.TrivyReader
		exchange *node.TrivyExchange
		worker   *trivyscan.Worker
		host     engine.Host
	)
	if f.Trivy != nil {
		if f.Server == "" {
			logger.Error("node Trivy scanner requires server name")
			return 1
		}
		if localHost != nil {
			host = localHost
		} else {
			localEng := engine.New(f.DockerSocket, f.Server, nil)
			var hostErr error
			host, hostErr = localEng.Hosts().Host(context.Background(), f.Server)
			if hostErr != nil {
				logger.Error("node cannot initialize local Docker client")
				return 1
			}
		}
		trivyDir := nodeTrivyDir(composeRoot)
		owners := &node.TrivyOwnership{}
		committed := node.ComposeCommitted(composeRoot)
		if scanner == nil {
			scanner = trivy.Runner{Socket: f.DockerSocket, Dir: trivyDir}
		}
		worker = &trivyscan.Worker{
			Config:   *f.Trivy,
			Server:   f.Server,
			Location: time.Local,
			Inventory: trivyscan.Inventory{
				Docker:    host,
				Ownership: owners.Get,
				Committed: committed,
			},
			Scanner: scanner,
			Dir:     trivyDir,
		}
		exchange = &node.TrivyExchange{
			Server:    f.Server,
			Owners:    owners,
			Report:    worker.Snapshot,
			Docker:    host,
			Committed: committed,
		}
		scans = exchange
	}

	handler, err := node.Handler(f, allow, docker, metrics.NewHostReader(), engine.Compose{Command: f.ComposeCommand}, composeRoot, scans)
	if err != nil {
		logger.Error("node cannot recover its Compose root")
		return 1
	}
	if worker != nil {
		idCtx, cancelID := context.WithTimeout(ctx, 5*time.Second)
		nodeID, idErr := host.NodeID(idCtx)
		cancelID()
		if idErr != nil || nodeID == "" {
			logger.Error("node cannot read local Swarm node ID")
			return 1
		}
		worker.NodeID = nodeID
		exchange.NodeID = nodeID
		if err := worker.Load(trivy.Now()); err != nil {
			logger.Error("node cannot initialize Trivy scanner")
			return 1
		}
		workerCtx, stopWorker := context.WithCancel(ctx)
		workerDone := make(chan struct{})
		go func() {
			defer close(workerDone)
			worker.Run(workerCtx)
		}()
		defer func() {
			stopWorker()
			<-workerDone
		}()
	}
	logger.Info(fmt.Sprintf("kedgr node %s listening on %s", version.String(), f.Listen))
	switch err := node.Serve(ctx, ln, handler, logger); {
	case errors.Is(err, node.ErrUncleanShutdown):
		logger.Error("node stopped with requests still running")
		return 1
	case err != nil:
		logger.Error(err.Error())
		return 1
	}
	return 0
}
