package api

import (
	"encoding/json"
	"fmt"
	"time"

	"kedgr/internal/manifest"
)

// ApplyRequest asks to apply the environment settings of a manifest without deploying an app.
type ApplyRequest struct {
	Manifest manifest.Manifest `json:"manifest"`
	Commit   string            `json:"commit"`
	// Modified marks a manifest from a checkout with local changes, so Commit does not hold what is applied. A protected
	// environment refuses it.
	Modified bool `json:"modified,omitempty"`
	DryRun   bool `json:"dry_run,omitempty"`
}

// ApplyResult lists what the apply changes, or with a dry run would change, in the environment's settings. It is empty when
// the settings are already what the manifest says.
type ApplyResult struct {
	Changes []string `json:"changes"`
}

type DeployPlan struct {
	App   string `json:"app"`
	Image string `json:"image"`
	// Tag is the tag the deploy asked for, shown in the plan and recorded with the release. Empty for a digest.
	Tag          string               `json:"tag,omitempty"`
	Roles        []string             `json:"roles"`
	Blockers     []string             `json:"blockers,omitempty"`
	SchemaRevert *SchemaRevertSummary `json:"schema_revert,omitempty"`
	// RollbackRelease is the release a rollback returns to. An approval compares it, so it refuses a rollback whose target
	// moved while it was held. A schema revert's plan names the release in SchemaRevert instead.
	RollbackRelease int64        `json:"rollback_release,omitempty"`
	Ingress         *IngressPlan `json:"ingress,omitempty"`
	Compose         *ComposePlan `json:"compose,omitempty"`
	Remove          *RemovePlan  `json:"remove,omitempty"`
	Destroy         *DestroyPlan `json:"destroy,omitempty"`
	Restore         *RestorePlan `json:"restore,omitempty"`
	// Command is what an exec would run, so the person who approves it sees the command and not only the app.
	Command []string `json:"command,omitempty"`
	// Exec says where an exec runs: the Swarm service of the role, or the Compose project and service. The container itself
	// is chosen when the command runs, so the plan stays the same between a hold and its approval.
	Exec *ExecPlan `json:"exec,omitempty"`
	// Changes lists what the next deploy will change on an adopted service, one line per difference.
	Changes []string `json:"changes,omitempty"`
	// Notes explains why a role will stop before its replacement starts, why its hostnames will stay unpublished or what a
	// scale waits for.
	Notes []string `json:"notes,omitempty"`
	// Diff says what a deploy or rollback of the app changes compared with the release the app runs now. A plan of either has it;
	// an adoption has Changes instead.
	Diff *Diff `json:"diff,omitempty"`
	// DiffBase identifies the applied release used for Diff. Zero means a first deploy.
	DiffBase *int64 `json:"-"`
}
type ExecPlan struct {
	// Target is the Swarm service of the role for an image app, and the Compose project and service, such as shop-db/postgres,
	// for a Compose app.
	Target string `json:"target"`
}
type SchemaRevertSummary struct {
	SourceOperation string `json:"source_operation"`
	SourceImage     string `json:"source_image"`
	From            string `json:"from,omitempty"`
	Target          string `json:"target"`
	RollbackRelease int64  `json:"rollback_release,omitempty"`
}

// ComposeService is one planned change to a Compose service: create, recreate, keep or remove.
type ComposeService struct {
	Name   string `json:"name"`
	Action string `json:"action"`
}

// ComposeVolume is one planned change to a named volume: create or keep.
type ComposeVolume struct {
	Name   string `json:"name"`
	Action string `json:"action"`
}

// ComposePlan is what a Compose deploy would change. Blockers stop a deploy before anything changes.
type ComposePlan struct {
	Project  string           `json:"project"`
	Services []ComposeService `json:"services"`
	Volumes  []ComposeVolume  `json:"volumes"`
	Blockers []string         `json:"blockers,omitempty"`
}

// IngressChange is what the route and the DNS record of one hostname would do.
type IngressChange struct {
	Hostname string `json:"hostname"`
	App      string `json:"app,omitempty"`
	Role     string `json:"role,omitempty"`
	Route    string `json:"route"`              // add, change, remove, release, adopt, keep; release leaves an adopted rule in the tunnel
	DNS      string `json:"dns,omitempty"`      // add, change, remove, release, adopt, keep; release keeps an adopted record; empty when DNS is not managed
	Target   string `json:"target,omitempty"`   // desired service
	Previous string `json:"previous,omitempty"` // previous service when Route is change/remove
	Access   string `json:"access,omitempty"`   // the hostname's protection decision, including takeover, removal and release
}

// IngressPlan is what an ingress apply would change. Building it writes nothing.
type IngressPlan struct {
	Tunnel             string          `json:"tunnel"`
	TunnelID           string          `json:"tunnel_id,omitempty"`
	CreateTunnel       bool            `json:"create_tunnel,omitempty"`
	DNS                bool            `json:"dns"`
	Connector          *DeployPlan     `json:"connector,omitempty"`
	ConnectorUnchanged bool            `json:"connector_unchanged,omitempty"`
	RemoveConnector    bool            `json:"remove_connector,omitempty"`
	Changes            []IngressChange `json:"changes"`
	Conflicts          []string        `json:"conflicts,omitempty"`
	// Notes are things the run leaves alone on purpose. They do not stop it.
	Notes []string `json:"notes,omitempty"`
	// AccountID is the Cloudflare account an ingress apply or removal acts on, and AccountSource says where it came from:
	// manifest, credential or applied_ingress. The plan of a deploy carries neither.
	AccountID     string `json:"account_id,omitempty"`
	AccountSource string `json:"account_source,omitempty"`
	// AccessDigest fingerprints what the Access decisions rest on but do not show: the desired and live members of each
	// policy, and the IDs of the applications the run updates, takes over or revokes. It is "sha256:" and the hex SHA-256
	// of their canonical JSON, so an approval refuses a plan whose live members or targets changed. It holds no member or ID.
	AccessDigest string `json:"access_digest,omitempty"`
}

// RemovePlan is what removing an app deletes and what it leaves in place. Building it changes nothing.
type RemovePlan struct {
	App         string          `json:"app"`
	Kind        string          `json:"kind,omitempty"`         // image | compose; empty when the app is already removed
	Services    []string        `json:"services,omitempty"`     // Swarm services to delete, or the Compose services that run
	Project     string          `json:"project,omitempty"`      // Compose project to bring down
	Volumes     []string        `json:"volumes,omitempty"`      // volumes to delete; only with --volumes
	KeptVolumes []string        `json:"kept_volumes,omitempty"` // named volumes left in place
	Ingress     []IngressChange `json:"ingress,omitempty"`      // route and record removals, and releases of adopted ones
	Blockers    []string        `json:"blockers,omitempty"`
	// Notes are the removal's ingress notes: Access objects Kedgr deletes, releases or forgets without a route change of
	// their own, such as the policies the app's applications leave unused.
	Notes []string `json:"notes,omitempty"`
	// AccessDigest fingerprints what the removal's Access decisions rest on, as IngressPlan's does, so an approval refuses a
	// removal whose live Access objects changed.
	AccessDigest string `json:"access_digest,omitempty"`
}

// TunnelPlan is what a destroy does with the Cloudflare tunnel. Delete is true only when every condition holds; otherwise
// Reasons says which do not.
type TunnelPlan struct {
	Name    string   `json:"name,omitempty"`
	ID      string   `json:"id,omitempty"`
	Delete  bool     `json:"delete"`
	Reasons []string `json:"reasons,omitempty"`
}

// DestroyPlan is what destroying an environment removes and what it leaves. Building it changes nothing. The volumes each
// app would delete or keep are in the app's own plan.
type DestroyPlan struct {
	Apps            []RemovePlan    `json:"apps,omitempty"`
	Ingress         []IngressChange `json:"ingress,omitempty"` // routes and records no app's removal covers
	RemoveConnector bool            `json:"remove_connector,omitempty"`
	Helpers         []string        `json:"helpers,omitempty"`  // helper containers to remove
	OneOffs         []string        `json:"one_offs,omitempty"` // finished hook and migration containers to remove
	Images          []string        `json:"images,omitempty"`   // acquired images that nothing will use
	Tunnel          *TunnelPlan     `json:"tunnel,omitempty"`
	Blockers        []string        `json:"blockers,omitempty"`
	// Notes are the ingress notes of the cleanup no app's removal covers, such as the policies it deletes once the last
	// application goes.
	Notes []string `json:"notes,omitempty"`
	// AccessDigest fingerprints what that cleanup's Access decisions rest on, as IngressPlan's does.
	AccessDigest string `json:"access_digest,omitempty"`
}

// RestorePlan is what restoring a backup would do: which backup it is and the new volume it fills, or the command it feeds and
// where that runs. Building it changes nothing.
type RestorePlan struct {
	Key    string `json:"key"`
	Backup string `json:"backup"`
	App    string `json:"app"`
	// Volume is the volume a volume backup holds, and Into the new volume it fills. A command backup has neither.
	Volume string `json:"volume,omitempty"`
	Into   string `json:"into,omitempty"`
	// Target says where the command of a restore into a command runs, such as "db service postgres", and Command is the command.
	Target   string    `json:"target,omitempty"`
	Command  []string  `json:"command,omitempty"`
	Size     int64     `json:"size"`
	SHA256   string    `json:"sha256"`
	Finished time.Time `json:"finished"`
}

// Diff compares an app's proposed release with its applied release. It uses manifest settings, image references and Compose
// service decisions. Secret variables identify their sources by name.
type Diff struct {
	// New is true for the first deploy of an app: there is no release to compare with.
	New bool `json:"new,omitempty"`
	// Same reports whether the compact comparison found any changes.
	Same bool `json:"same,omitempty"`
	// Changes lists the differences in a fixed order, so two diffs of the same pair are equal.
	Changes []DiffChange `json:"changes,omitempty"`
	// Fields holds the structured comparison separately from the compact JSON.
	Fields []DiffField `json:"-"`
}

// DiffField is a setting change or planner note at an app-relative path.
type DiffField struct {
	Path   []string `json:"path"`
	Before *string  `json:"before,omitempty"`
	After  *string  `json:"after,omitempty"`
	Note   string   `json:"note,omitempty"`
}

// MaxDiffFieldPathDepth is the depth of a role's logging option, the longest field path.
const MaxDiffFieldPathDepth = 5

// DiffChange is one difference. Area is "image", "app", "roles", "deploy", "env", "hooks", "migrations", "ingress", "jobs",
// "backups", "probes", "compose" or the name of a role; Change says what differs, such as "replicas 2 -> 3".
type DiffChange struct {
	Area   string `json:"area"`
	Change string `json:"change"`
}

// WithCompose adds the services that the Compose plan creates, recreates or removes. A service it keeps is not a difference. The
// diff of a new app stays as it is: the plan lists every service it creates.
func (d Diff) WithCompose(plan ComposePlan) Diff {
	if d.New {
		return d
	}
	verbs := map[string]string{"create": "create", "recreate": "recreate", "remove": "remove"}
	for _, s := range plan.Services {
		if verb, ok := verbs[s.Action]; ok {
			note := verb + " " + s.Name
			d.Changes = append(d.Changes, DiffChange{Area: "compose", Change: note})
			d.Fields = append(d.Fields, DiffField{Path: []string{"compose", s.Name}, Note: note})
		}
	}
	d.Same = len(d.Changes) == 0
	return d
}

// Lines is the diff as text, one line per change with the areas in a column, as `kedgr deploy --dry-run` prints it.
func (d Diff) Lines() []string {
	switch {
	case d.New:
		return []string{newAppLine}
	case len(d.Changes) == 0:
		return []string{noChangeLine}
	}
	width := minAreaWidth
	for _, c := range d.Changes {
		width = max(width, len([]rune(c.Area)))
	}
	out := make([]string, len(d.Changes))
	for i, c := range d.Changes {
		out[i] = fmt.Sprintf("%-*s %s", width, c.Area, c.Change)
	}
	return out
}

const (
	noChangeLine = "no changes: the same release would be recorded"
	newAppLine   = "new app"
	minAreaWidth = 8
)

type DeployFieldPreview struct {
	DeployPlan
	ReleaseDiff ReleaseDiff `json:"release_diff"`
}

type ReleaseDiff struct {
	Base   int64       `json:"base"`
	Fields []DiffField `json:"fields"`
}

type RestoreRequest struct {
	App       string   `json:"app,omitempty"`
	Command   []string `json:"command,omitempty"`
	DryRun    bool     `json:"dry_run"`
	Into      string   `json:"into,omitempty"`
	Key       string   `json:"key"`
	RequestID string   `json:"request_id"`
	Role      *string  `json:"role,omitempty"`
	Service   *string  `json:"service,omitempty"`
	Timeout   *string  `json:"timeout,omitempty"`
}

// LegacyPlan describes fields older plan renderers may encounter in opaque approvals.
type LegacyPlan struct {
	Version string `json:"version"`
}

// AccessLines are the lines a person reads next to a plan's diff about Access protection: each hostname's decision in
// change order under "access", then each ingress note in plan order under "ingress", laid out like the diff's lines. A
// removal has the same lines, and a destroy has those of each app's removal and then those of its own cleanup. A held
// request whose release does not change, such as an ingress apply, a live protection change or a removal, warns through
// them. A plan without ingress or removal, or one that is not a JSON object, has none. The digest is never one of them.
func AccessLines(plan []byte) []string {
	var p struct {
		Ingress *IngressPlan `json:"ingress"`
		Remove  *RemovePlan  `json:"remove"`
		Destroy *DestroyPlan `json:"destroy"`
	}
	if json.Unmarshal(plan, &p) != nil {
		return nil
	}
	var out []string
	add := func(changes []IngressChange, notes []string) {
		for _, c := range changes {
			if c.Access != "" {
				out = append(out, fmt.Sprintf("%-*s %s", minAreaWidth, "access", c.Access))
			}
		}
		for _, n := range notes {
			out = append(out, fmt.Sprintf("%-*s %s", minAreaWidth, "ingress", n))
		}
	}
	if p.Ingress != nil {
		add(p.Ingress.Changes, p.Ingress.Notes)
	}
	if p.Remove != nil {
		add(p.Remove.Ingress, p.Remove.Notes)
	}
	if p.Destroy != nil {
		for _, a := range p.Destroy.Apps {
			add(a.Ingress, a.Notes)
		}
		add(p.Destroy.Ingress, p.Destroy.Notes)
	}
	return out
}
