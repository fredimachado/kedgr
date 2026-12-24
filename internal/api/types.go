package api

import (
	"fmt"
	"strconv"
	"time"
)

// MaxDeployDiffResponse limits the complete opt-in deploy field preview.
const MaxDeployDiffResponse = 64 << 20

type AppRef struct {
	Kind string `json:"kind"`
	Name string `json:"name"`
}

// Complete reports whether the reference identifies an inventory row.
func (r AppRef) Complete() bool { return r.Kind != "" && r.Name != "" }

type App struct {
	Managed    *bool       `json:"managed,omitempty"`
	AppKey     string      `json:"app_key,omitempty"`
	DockerName string      `json:"docker_name,omitempty"`
	Ref        AppRef      `json:"ref"`
	Roles      []Role      `json:"roles"`
	Jobs       []JobStatus `json:"jobs,omitempty"`
	// ServiceID identifies the Swarm service in the Docker inventory snapshot.
	ServiceID string `json:"-"`
	// Backups are the backups of the manifest that belong to the app, with their ages.
	Backups []BackupStatus `json:"backups,omitempty"`
	// Drift lists, one line each, what runs differently from the applied release, such as "api/web: replicas 3, release says 2".
	// Scaled lists the roles that kedgr scale set to another count, which is not drift.
	Drift  []string `json:"drift,omitempty"`
	Scaled []string `json:"scaled,omitempty"`
}

// DisplayName is the operator-facing app label; Ref remains the command target.
func (a App) DisplayName() string {
	if a.AppKey != "" {
		return a.AppKey
	}
	return a.Ref.Name
}

// DisplayDockerName identifies the Docker workload when its name is known.
func (a App) DisplayDockerName() string {
	if a.DockerName != "" {
		return a.DockerName
	}
	if a.Ref.Kind == "image" && a.Managed != nil && len(a.Roles) > 1 {
		return fmt.Sprintf("%d services", len(a.Roles))
	}
	if a.Ref.Kind == "swarm" || a.Ref.Kind == "compose" {
		return a.Ref.Name
	}
	return "-"
}

// InventoryRows preserves response order and falls back to all rows for older agents.
func InventoryRows(apps []App, all bool) (indices []int, showingAll bool) {
	showingAll = all
	for _, app := range apps {
		if app.Managed == nil {
			showingAll = true
			break
		}
	}
	indices = make([]int, 0, len(apps))
	for i, app := range apps {
		if showingAll || *app.Managed {
			indices = append(indices, i)
		}
	}
	return indices, showingAll
}

type Role struct {
	DockerName string    `json:"docker_name,omitempty"`
	Name       string    `json:"name"`
	Desired    *uint64   `json:"desired,omitempty"`
	Running    int       `json:"running"`
	Replicas   []Replica `json:"replicas"`
	// EveryServer says the service runs in Swarm global mode: one task on each matching server, so Desired is the
	// number of tasks Swarm currently wants and not a replica count.
	EveryServer bool `json:"every_server,omitempty"`
	// PerServer is how many Swarm services run the role on each matching server, when more than one.
	PerServer int `json:"per_server,omitempty"`
}
type Replica struct {
	ContainerID  string `json:"container_id,omitempty"`
	TaskID       string `json:"task_id,omitempty"`
	Image        string `json:"image"`
	State        string `json:"state"`
	Health       string `json:"health"`
	RestartCount *int   `json:"restart_count,omitempty"`
	OOMKilled    *bool  `json:"oom_killed,omitempty"`
	// ExitCode is the exit code of an exited Compose container, read from its status. Nil for a running replica, or when the
	// status does not say.
	ExitCode *int `json:"exit_code,omitempty"`
	// Server names the server that runs the replica. It is empty while Swarm has not placed the task on a node, or when the
	// task's node has left the cluster.
	Server string `json:"server,omitempty"`
	// StartedAt is when the replica's container began its current run, as Docker reports it. Nil when no container was
	// inspected, when the container is not running, and from an agent that does not report it.
	StartedAt *time.Time `json:"started_at,omitempty"`
	// TaskRestarts counts the earlier Swarm tasks of this replica's slot, among those Swarm still lists, that ended by
	// themselves since the last deploy or restart. Nil for a Compose replica and from an agent that does not report it.
	TaskRestarts *TaskRestarts `json:"task_restarts,omitempty"`
}

// TaskRestarts is how many earlier tasks of one Swarm slot ended by themselves.
type TaskRestarts struct {
	Count   int  `json:"count"`
	AtLeast bool `json:"at_least,omitempty"` // Swarm keeps no more tasks, so there may have been more
}

// String is the count as it is shown: "3", or "4+" when there may have been more.
func (t TaskRestarts) String() string {
	if t.AtLeast {
		return strconv.Itoa(t.Count) + "+"
	}
	return strconv.Itoa(t.Count)
}

// FinishedOneShot reports whether r is a Compose container that exited with code 0: a one-shot that finished. Neither a
// deploy nor the down check wants it running.
func (r Replica) FinishedOneShot() bool {
	return r.State == "exited" && r.ExitCode != nil && *r.ExitCode == 0
}

type DoctorReport struct {
	Checks []Check `json:"checks"`
	KeyID  string  `json:"key_id,omitempty"`
}

type Check struct {
	Name     string `json:"name"`
	OK       bool   `json:"ok"`
	Critical bool   `json:"critical"`
	Detail   string `json:"detail"`
}
