package api

import (
	"strconv"
	"strings"
	"time"
)

// The words of Replica.HealthLabel.
const (
	HealthNone      = "none"
	HealthHealthy   = "healthy"
	HealthStarting  = "starting"
	HealthUnhealthy = "unhealthy"
)

// HealthLabel is the health of one replica, from its health check and, when that gives no result, from its state.
func (r Replica) HealthLabel() string {
	switch r.Health {
	case HealthHealthy:
		return HealthHealthy
	case HealthStarting:
		return HealthStarting
	case HealthUnhealthy:
		return HealthUnhealthy
	}
	switch r.State {
	case "running", "":
		return HealthNone
	case "starting", "preparing", "assigned", "accepted", "pending", "new", "allocated", "ready", "created", "restarting":
		return HealthStarting
	}
	return HealthUnhealthy
}

// Uptime is how long the replica's container has run at now. ok is false when the agent reported no start. A start
// after now, from clock skew between this machine and the server, is an uptime of zero.
func (r Replica) Uptime(now time.Time) (d time.Duration, ok bool) {
	if r.StartedAt == nil {
		return 0, false
	}
	return max(now.Sub(*r.StartedAt), 0), true
}

// ContainerCells are the uptime, health and restarts shown beside a container's metrics.
type ContainerCells struct {
	Uptime    string // HumanAge of the uptime, or "-"
	Health    string // "healthy", "starting", "unhealthy", "no check" or "-"
	Restarts  string // Docker's restart count, the TaskRestarts of a Swarm replica, or "-"
	Restarted bool   // the count is above 0
}

// NoContainerCells is what a container shows when it is no replica of an app this environment manages: "-" in all
// three.
func NoContainerCells() ContainerCells {
	return ContainerCells{Uptime: "-", Health: "-", Restarts: "-"}
}

// ContainerReplica is a replica with the app and role it belongs to.
type ContainerReplica struct {
	App  string // App.Ref.Name
	Role string
	// Unmanaged is true when the inventory marks the app managed:false. An app without ownership metadata, from an
	// older agent, is not unmanaged.
	Unmanaged bool
	Replica   Replica
}

// Cells are the replica's uptime, health and restarts at now. A replica of an unmanaged app has NoContainerCells.
func (c ContainerReplica) Cells(now time.Time) ContainerCells {
	if c.Unmanaged {
		return NoContainerCells()
	}
	cells := NoContainerCells()
	if d, ok := c.Replica.Uptime(now); ok {
		cells.Uptime = HumanAge(d)
	}
	switch label := c.Replica.HealthLabel(); {
	case label != HealthNone:
		cells.Health = label
	case c.Replica.Health == HealthNone:
		cells.Health = "no check"
	}
	// A Swarm replica's container is new after each failure, so Docker's count of it stays 0.
	switch swarm := c.Replica.TaskID != ""; {
	case swarm && c.Replica.TaskRestarts != nil:
		cells.Restarts = c.Replica.TaskRestarts.String()
		cells.Restarted = c.Replica.TaskRestarts.Count > 0
	case !swarm && c.Replica.RestartCount != nil:
		cells.Restarts = strconv.Itoa(*c.Replica.RestartCount)
		cells.Restarted = *c.Replica.RestartCount > 0
	}
	return cells
}

// ReplicaIndex finds the replica that runs in a container.
type ReplicaIndex struct{ replicas []ContainerReplica }

// IndexReplicas lists every replica of apps that has a container, in the apps' order.
func IndexReplicas(apps []App) ReplicaIndex {
	var out []ContainerReplica
	for _, app := range apps {
		unmanaged := app.Managed != nil && !*app.Managed
		for _, role := range app.Roles {
			for _, rep := range role.Replicas {
				if rep.ContainerID == "" {
					continue
				}
				out = append(out, ContainerReplica{
					App:       app.Ref.Name,
					Role:      role.Name,
					Unmanaged: unmanaged,
					Replica:   rep,
				})
			}
		}
	}
	return ReplicaIndex{replicas: out}
}

// Container is the replica that runs in the container id. An id matches a replica when one is a prefix of the other.
// The first match wins. An empty id matches nothing.
func (x ReplicaIndex) Container(id string) (ContainerReplica, bool) {
	if id == "" {
		return ContainerReplica{}, false
	}
	for _, c := range x.replicas {
		if strings.HasPrefix(id, c.Replica.ContainerID) || strings.HasPrefix(c.Replica.ContainerID, id) {
			return c, true
		}
	}
	return ContainerReplica{}, false
}
