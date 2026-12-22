package engine

import (
	"context"

	"kedgr/internal/observation"
)

// RemovedTaskReader is an engine that can list the tasks of a service after its deletion.
type RemovedTaskReader interface {
	RemovedServiceTasks(context.Context, string) ([]ServiceTask, error)
}

// TaskSource is the task list ObserveServiceTasks reads. Its zero value reads nothing, which is unknown.
type TaskSource struct {
	list func(context.Context, string) ([]ServiceTask, error)
}

// LiveService reads the tasks of a service that exists.
func LiveService(cl Cluster) TaskSource { return TaskSource{list: cl.ServiceTasks} }

// RemovedService reads the tasks left by a deleted service, which Docker's service filter can no longer find.
func RemovedService(reader RemovedTaskReader) TaskSource {
	return TaskSource{list: reader.RemovedServiceTasks}
}

// ObserveServiceTasks reports the tasks of exactly serviceID that may still run. Absence holds for the moment of the read:
// a live service can start another task afterwards. One row that proves neither makes the whole list unknown.
func ObserveServiceTasks(ctx context.Context, serviceID string, source TaskSource) observation.Observation[[]ServiceTask] {
	unknown := observation.Unknown[[]ServiceTask]("task inventory unavailable")
	if source.list == nil || serviceID == "" || ctx.Err() != nil {
		return unknown
	}
	tasks, err := source.list(ctx, serviceID)
	if err != nil || ctx.Err() != nil {
		return unknown
	}
	var active []ServiceTask
	for _, task := range tasks {
		if task.ServiceID != serviceID || task.ID == "" {
			return unknown
		}
		// Only the actual state counts: a task whose desired state is "shutdown" or "remove" can still run.
		switch task.State {
		case "new", "allocated", "pending", "assigned", "accepted", "preparing", "ready", "starting":
			active = append(active, task)
		// "orphaned" means the managers removed or lost the node, so the container may still run there. Swarm keeps the row
		// beside the healthy replacement for several deploys; unknown would hide the service's other tasks all that time.
		case "running", "orphaned":
			if task.NodeID == "" {
				return unknown
			}
			active = append(active, task)
		case "complete", "shutdown", "failed", "rejected":
			// Swarm shuts down a pending task that a newer spec replaced without ever assigning it, so it has no node and
			// never ran.
			neverAssigned := task.State == "shutdown" && task.ContainerID == ""
			if task.NodeID == "" && !neverAssigned {
				return unknown
			}
			// A manager also marks a running task rejected when its node stops meeting a constraint, before the container
			// stops, and the row never changes again. It is active, not unknown: unknown would hide a healthy service's
			// other tasks for as long as Swarm keeps the row.
			if task.State == "rejected" && task.ContainerID != "" {
				active = append(active, task)
			}
		default:
			// "remove" is a request, not an observed end; the container may still run.
			return unknown
		}
	}
	if len(active) == 0 {
		return observation.ProvenAbsent[[]ServiceTask]()
	}
	return observation.Seen(active)
}
