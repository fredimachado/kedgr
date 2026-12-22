package deploy

import (
	"context"
	"encoding/json"
	"fmt"
	"testing"

	"kedgr/internal/engine"
)

// replicaObservation supplies an explicit replicated spec to task/health-only fixtures.
// Optional health routing and event delivery retain the fixture's original behavior.
type replicaObservation struct {
	healthReader
	live engine.ServiceSnapshot
}

func replicaSpec(id, generation string, count int) json.RawMessage {
	return json.RawMessage(fmt.Sprintf(`{"Name":%q,"Mode":{"Replicated":{"Replicas":%d}},"TaskTemplate":{"ContainerSpec":{"Labels":{"kedgr.operation":%q}}}}`, id, count, generation))
}
func replicaGoal(t *testing.T, id, generation string, count int) serviceGoal {
	t.Helper()
	goal, err := observedGoal(taskMatch{serviceID: id, generation: generation}, replicaSpec(id, generation, count))
	if err != nil {
		t.Fatal(err)
	}
	return goal
}
func pinnedReplicaGoal(t *testing.T, id, image string, count int) serviceGoal {
	t.Helper()
	goal, err := observedGoal(predecessorImage{id: id, image: image}, replicaSpec(id, "", count))
	if err != nil {
		t.Fatal(err)
	}
	return goal
}
func replicaReader(e healthReader, id, generation string, count int) replicaObservation {
	return replicaObservation{e, engine.ServiceSnapshot{ID: id, Spec: replicaSpec(id, generation, count)}}
}
func (r replicaObservation) InspectService(context.Context, string) (engine.ServiceSnapshot, error) {
	return r.live, nil
}
func (r replicaObservation) Watch(match func(engine.Event) bool) (<-chan engine.Event, func()) {
	if src, ok := r.healthReader.(eventSource); ok {
		return src.Watch(match)
	}
	return nil, func() {}
}
func (r replicaObservation) EventsLive() bool {
	if src, ok := r.healthReader.(eventSource); ok {
		return src.EventsLive()
	}
	return false
}
func (r replicaObservation) pollHealth(ctx context.Context) ([]engine.Node, TaskHealthReader, error) {
	if p, ok := r.healthReader.(pollHealthProvider); ok {
		return p.pollHealth(ctx)
	}
	if p, ok := r.healthReader.(nodeLister); ok {
		nodes, err := p.Nodes(ctx)
		return nodes, r.healthReader, err
	}
	return nil, r.healthReader, nil
}
