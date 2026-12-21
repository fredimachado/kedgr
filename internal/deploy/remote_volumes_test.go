package deploy

import (
	"context"
	"errors"
	"slices"
	"testing"

	"kedgr/internal/engine"
)

// failedCreate is a server's host whose volume creates fail.
type failedCreate struct{ volumeHost }

func (failedCreate) CreateVolume(context.Context, string, map[string]string) error {
	return errors.New("create refused")
}

// ensureVolumes never mounts a volume a server's node refuses as not Kedgr's, and a failed create is its fixed text.
func TestEnsureVolumesRefusesWhatItCannotMount(t *testing.T) {
	c, e, _ := placementCluster(t)
	c.Project = "proj"
	m := placedManifest(onServer("b"), true, "data:/data")
	const unlabelled = `app web: volume proj-test_data on server b was not created by Kedgr and may hold data; Kedgr will not mount it. Give the app's volume a new name in the manifest and copy the data into it by hand; see "Copy an unlabelled volume into a Kedgr volume" in the user guide`
	for _, tc := range []struct {
		name string
		host Host
		want string
	}{
		{"an unlabelled volume", volumeHost{e, "b", map[string]string{"proj-test_data": "unlabelled"}}, unlabelled},
		{"a failed create", failedCreate{volumeHost{e, "b", map[string]string{}}}, errVolumeCreate.Text()},
	} {
		t.Run(tc.name, func(t *testing.T) {
			err := c.ensureVolumes(context.Background(), tc.host, "b", m, "web", []string{"data"})
			if errText(err) != tc.want || !PublicMessage(tc.want) {
				t.Fatalf("ensure volumes: %v, want %q", err, tc.want)
			}
			if got := e.changes(); len(got) != 0 {
				t.Fatalf("changes %q, want none", got)
			}
		})
	}
}

// A role pinned to a registered server gets its volumes created there by Kedgr, with Kedgr's labels, before its service
// is created: otherwise Swarm creates them unlabelled, and the server's kedgr node then refuses to back them up. A volume
// already there is left as it is, and on the agent's server nothing is asked.
func TestRemoteVolumesAreCreatedLabelled(t *testing.T) {
	for _, tc := range []struct {
		name    string
		server  string
		oneNode bool
		present bool
		want    []string
	}{
		{name: "absent on the role's server", server: "b", want: []string{"create volume b proj-test_data proj/test", "create service"}},
		{name: "present on the role's server", server: "b", present: true, want: []string{"create service"}},
		// One node, so the placement check asks no server: any volume query would be the deploy's.
		{name: "on the agent's server", server: "a", oneNode: true, want: []string{"create service"}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			c, e, hs := placementCluster(t)
			c.Project = "proj"
			if tc.oneNode {
				e.nodes = []engine.Node{readyNode("n1", "host-a", map[string]string{"kedgr.server": "a"})}
			}
			hs.volumes = map[string]map[string]string{"a": {}, "b": {}}
			if tc.present {
				hs.volumes["b"]["proj-test_data"] = "yes"
			}
			state, opErr, planErr := deployPlaced(t, c, "placed", placedManifest(onServer(tc.server), true, "data:/data"))
			if planErr != nil || state != "succeeded" {
				t.Fatalf("plan %v, deploy %s %q, want it to pass", planErr, state, opErr)
			}
			if got := e.changes(); !slices.Equal(got, tc.want) {
				t.Fatalf("changes %q, want %q", got, tc.want)
			}
			if tc.oneNode {
				e.mu.Lock()
				defer e.mu.Unlock()
				if len(e.volumeQueries) != 0 {
					t.Fatalf("volume queries on the agent's server %q, want none", e.volumeQueries)
				}
			}
		})
	}
}
