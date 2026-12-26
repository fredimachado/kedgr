package reason

import (
	"strings"
	"testing"
)

func TestPlacementReasonOperands(t *testing.T) {
	t.Run("server fault constructors and resolvedServer grammar", func(t *testing.T) {
		maxHost := strings.Repeat("a", 253)
		tooLongHost := strings.Repeat("a", 254)
		cases := []struct {
			name string
			fn   func(string) Reason
			code Code
			want func(string) string
		}{
			{"unreachable", ServerUnavailable, ServerUnreachable, func(s string) string { return "server " + s + " is unreachable" }},
			{"refused", ServerRefused, ServerNodeRefused, func(s string) string { return "server " + s + " refused the agent's node token" }},
			{"mismatch", ServerMismatch, ServerNodeMismatch, func(s string) string { return "server " + s + " answers as another node" }},
			{"unsupported", ServerUnsupported, ServerNodeUnsupported, func(s string) string { return "server " + s + " runs a node this agent does not support" }},
			{"unregistered", ServerUnregistered, ServerNodeUnregistered, func(s string) string { return "server " + s + " has no kedgr node" }},
			{"behind", ServerBehind, ServerNodeBehind, func(s string) string {
				return "server " + s + " runs an older kedgr node that cannot run Compose; upgrade it with kedgr setup"
			}},
			{"drained", ServerDrained, ServerNodeDrained, func(s string) string {
				return "server " + s + " is drained, and Docker lets no container join the environment's network there; activate it with kedgr server activate " + s
			}},
			{"paused", ServerPaused, ServerNodePaused, func(s string) string {
				return "server " + s + " is paused, and Docker lets no container join the environment's network there. Kedgr does not pause servers, so set it active again with Docker on a manager"
			}},
			{"architecture mismatch", ServerArchMismatch, ServerArchMismatchCode, func(s string) string {
				return "server " + s + " runs a different CPU architecture; update Kedgr there with kedgr setup --server " + s + ", then try again"
			}},
			{"adoption health unknown", AdoptionHealthUnknown, AdoptHealthUnknown, func(s string) string {
				return "cannot tell whether the service is healthy on server " + s + ": it has no health check of its own; add one to the service"
			}},
		}
		for _, tc := range cases {
			t.Run(tc.name, func(t *testing.T) {
				for _, srv := range []string{"a", "worker.example", "Node_01.internal-eu", maxHost} {
					r := tc.fn(srv)
					if r.Code() != tc.code || r.Text() != tc.want(srv) || !r.Actionable() {
						t.Fatalf("%s(%q) = %+v, want code=%q text=%q actionable", tc.name, srv, r, tc.code, tc.want(srv))
					}
					if len(r.Text()) > MaxExplanationBytes && r.FitsExplanation() {
						t.Fatalf("%s(%q) len=%d reported FitsExplanation=true", tc.name, srv, len(r.Text()))
					}
				}
				for _, bad := range []string{"", tooLongHost, "-bad", ".bad", "bad name", "bad/slash", "bad\nline"} {
					r := tc.fn(bad)
					if r != Fixed(PlacementCheckFailed) {
						t.Fatalf("%s(%q) = %+v, want PlacementCheckFailed", tc.name, bad, r)
					}
					if bad != "" && strings.Contains(r.Text(), bad) {
						t.Fatalf("invalid server %q leaked into %q", bad, r.Text())
					}
				}
			})
		}
	})

	t.Run("manifest identifier bounds and proposed server grammar", func(t *testing.T) {
		id63 := strings.Repeat("a", 63)
		id64 := strings.Repeat("a", 64)

		if r := ServerNotJoined(id63, id63); r.Code() != PlacementServerNotJoined || r.Text() != "app "+id63+": server "+id63+" has not joined the cluster; set it up with kedgr setup" || r.Advice() != serverMissingLabelAdvice {
			t.Fatalf("ServerNotJoined(63,63) = %+v", r)
		}
		if r := ServerNotJoined(id64, "a"); r != Fixed(PlacementCheckFailed) {
			t.Fatalf("ServerNotJoined(64,a) = %+v, want PlacementCheckFailed", r)
		}
		if r := ServerNotJoined("web", "worker.example"); r != Fixed(PlacementCheckFailed) {
			t.Fatalf("ServerNotJoined accepted hostname as proposed server: %+v", r)
		}
		if r := ServerMissingLabel("web", "c"); r.Code() != PlacementServerMissingLabel || r.Text() != "app web: server c has no kedgr.server label; set it up with kedgr setup" || r.Advice() != "set it up with kedgr setup" {
			t.Fatalf("ServerMissingLabel = %+v", r)
		}
		if r := ServerMissingLabel("web", "UPPER"); r != Fixed(PlacementCheckFailed) {
			t.Fatalf("ServerMissingLabel accepted uppercase proposed server: %+v", r)
		}
		if r := ServerDuplicateLabel("web", "c"); r.Code() != PlacementServerDuplicateLabel || r.Text() != "app web: a node other than server c carries its kedgr.server label; remove the label there" || r.Advice() != "remove the label there" {
			t.Fatalf("ServerDuplicateLabel = %+v", r)
		}
		if r := ServerDuplicateLabel("web", id64); r != Fixed(PlacementCheckFailed) {
			t.Fatalf("ServerDuplicateLabel(web,64) = %+v", r)
		}
		if r := NoMatchingServer("web", ""); r.Code() != PlacementNoMatchingServer || r.Text() != "app web: no ready, active server matches its placement" {
			t.Fatalf("NoMatchingServer(web,'') = %+v", r)
		}
		if r := NoMatchingServer("web", "api"); r.Code() != PlacementNoMatchingServer || r.Text() != "app web role api: no ready, active server matches its placement" {
			t.Fatalf("NoMatchingServer(web,api) = %+v", r)
		}
		if r := NoMatchingServer("web", id64); r != Fixed(PlacementCheckFailed) {
			t.Fatalf("NoMatchingServer(web,64) = %+v", r)
		}
		if r := DataRequiresServer(id63); r.Code() != PlacementDataRequiresServer || r.Text() != "app "+id63+" has data and must name its server in a cluster of several servers" {
			t.Fatalf("DataRequiresServer(63) = %+v", r)
		}
		if r := DataRequiresServer(id64); r != Fixed(PlacementCheckFailed) {
			t.Fatalf("DataRequiresServer(64) = %+v", r)
		}
	})

	t.Run("data move distinguishes existing hostname from proposed server", func(t *testing.T) {
		r := DataMove("web", "worker.example", "b")
		want := "app web keeps its data on server worker.example; moving it to b is not supported. Back up its volumes, remove the app with its volumes, then deploy it on b and restore"
		if r.Code() != PlacementDataMove || r.Text() != want {
			t.Fatalf("DataMove = %+v, want %q", r, want)
		}
		if bad := DataMove("web", "a", "worker.example"); bad != Fixed(PlacementCheckFailed) {
			t.Fatalf("DataMove accepted hostname as proposed server: %+v", bad)
		}
		if bad := DataMove("web", strings.Repeat("h", 254), "b"); bad != Fixed(PlacementCheckFailed) {
			t.Fatalf("DataMove accepted 254-char existing server: %+v", bad)
		}
		if bad := DataMove("", "a", "b"); bad != Fixed(PlacementCheckFailed) {
			t.Fatalf("DataMove accepted empty app: %+v", bad)
		}
	})

	t.Run("unlabelled volume lengths 128 and 129 and both forms", func(t *testing.T) {
		vol128 := "proj-test_" + strings.Repeat("v", 128-len("proj-test_"))
		vol129 := vol128 + "v"
		const hint = `Give the app's volume a new name in the manifest and copy the data into it by hand; see "Copy an unlabelled volume into a Kedgr volume" in the user guide`

		// Mount form (proposed == "").
		mount := UnlabelledVolume("web", "proj-test_data", "b", "")
		wantMount := `app web: volume proj-test_data on server b was not created by Kedgr and may hold data; Kedgr will not mount it. ` + hint
		if mount.Code() != PlacementUnlabelledMount || mount.Text() != wantMount || mount.Advice() != hint || !mount.FitsExplanation() {
			t.Fatalf("UnlabelledVolume mount = %+v, want %q", mount, wantMount)
		}

		// Place form (proposed != "") with 128-char volume: valid category (>300 bytes), FitsExplanation == false.
		place128 := UnlabelledVolume("web", vol128, "worker.example", "b")
		wantPlace128 := "app web: volume " + vol128 + ` on server worker.example was not created by Kedgr and may hold this app's data; Kedgr will not place the app on b. ` + hint
		if place128.Code() != PlacementUnlabelledPlace || place128.Text() != wantPlace128 || place128.FitsExplanation() {
			t.Fatalf("UnlabelledVolume(128) = code=%q len=%d fits=%v", place128.Code(), len(place128.Text()), place128.FitsExplanation())
		}
		// RecordOf keeps the full category and falls back to fixed step explanation when over 300 bytes.
		rec := RecordOf(place128, Fixed(DeployPlan))
		if rec.IsZero() || rec.Category().Text() != wantPlace128 || rec.Reason() != Fixed(DeployPlan) {
			t.Fatalf("RecordOf(place128, DeployPlan) = %+v", rec)
		}

		// 129-char volume is rejected for both forms.
		if bad := UnlabelledVolume("web", vol129, "d", "b"); bad != Fixed(PlacementCheckFailed) {
			t.Fatalf("UnlabelledVolume place accepted 129-char volume: %+v", bad)
		}
		if bad := UnlabelledVolume("web", vol129, "b", ""); bad != Fixed(PlacementCheckFailed) {
			t.Fatalf("UnlabelledVolume mount accepted 129-char volume: %+v", bad)
		}
		// AdoptionVolumeChange shares dockername.Valid at 128 and 129 bytes.
		if adopt128 := AdoptionVolumeChange(vol128); adopt128.Code() != AdoptVolumeChange || adopt128.Text() != "adoption would change volume "+vol128+"; align the manifest first" {
			t.Fatalf("AdoptionVolumeChange(128) = %+v", adopt128)
		}
		if adopt129 := AdoptionVolumeChange(vol129); adopt129 != Fixed(AdoptVolumeMismatch) {
			t.Fatalf("AdoptionVolumeChange(129) = %+v, want AdoptVolumeMismatch", adopt129)
		}
		// Proposed server rejects hostname grammar.
		if bad := UnlabelledVolume("web", "proj-test_data", "d", "worker.example"); bad != Fixed(PlacementCheckFailed) {
			t.Fatalf("UnlabelledVolume accepted hostname as proposed server: %+v", bad)
		}
	})

	t.Run("changed replica count", func(t *testing.T) {
		if r := ReplicasChanged("web", 6, 2); r.Code() != ScaleReplicasChanged || r.Text() != "role web has 6 replicas, not 2; nothing was changed" || !r.Actionable() {
			t.Fatalf("ReplicasChanged = %+v", r)
		}
		for _, bad := range []Reason{ReplicasChanged("WEB", 6, 2), ReplicasChanged("web", -1, 2), ReplicasChanged("web", 6, -1)} {
			if bad != Fixed(OperationFailed) {
				t.Fatalf("ReplicasChanged accepted a bad value: %+v", bad)
			}
		}
	})

	t.Run("docker name, network name, and keep-version constructors", func(t *testing.T) {
		if r := DockerNameTaken("proj-prod-web-main"); r.Code() != NameTaken || r.Text() != "name proj-prod-web-main is taken by another project or environment on this server" {
			t.Fatalf("DockerNameTaken = %+v", r)
		}
		if bad := DockerNameTaken(strings.Repeat("a", 202)); bad != Fixed(OperationFailed) {
			t.Fatalf("DockerNameTaken accepted 202 chars: %+v", bad)
		}
		long64 := strings.Repeat("a", 64)
		if r := DockerNameTooLong(long64); r.Code() != NameTooLong || r.Text() != "name "+long64+" is longer than 63 characters; shorten the project, environment, app or role" {
			t.Fatalf("DockerNameTooLong = %+v", r)
		}
		if bad := DockerNameTooLong(strings.Repeat("a", 63)); bad != Fixed(OperationFailed) {
			t.Fatalf("DockerNameTooLong accepted 63 chars: %+v", bad)
		}

		net127 := strings.Repeat("a", 127)
		if r := NetworkNameConflict(net127, "api", "web", "other", "web"); r.Code() != NetworkNameShared || r.Text() != "network name "+net127+" is shared by roles api/web and other/web" {
			t.Fatalf("NetworkNameConflict(127) = %+v", r)
		}
		if bad := NetworkNameConflict(strings.Repeat("a", 128), "api", "web", "other", "web"); bad != Fixed(OperationFailed) {
			t.Fatalf("NetworkNameConflict accepted 128 chars: %+v", bad)
		}
		if bad := NetworkNameConflict("api-web", "BAD", "web", "other", "web"); bad != Fixed(OperationFailed) {
			t.Fatalf("NetworkNameConflict accepted uppercase app: %+v", bad)
		}

		if r := KeepNotDeployed("web"); r.Code() != DeployKeepNotDeployed || r.Text() != "app web is not deployed yet: give --version web=REF" {
			t.Fatalf("KeepNotDeployed = %+v", r)
		}
		d1 := "docker.io/example/web@sha256:" + strings.Repeat("a", 64)
		d2 := "sha256:" + strings.Repeat("b", 64)
		if r := KeepChanged("web", d1, d2); r.Code() != DeployKeepChanged || r.Text() != "app web changed since its version was read: it runs sha256:aaaaaaaaaaaa now, not sha256:bbbbbbbbbbbb; deploy it again" {
			t.Fatalf("KeepChanged = %+v", r)
		}
		for _, badDigest := range []string{"", "sha256:aaaaaaaaaaaa", "sha256:" + strings.Repeat("A", 64), "sha256:" + strings.Repeat("a", 63), "v1.0.0"} {
			if r := KeepChanged("web", badDigest, d2); r != Fixed(OperationFailed) {
				t.Fatalf("KeepChanged accepted invalid current digest %q: %+v", badDigest, r)
			}
			if r := KeepChanged("web", d1, badDigest); r != Fixed(OperationFailed) {
				t.Fatalf("KeepChanged accepted invalid requested digest %q: %+v", badDigest, r)
			}
		}
	})
}
