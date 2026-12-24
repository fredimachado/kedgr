package deploy

import (
	"context"
	"encoding/json"
	"errors"
	"maps"
	"path/filepath"
	"slices"
	"testing"

	"kedgr/internal/engine"
	"kedgr/internal/reason"
	"kedgr/internal/state"
)

// composeOwned is the labels Compose v5.5.1 writes on a volume it creates for project shop-test-db (create.go
// prepareVolumes and createVolume), with the user's labels added.
func composeOwned(user map[string]string) map[string]string {
	labels := map[string]string{
		"com.docker.compose.config-hash": "f51d0a62a4c543a5945de1af4bcae0449a55b87eb6b72e4a7bc288414f2da8c3",
		"com.docker.compose.project":     "shop-test-db",
		"com.docker.compose.version":     "5.5.1",
		"com.docker.compose.volume":      "data",
	}
	for k, v := range user {
		labels[k] = v
	}
	return labels
}

func TestComposeVolumeDiverged(t *testing.T) {
	weekly := map[string]string{"backup.retention": "weekly"}
	for _, tc := range []struct {
		name string
		want composeConfigVolume
		live engine.VolumeInfo
		diff bool
	}{
		{"same labels", composeConfigVolume{Labels: weekly}, engine.VolumeInfo{Driver: "local", Labels: composeOwned(weekly)}, false},
		{"label value changed", composeConfigVolume{Labels: map[string]string{"backup.retention": "daily"}}, engine.VolumeInfo{Driver: "local", Labels: composeOwned(weekly)}, true},
		{"label added", composeConfigVolume{Labels: map[string]string{"backup.retention": "weekly", "tier": "gold"}}, engine.VolumeInfo{Driver: "local", Labels: composeOwned(weekly)}, true},
		{"label removed", composeConfigVolume{}, engine.VolumeInfo{Driver: "local", Labels: composeOwned(weekly)}, true},
		{"no driver is local", composeConfigVolume{Driver: ""}, engine.VolumeInfo{Driver: "local", Labels: composeOwned(nil)}, false},
		{"driver changed", composeConfigVolume{Driver: "custom"}, engine.VolumeInfo{Driver: "local", Labels: composeOwned(nil)}, true},
		{"driver options changed", composeConfigVolume{DriverOpts: map[string]string{"type": "tmpfs"}}, engine.VolumeInfo{Driver: "local", Options: map[string]string{"type": "none"}, Labels: composeOwned(nil)}, true},
		{"driver options added", composeConfigVolume{DriverOpts: map[string]string{"type": "tmpfs"}}, engine.VolumeInfo{Driver: "local", Labels: composeOwned(nil)}, true},
		{"no options equals empty options", composeConfigVolume{DriverOpts: map[string]string{}}, engine.VolumeInfo{Driver: "local", Options: nil, Labels: composeOwned(nil)}, false},
		{"Compose labels in the file are not compared", composeConfigVolume{Labels: map[string]string{"com.docker.compose.version": "2.38.2"}}, engine.VolumeInfo{Driver: "local", Labels: composeOwned(nil)}, false},
		// A volume Compose did not create carries no config hash, and Compose never compares it: a volume kedgr restore
		// created, one made by hand, or one adopted.
		{"restored volume", composeConfigVolume{Labels: weekly}, engine.VolumeInfo{Driver: "local", Labels: map[string]string{"kedgr.project": "shop", "kedgr.restored-from": "key"}}, false},
		{"volume without labels", composeConfigVolume{Labels: weekly}, engine.VolumeInfo{Driver: "local"}, false},
		{"another project's volume", composeConfigVolume{Labels: map[string]string{"backup.retention": "daily"}}, engine.VolumeInfo{Driver: "local", Labels: func() map[string]string {
			l := composeOwned(weekly)
			l["com.docker.compose.project"] = "other"
			return l
		}()}, false},
	} {
		if got := composeVolumeDiverged("shop-test-db", tc.want, tc.live, composeVolumeSource{}); got != tc.diff {
			t.Errorf("%s: diverged %v, want %v", tc.name, got, tc.diff)
		}
	}
}

// TestComposeVolumeDollarEscaping: `compose config --format json` writes each literal $ of a label or driver option as
// $$ (Compose v5.5.1 prints "USD $$5" and the key "k$$$$ey" for a volume whose Docker labels are "USD $5" and "k$$ey"),
// so the file's values are unescaped once before they are compared with Docker's.
func TestComposeVolumeDollarEscaping(t *testing.T) {
	for _, tc := range []struct {
		name string
		want composeConfigVolume
		live engine.VolumeInfo
		diff bool
	}{
		{"unchanged literal dollar", composeConfigVolume{Labels: map[string]string{"price": "USD $$5", "k$$$$ey": "two $$$$ dollars"}},
			engine.VolumeInfo{Driver: "local", Labels: composeOwned(map[string]string{"price": "USD $5", "k$$ey": "two $$ dollars"})}, false},
		{"unchanged dollar in a driver option", composeConfigVolume{DriverOpts: map[string]string{"opt$$$$k": "v$$1"}},
			engine.VolumeInfo{Driver: "local", Options: map[string]string{"opt$$k": "v$1"}, Labels: composeOwned(nil)}, false},
		{"two literal dollars become one", composeConfigVolume{Labels: map[string]string{"price": "USD $$5"}},
			engine.VolumeInfo{Driver: "local", Labels: composeOwned(map[string]string{"price": "USD $$5"})}, true},
	} {
		if got := composeVolumeDiverged("shop-test-db", tc.want, tc.live, composeVolumeSource{}); got != tc.diff {
			t.Errorf("%s: diverged %v, want %v", tc.name, got, tc.diff)
		}
	}
}

// TestComposeVolumePluginDriverTag: Docker reports a managed plugin installed without a tag as NAME:latest, while
// Compose keeps the name the file gives.
func TestComposeVolumePluginDriverTag(t *testing.T) {
	for _, tc := range []struct {
		want, live string
		diff       bool
	}{
		{"rclone", "rclone:latest", false},
		{"rclone:latest", "rclone:latest", false},
		{"rclone", "rclone", false},
		{"registry.example:5000/rclone", "registry.example:5000/rclone:latest", false},
		{"rclone:1.2", "rclone:latest", true},
		{"rclone", "sshfs:latest", true},
		{"rclone", "rclone:1.2", true},
	} {
		got := composeVolumeDiverged("shop-test-db", composeConfigVolume{Driver: tc.want}, engine.VolumeInfo{Driver: tc.live, Labels: composeOwned(nil)}, composeVolumeSource{})
		if got != tc.diff {
			t.Errorf("driver %q, Docker reports %q: diverged %v, want %v", tc.want, tc.live, got, tc.diff)
		}
	}
}

// TestComposeVolumeConfigurationChangeBlocks: a volume whose configuration differs from the file is a blocker for every
// token and for adoption, and its action stays keep, the only actions older CLIs accept being create and keep.
func TestComposeVolumeConfigurationChangeBlocks(t *testing.T) {
	var cfg composeConfigFile
	if err := json.Unmarshal([]byte(`{"services":{"database":{"image":"alpine:3.20","volumes":[{"type":"volume","source":"data","target":"/data"}]}},"volumes":{"data":{"name":"shop-test-db_data","labels":{"backup.retention":"daily"}},"cache":{"name":"shop-test-db_cache","labels":{"backup.retention":"weekly"}}}}`), &cfg); err != nil {
		t.Fatal(err)
	}
	live := map[string]engine.VolumeInfo{
		"shop-test-db_data":  {Driver: "local", Labels: composeOwned(map[string]string{"backup.retention": "weekly"})},
		"shop-test-db_cache": {Driver: "local", Labels: composeOwned(map[string]string{"backup.retention": "weekly"})},
	}
	want := "volume data keeps its existing configuration: Compose does not change an existing volume, and recreating it would lose its data; restore its driver, options and labels in the file, or give the volume a new name"
	for _, tc := range []struct {
		name         string
		admin, adopt bool
	}{{"deploy token", false, false}, {"admin", true, false}, {"adoption", true, true}} {
		plan := buildComposePlan(composeInputs{Project: "shop-test-db", App: "db", Admin: tc.admin, Adopt: tc.adopt, Config: cfg,
			VolumeExists: map[string]bool{"shop-test-db_data": true, "shop-test-db_cache": true}, Volumes: live})
		if len(plan.Blockers) != 1 || plan.Blockers[0] != want {
			t.Errorf("%s: blockers %q", tc.name, plan.Blockers)
		}
		for _, v := range plan.Volumes {
			if v.Action != "keep" {
				t.Errorf("%s: volume %s action %q, want keep", tc.name, v.Name, v.Action)
			}
		}
	}
}

func TestComposeVolumeBlockerIsAPublicMessage(t *testing.T) {
	for _, key := range []string{"data", "db_data.v2", "a-b"} {
		r := composeVolumeBlocker(key)
		if r.Code() != reason.ComposeVolumeConfig {
			t.Errorf("composeVolumeBlocker(%q) code = %q, want %q", key, r.Code(), reason.ComposeVolumeConfig)
		}
		if !PublicMessage(r.Text()) {
			t.Errorf("%q is not a public message", r.Text())
		}
	}
	if bad := composeVolumeBlocker("bad key"); bad != reason.Fixed(reason.ComposePlanFailed) {
		t.Errorf("composeVolumeBlocker(bad key) = %+v, want ComposePlanFailed", bad)
	}
	for _, msg := range []string{
		composeVolumeBlocker("data").Text() + " extra",
		"volume bad key keeps its existing configuration: Compose does not change an existing volume, and recreating it would lose its data; restore its driver, options and labels in the file, or give the volume a new name",
		"volume data keeps its existing configuration: backup.retention=weekly",
	} {
		if PublicMessage(msg) {
			t.Errorf("%q is a public message", msg)
		}
	}
}

// TestComposeVolumeConfigurationChangeRefusesDeploy runs two deploys: the first records a release, the second changes
// the volume's label, which Compose would not apply, and is refused before up with the previous release still applied.
func TestComposeVolumeConfigurationChangeRefusesDeploy(t *testing.T) {
	config := func(retention string) string {
		return `{"services":{"database":{"image":"alpine:3.20","volumes":[{"type":"volume","source":"data","target":"/data"}]}},"volumes":{"data":{"name":"shop-test-db_data","labels":{"backup.retention":"` + retention + `"}}}}`
	}
	runner := &fakeCompose{config: config("weekly"), hashes: hashOne}
	docker := newComposeDocker()
	docker.volumeInfo = map[string]engine.VolumeInfo{"shop-test-db_data": {Driver: "local", Labels: composeOwned(map[string]string{"backup.retention": "weekly"})}}
	c, s := composeController(t, runner, docker)
	ctx := context.Background()
	op, _, err := admit(t, c, ctx, Actor{ID: "admin", Admin: true}, composeReq("weekly", composeFileOne, composeApp(false)))
	if err != nil {
		t.Fatal(err)
	}
	if got := waitOperation(t, c, op.ID); got.State != "succeeded" {
		t.Fatalf("first deploy: %s %q", got.State, got.Err)
	}
	before, err := s.Applied(ctx, "db")
	if err != nil {
		t.Fatal(err)
	}
	runner.mu.Lock()
	runner.config = config("daily")
	runner.mu.Unlock()
	op, _, err = admit(t, c, ctx, Actor{ID: "admin", Admin: true}, composeReq("daily", composeFileTwo, composeApp(false)))
	if err != nil {
		t.Fatal(err)
	}
	got := waitOperation(t, c, op.ID)
	if got.State != "failed" || got.Err != composeVolumeBlocker("data").Text() || got.Public.Category().Code() != reason.ComposeVolumeConfig {
		t.Fatalf("changed volume: %s %q code=%q", got.State, got.Err, got.Public.Category().Code())
	}
	if n := runner.upRuns(); n != 1 {
		t.Fatalf("up ran %d times, want only the first deploy's", n)
	}
	after, err := s.Applied(ctx, "db")
	if err != nil || after.ID != before.ID || after.Digest != digestOf(composeFileOne) {
		t.Fatalf("applied release %+v (before %d): %v", after, before.ID, err)
	}
}

// TestComposeVolumeRelativeDeviceUsesTheProjectDirectory: Compose resolves a relative bind device (driver local, o:
// bind, device: ./x) against --project-directory. The plan renders the file in a new staging directory each time, but
// up runs in the project's own directory, which is where the existing volume's device points. Two plans of the same
// file, each in its own staging directory, find the volume unchanged (so only the Compose-directory bind blocker
// fires, not the volume-configuration blocker); a device elsewhere fires both blockers.
func TestComposeVolumeRelativeDeviceUsesTheProjectDirectory(t *testing.T) {
	device := "x"
	runner := &fakeCompose{hashes: hashOne, configIn: func(dir string) string {
		resolved, _ := json.Marshal(filepath.Join(dir, device)) //nolint:errcheck // A string always marshals as JSON.
		return `{"services":{"database":{"image":"alpine:3.20","volumes":[{"type":"volume","source":"data","target":"/data"}]}},"volumes":{"data":{"name":"shop-test-db_data","driver":"local","driver_opts":{"type":"none","o":"bind","device":` + string(resolved) + `}}}}`
	}}
	docker := newComposeDocker()
	c, _ := composeController(t, runner, docker)
	docker.volumeInfo = map[string]engine.VolumeInfo{"shop-test-db_data": {Driver: "local",
		Options: map[string]string{"type": "none", "o": "bind", "device": filepath.Join(c.composeDir("shop-test-db"), "x")}, Labels: composeOwned(nil)}}
	admin := Actor{ID: "admin", Admin: true}
	for i := range 2 {
		plan, err := c.Plan(context.Background(), admin, composeReq("same", composeFileOne, composeApp(false)))
		if err != nil {
			t.Fatal(err)
		}
		if !slices.Equal(plan.Compose.Blockers, []string{deviceBlocker("data").Text()}) {
			t.Fatalf("unchanged relative device, plan %d: blockers %q, want [%q]", i+1, plan.Compose.Blockers, deviceBlocker("data").Text())
		}
	}
	runner.mu.Lock()
	device = "y"
	runner.mu.Unlock()
	plan, err := c.Plan(context.Background(), admin, composeReq("moved", composeFileOne, composeApp(false)))
	if err != nil {
		t.Fatal(err)
	}
	wantChanged := []string{deviceBlocker("data").Text(), composeVolumeBlocker("data").Text()}
	if !slices.Equal(plan.Compose.Blockers, wantChanged) {
		t.Fatalf("changed relative device: blockers %q, want %q", plan.Compose.Blockers, wantChanged)
	}
}

func TestComposeDeviceAtMovesOnlyADeviceInsideTheStagingDirectory(t *testing.T) {
	for _, tc := range []struct{ device, want string }{
		{"/srv/compose/.plan-1/x", "/srv/compose/shop-test-db/x"},
		{"/srv/compose/.plan-1", "/srv/compose/shop-test-db"},
		{"/srv/compose/.plan-10/x", "/srv/compose/.plan-10/x"},
		{"/data/x", "/data/x"},
	} {
		opts := map[string]string{"type": "none", "o": "bind", "device": tc.device}
		got := composeDeviceAt(opts, "/srv/compose/.plan-1", "/srv/compose/shop-test-db")
		if got["device"] != tc.want || got["o"] != "bind" || opts["device"] != tc.device {
			t.Errorf("device %q: got %v (input now %v), want device %q", tc.device, got, opts, tc.want)
		}
	}
}

// TestComposeVolumeSourcesFindInterpolatedValues: a value with a $ that is not part of $$ is interpolated; a volume
// whose values the file does not show plainly is unread, so none of its labels or options are compared.
func TestComposeVolumeSourcesFindInterpolatedValues(t *testing.T) {
	file := `services:
  app: {image: alpine}
x-base: &base
  labels: {a: "${X}"}
x-value: &value "${Y}"
volumes:
  plain:
    labels:
      lit: "USD $$5"
      home: "kept in ${HOME} for backups"
      bare: "$PWD/x"
      aliased: *value
      n: 5
    driver_opts:
      device: "${HOME}/data"
      o: bind
  listed:
    labels: ["a=${X}", "b=lit", "c$$d=${Y}", "e"]
  empty:
  merged:
    <<: *base
  listname:
    labels: ["${K}=v"]
  nested:
    labels: {a: {b: c}}
`
	got := composeVolumeSources(file, []string{"plain", "listed", "empty", "merged", "listname", "nested", "included"})
	want := map[string]composeVolumeSource{
		"plain":    {Labels: map[string]bool{"home": true, "bare": true, "aliased": true}, Options: map[string]bool{"device": true}},
		"listed":   {Labels: map[string]bool{"a": true, "c$d": true}},
		"empty":    {},
		"merged":   {Unread: true},
		"listname": {Unread: true},
		"nested":   {Unread: true},
		"included": {Unread: true},
	}
	for key, w := range want {
		g := got[key]
		if g.Unread != w.Unread || !maps.Equal(g.Labels, w.Labels) || !maps.Equal(g.Options, w.Options) {
			t.Errorf("volume %s: %+v, want %+v", key, g, w)
		}
	}
	for _, bad := range []string{"", "[1]", "a: 1\n---\nb: 2\n", "volumes: [x]\n", "volumes:\n  <<: {data: {}}\n"} {
		if got := composeVolumeSources(bad, []string{"data"}); !got["data"].Unread {
			t.Errorf("file %q: %+v, want unread", bad, got["data"])
		}
	}
}

// TestComposeVolumeInterpolatedValuesCompareEqual: Compose interpolates the file in each run's own environment, which
// Kedgr does not reproduce: HOME and PWD are the run's directory, a staging directory in the plan and the project's
// directory in up, and only up gets DOCKER_CONFIG. A label the source file writes with interpolation therefore compares
// as equal whatever `compose config` rendered, while a literal label, including one with an escaped $$, still compares.
func TestComposeVolumeInterpolatedValuesCompareEqual(t *testing.T) {
	tier, price := "gold", "5"
	file := func() string {
		return "services:\n  database:\n    image: alpine:3.20\n    volumes:\n      - data:/data\nvolumes:\n  data:\n    labels:\n" +
			"      note: \"kept in ${HOME} for backups\"\n      path: \"${PWD}/x\"\n      docker: \"${DOCKER_CONFIG:+configured}\"\n" +
			"      tier: " + tier + "\n      price: \"USD $$" + price + "\"\n"
	}
	runner := &fakeCompose{hashes: hashOne, configIn: func(dir string) string {
		labels, _ := json.Marshal(map[string]string{"note": "kept in " + dir + " for backups", "path": dir + "/x", "docker": "", "tier": tier, "price": "USD $$" + price}) //nolint:errcheck // A string map always marshals as JSON.
		return `{"services":{"database":{"image":"alpine:3.20","volumes":[{"type":"volume","source":"data","target":"/data"}]}},"volumes":{"data":{"name":"shop-test-db_data","labels":` + string(labels) + `}}}`
	}}
	docker := newComposeDocker()
	c, _ := composeController(t, runner, docker)
	home := c.composeDir("shop-test-db")
	docker.volumeInfo = map[string]engine.VolumeInfo{"shop-test-db_data": {Driver: "local",
		Labels: composeOwned(map[string]string{"note": "kept in " + home + " for backups", "path": home + "/x", "docker": "configured", "tier": "gold", "price": "USD $5"})}}
	plan := func(name string) []string {
		t.Helper()
		runner.mu.Lock()
		f := file()
		runner.mu.Unlock()
		p, err := c.Plan(context.Background(), Actor{ID: "ci"}, composeReq(name, f, composeApp(false)))
		if err != nil {
			t.Fatal(err)
		}
		return p.Compose.Blockers
	}
	for i := range 2 {
		if blockers := plan("same"); len(blockers) != 0 {
			t.Fatalf("unchanged interpolated labels, plan %d: blockers %q", i+1, blockers)
		}
	}
	runner.mu.Lock()
	tier = "silver"
	runner.mu.Unlock()
	if blockers := plan("tier"); len(blockers) != 1 || blockers[0] != composeVolumeBlocker("data").Text() {
		t.Fatalf("changed literal label beside interpolated ones: blockers %q", blockers)
	}
	runner.mu.Lock()
	tier, price = "gold", "6"
	runner.mu.Unlock()
	if blockers := plan("price"); len(blockers) != 1 || blockers[0] != composeVolumeBlocker("data").Text() {
		t.Fatalf("changed literal $$ label: blockers %q", blockers)
	}
}

// TestComposeVolumeReadsAliasedAndRepeatedLabelsAsComposeDoes: Compose resolves a YAML alias used as a field name, and
// keeps the last of a list's entries for one label.
func TestComposeVolumeReadsAliasedAndRepeatedLabelsAsComposeDoes(t *testing.T) {
	for _, tc := range []struct {
		name, file string
		rendered   func(dir string) string // the label note in Compose's output when it runs in dir
		live       func(home string) string
		refused    bool
	}{
		{"an aliased field name, unchanged", "x-key: &field labels\nvolumes:\n  data:\n    *field : {note: \"${PWD}\"}\n",
			func(dir string) string { return dir }, func(home string) string { return home }, false},
		{"a later literal entry, changed", "volumes:\n  data:\n    labels: [\"note=${PWD}\", \"note=daily\"]\n",
			func(string) string { return "daily" }, func(string) string { return "weekly" }, true},
		{"a later interpolated entry, unchanged", "volumes:\n  data:\n    labels: [\"note=daily\", \"note=${PWD}\"]\n",
			func(dir string) string { return dir }, func(home string) string { return home }, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			runner := &fakeCompose{hashes: hashOne, configIn: func(dir string) string {
				note, _ := json.Marshal(tc.rendered(dir)) //nolint:errcheck // A string always marshals as JSON.
				return `{"services":{"database":{"image":"alpine:3.20","volumes":[{"type":"volume","source":"data","target":"/data"}]}},"volumes":{"data":{"name":"shop-test-db_data","labels":{"note":` + string(note) + `}}}}`
			}}
			docker := newComposeDocker()
			c, _ := composeController(t, runner, docker)
			docker.volumeInfo = map[string]engine.VolumeInfo{"shop-test-db_data": {Driver: "local",
				Labels: composeOwned(map[string]string{"note": tc.live(c.composeDir("shop-test-db"))})}}
			file := "services:\n  database:\n    image: alpine:3.20\n    volumes:\n      - data:/data\n" + tc.file
			p, err := c.Plan(context.Background(), Actor{ID: "ci"}, composeReq("volume", file, composeApp(false)))
			if err != nil {
				t.Fatal(err)
			}
			var want []string
			if tc.refused {
				want = []string{composeVolumeBlocker("data").Text()}
			}
			if !slices.Equal(p.Compose.Blockers, want) {
				t.Fatalf("blockers %q, want %q", p.Compose.Blockers, want)
			}
		})
	}
}

// A volume a move imported carries the move's own label next to the labels copied from the source. Compose never wrote it,
// so it is not a change of the file's labels: a later deploy of the same file goes ahead.
func TestComposeDivergenceIgnoresHandoffLabel(t *testing.T) {
	weekly := map[string]string{"backup.retention": "weekly"}
	imported := composeOwned(weekly)
	imported[state.HandoffVolumeLabel] = "00112233445566ff"
	if composeVolumeDiverged("shop-test-db", composeConfigVolume{Labels: weekly}, engine.VolumeInfo{Driver: "local", Labels: imported}, composeVolumeSource{}) {
		t.Fatal("an imported volume diverges from its unchanged file because of the move's label")
	}
	if !composeVolumeDiverged("shop-test-db", composeConfigVolume{Labels: map[string]string{"backup.retention": "daily"}}, engine.VolumeInfo{Driver: "local", Labels: imported}, composeVolumeSource{}) {
		t.Fatal("a changed label of an imported volume is no longer seen")
	}
}

func TestComposePlanRefusesABindDeviceInsideTheComposeDirectory(t *testing.T) {
	const (
		root        = "/srv/compose"
		wantBlocker = "volume data binds a path inside the server's Compose directory; use a named volume or a path outside it"
	)
	if got := deviceBlocker("data"); got.Text() != wantBlocker || got.Code() != reason.ComposeVolumeBindRoot || !PublicMessage(got.Text()) {
		t.Fatalf("deviceBlocker(data) = %q (code %q, public %t), want %q (public)", got.Text(), got.Code(), PublicMessage(got.Text()), wantBlocker)
	}
	for _, tc := range []struct {
		name     string
		opts     map[string]string
		external bool
		admin    bool
		blocked  bool
	}{
		{
			name:    "bind under root, admin",
			opts:    map[string]string{"type": "none", "o": "bind", "device": root + "/shop-test-db/data"},
			admin:   true,
			blocked: true,
		},
		{
			name:    "bind under root, non-admin",
			opts:    map[string]string{"type": "none", "o": "bind", "device": root + "/shop-test-db/data"},
			admin:   false,
			blocked: true,
		},
		{
			name:    "bind at root itself",
			opts:    map[string]string{"type": "none", "o": "bind", "device": root},
			admin:   true,
			blocked: true,
		},
		{
			name:    "rbind under root",
			opts:    map[string]string{"type": "none", "o": "rbind", "device": root + "/shop-test-db/data"},
			admin:   true,
			blocked: true,
		},
		{
			name:    "bind with extra mount option",
			opts:    map[string]string{"type": "none", "o": "bind,ro", "device": root + "/shop-test-db/data"},
			admin:   true,
			blocked: true,
		},
		{
			name:    "relative bind device",
			opts:    map[string]string{"type": "none", "o": "bind", "device": "./data"},
			admin:   true,
			blocked: true,
		},
		{
			name:    "bind outside root",
			opts:    map[string]string{"type": "none", "o": "bind", "device": "/srv/data"},
			admin:   true,
			blocked: false,
		},
		{
			name:    "nfs device without bind option",
			opts:    map[string]string{"type": "nfs", "o": "addr=10.0.0.1,rw", "device": ":/export"},
			admin:   true,
			blocked: false,
		},
		{
			name:    "sibling path sharing root prefix",
			opts:    map[string]string{"type": "none", "o": "bind", "device": "/srv/compose-data/x"},
			admin:   true,
			blocked: false,
		},
		{
			name:    "bind option without device",
			opts:    map[string]string{"type": "none", "o": "bind"},
			admin:   true,
			blocked: false,
		},
		{
			name:     "external volume ignored",
			opts:     map[string]string{"type": "none", "o": "bind", "device": "./data"},
			external: true,
			admin:    true,
			blocked:  false,
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			vol := composeConfigVolume{Name: "shop-test-db_data", Driver: "local", DriverOpts: tc.opts}
			if tc.external {
				vol.External = json.RawMessage(`true`)
			}
			cfg := composeConfigFile{
				Services: map[string]composeConfigService{"database": {Image: "alpine:3.20"}},
				Volumes:  map[string]composeConfigVolume{"data": vol},
			}
			plan := buildComposePlan(composeInputs{
				Project: "shop-test-db",
				App:     "db",
				Root:    root,
				Admin:   tc.admin,
				Config:  cfg,
			})
			got := slices.Contains(plan.Blockers, wantBlocker)
			if got != tc.blocked {
				t.Fatalf("blockers %q, want device blocker=%t", plan.Blockers, tc.blocked)
			}
		})
	}
}

func TestComposePlanRefusesUndeclaredExistingProjectBindVolume(t *testing.T) {
	const (
		root = "/srv/compose"
		want = "volume shop-test-db_data binds a path inside the server's Compose directory, which the next deploy replaces; move its data out of that directory and remove the volume first"
	)
	if got := existingDeviceBlocker("shop-test-db_data", ""); got.Text() != want || got.Code() != reason.ComposeExistingVolumeBindRoot || !PublicMessage(got.Text()) {
		t.Fatalf("existingDeviceBlocker = %q (code %q, public %t), want %q (public)", got.Text(), got.Code(), PublicMessage(got.Text()), want)
	}
	for _, tc := range []struct {
		name     string
		declared map[string]composeConfigVolume
		existing map[string]engine.VolumeInfo
		want     []string
	}{
		{
			name:     "existing bind inside root when file declares only data_v2",
			declared: map[string]composeConfigVolume{"data_v2": {Name: "shop-test-db_data_v2"}},
			existing: map[string]engine.VolumeInfo{
				"shop-test-db_data": {Driver: "local", Options: map[string]string{"type": "none", "o": "bind", "device": root + "/shop-test-db/data"}},
			},
			want: []string{want},
		},
		{
			name: "existing bind inside root when file drops volumes",
			existing: map[string]engine.VolumeInfo{
				"shop-test-db_data": {Driver: "local", Options: map[string]string{"type": "none", "o": "rbind", "device": root + "/shop-test-db/data"}},
			},
			want: []string{want},
		},
		{
			name:     "existing bind outside root gets no blocker",
			declared: map[string]composeConfigVolume{"data_v2": {Name: "shop-test-db_data_v2"}},
			existing: map[string]engine.VolumeInfo{
				"shop-test-db_data": {Driver: "local", Options: map[string]string{"type": "none", "o": "bind", "device": "/srv/data"}},
			},
			want: nil,
		},
		{
			name:     "declared volume gets only declared blocker, no double blocker",
			declared: map[string]composeConfigVolume{"data": {Name: "shop-test-db_data", Driver: "local", DriverOpts: map[string]string{"type": "none", "o": "bind", "device": root + "/shop-test-db/data"}}},
			existing: map[string]engine.VolumeInfo{
				"shop-test-db_data": {Driver: "local", Options: map[string]string{"type": "none", "o": "bind", "device": root + "/shop-test-db/data"}},
			},
			want: []string{deviceBlocker("data").Text()},
		},
		{
			name:     "declared plain volume with unsafe live bind and no hash label is blocked",
			declared: map[string]composeConfigVolume{"data": {Name: "shop-test-db_data"}},
			existing: map[string]engine.VolumeInfo{
				"shop-test-db_data": {
					Driver:  "local",
					Options: map[string]string{"type": "none", "o": "bind", "device": root + "/shop-test-db/data"},
					Labels:  map[string]string{"com.docker.compose.project": "shop-test-db"},
				},
			},
			want: []string{want},
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			plan := buildComposePlan(composeInputs{
				Project:        "shop-test-db",
				App:            "db",
				Root:           root,
				Admin:          true,
				Config:         composeConfigFile{Services: map[string]composeConfigService{"database": {Image: "alpine:3.20"}}, Volumes: tc.declared},
				ProjectVolumes: tc.existing,
			})
			if !slices.Equal(plan.Blockers, tc.want) {
				t.Fatalf("blockers %q, want %q", plan.Blockers, tc.want)
			}
		})
	}

	runner := &fakeCompose{
		config: `{"services":{"database":{"image":"alpine:3.20","volumes":[{"type":"volume","source":"data_v2","target":"/data"}]}},"volumes":{"data_v2":{"name":"shop-test-db_data_v2"}}}`,
		hashes: hashOne,
	}
	docker := newComposeDocker()
	c, _ := composeController(t, runner, docker)
	docker.projectVolumes = []string{"shop-test-db_data"}
	docker.volumeInfo = map[string]engine.VolumeInfo{
		"shop-test-db_data": {
			Driver:  "local",
			Options: map[string]string{"type": "none", "o": "bind", "device": filepath.Join(c.composeDir("shop-test-db"), "data")},
			Labels:  composeOwned(nil),
		},
	}
	plan, err := c.Plan(context.Background(), Actor{ID: "admin", Admin: true}, composeReq("switch-vol", composeFileOne, composeApp(false)))
	if err != nil {
		t.Fatal(err)
	}
	if !slices.Equal(plan.Compose.Blockers, []string{want}) {
		t.Fatalf("controller plan blockers %q, want [%q]", plan.Compose.Blockers, want)
	}

	// An incomplete or failed project-volume inventory fails the plan closed rather than treating it as empty.
	docker.projectVolumesErr = context.DeadlineExceeded
	if _, err := c.Plan(context.Background(), Actor{ID: "admin", Admin: true}, composeReq("inv-err", composeFileOne, composeApp(false))); !errors.Is(err, errComposePlan) {
		t.Fatalf("failed inventory: err %v, want %v", err, errComposePlan)
	}
	docker.projectVolumesErr = nil
	docker.projectVolumes = []string{"-invalid"}
	if _, err := c.Plan(context.Background(), Actor{ID: "admin", Admin: true}, composeReq("bad-name", composeFileOne, composeApp(false))); !errors.Is(err, errComposePlan) {
		t.Fatalf("invalid volume name in inventory: err %v, want %v", err, errComposePlan)
	}
	// A listed volume whose inspect returns an empty VolumeInfo must fail closed instead of reading as "no bind options".
	docker.projectVolumes = []string{"shop-test-db_data"}
	docker.volumeInfo = map[string]engine.VolumeInfo{"shop-test-db_data": {}}
	if _, err := c.Plan(context.Background(), Actor{ID: "admin", Admin: true}, composeReq("empty-inspect", composeFileOne, composeApp(false))); !errors.Is(err, errComposePlan) {
		t.Fatalf("empty volume inspect: err %v, want %v", err, errComposePlan)
	}
}
