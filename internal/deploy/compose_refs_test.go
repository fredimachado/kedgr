package deploy

import (
	"context"
	"errors"
	"os"
	"runtime"
	"strings"
	"testing"

	"kedgr/internal/engine"
)

// Resolved config hashes, in the form Compose prints and writes: 64 lowercase hex digits.
var (
	readerResolved  = strings.Repeat("1", 64)
	readerChanged   = strings.Repeat("2", 64)
	readerOther     = strings.Repeat("3", 64)
	auxResolved     = strings.Repeat("4", 64)
	netResolved     = strings.Repeat("5", 64)
	sidecarResolved = strings.Repeat("6", 64)
)

// refsConfig is `compose config --format json` for a database service db and the services given as JSON members.
func refsConfig(services string) string {
	return `{"services":{"db":{"image":"alpine:3.20","volumes":[{"type":"volume","source":"data","target":"/data"}]},` + services + `},"volumes":{"data":{"name":"shop-test-db_data"}}}`
}

// refsContainer is a running container of service that matches the fake configuration in every way but its config hash.
func refsContainer(id, service, hash string) engine.ComposeContainer {
	ctr := engine.ComposeContainer{ID: id, Name: "shop-test-db-" + service + "-1", Service: service, ConfigHash: hash, State: "running", ImageLabel: "image"}
	if service == "db" {
		ctr.Volumes = []string{"shop-test-db_data"}
	}
	return ctr
}

// planRefs plans the stateful app db from config with the plain hashes given, the containers given, and refHashes as
// the answer to the reference hash run.
func planRefs(t *testing.T, stateful bool, config, hashes, refHashes string, containers ...engine.ComposeContainer) (ComposePlan, *fakeCompose) {
	t.Helper()
	runner := &fakeCompose{config: config, hashes: hashes, refHashes: refHashes}
	c, _ := composeController(t, runner, newComposeDocker(containers...))
	plan, err := c.Plan(context.Background(), Actor{ID: "admin", Admin: true}, composeReq("plan", composeFileOne, composeApp(stateful)))
	if err != nil {
		t.Fatal(err)
	}
	if plan.Compose == nil {
		t.Fatalf("plan %+v", plan)
	}
	return *plan.Compose, runner
}

// actions is the plan's service actions as name=action, in plan order.
func actions(p ComposePlan) string {
	var out []string
	for _, s := range p.Services {
		out = append(out, s.Name+"="+s.Action)
	}
	return strings.Join(out, " ")
}

func TestComposeServiceReferencesPlanKeepWhenUnchanged(t *testing.T) {
	const placeholder = "  \"db-id-1\":\n    image: \"kedgr-placeholder\"\n"
	for _, tc := range []struct {
		name, reader, override string
	}{
		{"volumes_from a service", `"volumes_from":["db"]`, "    volumes_from: !override [\"db-id-1\"]\n" + placeholder},
		{"volumes_from a service read-only", `"volumes_from":["db:ro"]`, "    volumes_from: !override [\"db-id-1\"]\n" + placeholder},
		{"network_mode service", `"network_mode":"service:db"`, "    network_mode: \"container:db-id-1\"\n"},
		{"ipc and pid service", `"ipc":"service:db","pid":"service:db"`, "    ipc: \"container:db-id-1\"\n    pid: \"container:db-id-1\"\n"},
		{"volumes_from a container", `"volumes_from":["container:backup:ro"]`, "    volumes_from: !override [\"backup\"]\n  \"backup\":\n    image: \"kedgr-placeholder\"\n"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			// Compose wrote reader's label from the service with its reference resolved, so the plain hash never matches it.
			plan, runner := planRefs(t, true, refsConfig(`"reader":{"image":"alpine:3.20",`+tc.reader+`}`),
				"db hash-db-000000001\nreader hash-reader-plain\n", "reader "+readerResolved+"\n",
				refsContainer("db-id-1", "db", "hash-db-000000001"), refsContainer("reader-id-1", "reader", readerResolved))
			if got := actions(plan); got != "db=keep reader=keep" || len(plan.Blockers) != 0 {
				t.Fatalf("plan %s, blockers %v", got, plan.Blockers)
			}
			if want := "services:\n  \"reader\":\n" + tc.override; runner.refFile != want {
				t.Fatalf("override\n%s\nwant\n%s", runner.refFile, want)
			}
			if runtime.GOOS != "windows" && runner.refMode != 0600 {
				t.Fatalf("override mode %v", runner.refMode)
			}
			if _, err := os.Stat(runner.refPath); !errors.Is(err, os.ErrNotExist) {
				t.Fatalf("override left behind: %v", err)
			}
			last := runner.runs[len(runner.runs)-1]
			if strings.Join(last.Args(), " ") != "config --hash reader" || len(last.Files) != 1 {
				t.Fatalf("reference hash run %+v", last)
			}
		})
	}
}

func TestComposeChangedServiceWithReferencesPlansRecreate(t *testing.T) {
	// An env change on reader changes the hash Compose computes with its reference resolved.
	plan, _ := planRefs(t, true, refsConfig(`"reader":{"image":"alpine:3.20","volumes_from":["db"]}`),
		"db hash-db-000000001\nreader hash-reader-plain\n", "reader "+readerChanged+"\n",
		refsContainer("db-id-1", "db", "hash-db-000000001"), refsContainer("reader-id-1", "reader", readerResolved))
	if got := actions(plan); got != "db=keep reader=recreate" {
		t.Fatalf("plan %s", got)
	}
	if want := statefulBlocker("db", "reader", "recreate").Text(); len(plan.Blockers) != 1 || plan.Blockers[0] != want {
		t.Fatalf("blockers %v", plan.Blockers)
	}
}

func TestComposeRecreatedServiceRecreatesTheServicesThatReferenceIt(t *testing.T) {
	// db changed. Every service that references it, directly or through another service, is recreated with it, as
	// Compose does, although their hashes resolved against db's current container still match. aux sorts before the
	// service it references, so one pass in name order would miss it.
	config := refsConfig(`"reader":{"image":"alpine:3.20","volumes_from":["db"]},"aux":{"image":"alpine:3.20","volumes_from":["reader"]},` +
		`"net":{"image":"alpine:3.20","network_mode":"service:db"},"other":{"image":"alpine:3.20"}`)
	plan, _ := planRefs(t, false, config,
		"aux hash-aux-plain0\ndb hash-db-000000002\nnet hash-net-plain0\nother hash-other-00001\nreader hash-reader-plain\n",
		"aux "+auxResolved+"\nnet "+netResolved+"\nreader "+readerResolved+"\n",
		refsContainer("db-id-1", "db", "hash-db-000000001"), refsContainer("reader-id-1", "reader", readerResolved),
		refsContainer("aux-id-1", "aux", auxResolved), refsContainer("net-id-1", "net", netResolved),
		refsContainer("other-id-1", "other", "hash-other-00001"))
	if got, want := actions(plan), "aux=recreate db=recreate net=recreate other=keep reader=recreate"; got != want {
		t.Fatalf("plan %s, want %s", got, want)
	}
}

func TestComposeReferencedServiceWithoutContainerRecreatesItsReferrer(t *testing.T) {
	plan, runner := planRefs(t, false, refsConfig(`"reader":{"image":"alpine:3.20","volumes_from":["db"]}`),
		"db hash-db-000000001\nreader hash-reader-plain\n", "reader "+readerResolved+"\n",
		refsContainer("reader-id-1", "reader", readerResolved))
	if got := actions(plan); got != "db=create reader=recreate" {
		t.Fatalf("plan %s", got)
	}
	if runner.refPath != "" {
		t.Fatal("a reference with no container to resolve to was hashed")
	}
}

func TestComposeScaledReferencedServiceRecreatesItsReferrer(t *testing.T) {
	// A replica Compose adds or removes can become, or stop being, the first container by canonical name: db-10 sorts
	// before db-9. Kedgr does not predict Compose's choice; a referenced service whose container count changes
	// recreates the services that reference it.
	config := `{"services":{"db":{"image":"alpine:3.20","scale":2},"reader":{"image":"alpine:3.20","volumes_from":["db"]}}}`
	db9 := refsContainer("db-id-9", "db", "hash-db-000000001")
	db9.Name = "shop-test-db-db-9"
	reader := refsContainer("reader-id-1", "reader", readerResolved)
	for _, tc := range []struct {
		name       string
		containers []engine.ComposeContainer
		want       string
	}{
		{"scaled from one to two", []engine.ComposeContainer{db9, reader}, "db=keep reader=recreate"},
		{"two of two", []engine.ComposeContainer{db9, refsContainer("db-id-1", "db", "hash-db-000000001"), reader}, "db=keep reader=keep"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			plan, _ := planRefs(t, false, config, "db hash-db-000000001\nreader hash-reader-plain\n", "reader "+readerResolved+"\n", tc.containers...)
			if got := actions(plan); got != tc.want {
				t.Fatalf("plan %s, want %s", got, tc.want)
			}
		})
	}
}

func TestComposeReferenceHashFailureFallsBackToRecreate(t *testing.T) {
	resolved, plain := readerResolved, "hash-reader-plain"
	for _, tc := range []struct {
		name, out, label string
		err              error
	}{
		{"the run fails", "", resolved, errors.New("compose exited with status 15")},
		{"a malformed hash", "reader not/a/hash\n", resolved, nil},
		{"a missing line", "\n", resolved, nil},
		{"a line too many", "reader " + readerResolved + "\ndb hash-db-000000001\n", resolved, nil},
		{"another service", "db " + readerResolved + "\n", resolved, nil},
		// Two hashes for one service are no answer, whichever comes last.
		{"a repeated service", "reader " + readerOther + "\nreader " + readerResolved + "\n", resolved, nil},
		// Compose prints a SHA-256 digest; anything else is no answer, even when the label holds the same text.
		{"an invalid digest equal to the label", "reader hash-reader-resolved\n", "hash-reader-resolved", nil},
		{"an uppercase digest equal to the label", "reader " + strings.ToUpper(strings.Repeat("ab", 32)) + "\n", strings.ToUpper(strings.Repeat("ab", 32)), nil},
		// Without the resolved hash, a label equal to the plain hash proves nothing: reader moved from
		// volumes_from container:db, whose hash names the bare db, to the service db, which Compose resolves to an ID.
		{"the run fails and the label equals the plain hash", "", plain, errors.New("compose exited with status 15")},
		{"a malformed hash and the label equals the plain hash", "reader not/a/hash\n", plain, nil},
	} {
		t.Run(tc.name, func(t *testing.T) {
			runner := &fakeCompose{config: refsConfig(`"reader":{"image":"alpine:3.20","volumes_from":["db"]}`), hashes: "db hash-db-000000001\nreader " + plain + "\n", refHashes: tc.out, refErr: tc.err}
			c, _ := composeController(t, runner, newComposeDocker(refsContainer("db-id-1", "db", "hash-db-000000001"), refsContainer("reader-id-1", "reader", tc.label)))
			plan, err := c.Plan(context.Background(), Actor{ID: "ci"}, composeReq("plan", composeFileOne, composeApp(true)))
			if err != nil {
				t.Fatal(err)
			}
			if got := actions(*plan.Compose); got != "db=keep reader=recreate" {
				t.Fatalf("plan %s", got)
			}
			if runner.refPath == "" {
				t.Fatal("no reference hash run")
			}
		})
	}
}

func TestComposeRefsOverrideResolvesToTheFirstCanonicalName(t *testing.T) {
	cfg := parseConfig(t, refsConfig(`"reader":{"image":"alpine:3.20","volumes_from":["db","container:backup"],"network_mode":"service:db"}`))
	// Compose sorts a service's containers by canonical name as text, so db-10 comes before db-2. A one-off container
	// is not one of the service's containers.
	override, names := composeRefsOverride(cfg, []engine.ComposeContainer{
		{ID: "db-id-2", Name: "shop-test-db-db-2", Service: "db"},
		{ID: "db-id-10", Name: "shop-test-db-db-10", Service: "db"},
		{ID: "run-id", Name: "shop-test-db-db-run-0", Service: "db", OneOff: true},
	})
	want := "services:\n  \"reader\":\n    volumes_from: !override [\"db-id-10\", \"backup\"]\n    network_mode: \"container:db-id-10\"\n" +
		"  \"backup\":\n    image: \"kedgr-placeholder\"\n  \"db-id-10\":\n    image: \"kedgr-placeholder\"\n"
	if string(override) != want || strings.Join(names, ",") != "reader" {
		t.Fatalf("override %v\n%s\nwant\n%s", names, override, want)
	}
	if _, names = composeRefsOverride(cfg, nil); len(names) != 0 {
		t.Fatalf("services %v hashed with an unresolved reference", names)
	}
}

func TestGuardedUpKeepsAServiceThatSharesAnOutsideContainer(t *testing.T) {
	// Compose hashes volumes_from container:backup as the bare name backup. With the hash resolved the same way, the
	// guard sees the unchanged service as kept, not as diverged.
	config := `{"services":{"database":{"image":"alpine:3.20","volumes":[{"type":"volume","source":"data","target":"/data"}]},"sidecar":{"image":"alpine:3.20","volumes_from":["container:backup"]}},"volumes":{"data":{"name":"shop-test-db_data"}}}`
	docker := newComposeDocker(keptComposeContainer("c1", "database", "hash-0000000000000001"), keptComposeContainer("s1", "sidecar", sidecarResolved))
	runner := &fakeCompose{config: config, hashes: hashScale, refHashes: "sidecar " + sidecarResolved + "\n"}
	c, _ := composeController(t, runner, docker)
	if got := deployCompose(t, c, Actor{ID: "admin", Admin: true}, composeReq("again", composeFileOne, composeApp(true))); got.State != "succeeded" {
		t.Fatalf("unchanged redeploy %s: %s", got.State, got.Err)
	}
	if got := strings.Join(runner.upArgs, " "); got != guardedUp {
		t.Fatalf("up args %q, want the guarded up", got)
	}
}

func TestComposeHashesRefusesARepeatedService(t *testing.T) {
	if _, err := composeHashes([]byte("db hash-db-000000001\ndb hash-db-000000002\n")); !errors.Is(err, errComposeConfig) {
		t.Fatalf("repeated service: %v", err)
	}
	if got, err := composeHashes([]byte("db hash-db-000000001\nreader hash-reader-plain\n")); err != nil || len(got) != 2 {
		t.Fatalf("hashes %v: %v", got, err)
	}
}
