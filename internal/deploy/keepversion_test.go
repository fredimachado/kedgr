package deploy

import (
	"context"
	"errors"
	"strings"
	"testing"

	"kedgr/internal/api"
	"kedgr/internal/reason"
	"kedgr/internal/state"
)

func keepDigest(c string) string { return "sha256:" + strings.Repeat(c, 64) }

// TestKeepVersionDeploysTheAppliedDigestAndTagWithTheNewManifest: a keep_version deploy runs the digest the app runs now,
// records its tag, and applies the manifest it was sent.
func TestKeepVersionDeploysTheAppliedDigestAndTagWithTheNewManifest(t *testing.T) {
	s := openStore(t)
	seedTaggedRelease(t, s, "older", keepDigest("a"), "v1.0.1")
	seedTaggedRelease(t, s, "current", keepDigest("b"), "v1.0.2")
	engine1 := &boundFake{}
	c := &Controller{rolloutHold: zeroTestRolloutHold(), Engine: engine1, Hosts: hostOf(engine1), Store: s, Environment: "test"}
	m := dockerManifest(map[string]string{"GREETING": "changed"})

	plan, err := c.Plan(context.Background(), Actor{ID: "admin", Admin: true}, Request{DeployRequest: api.DeployRequest{RequestID: "plan", App: "web", KeepVersion: true, DryRun: true, Manifest: m}})
	if err != nil || !strings.HasSuffix(plan.Image, "@"+keepDigest("b")) || plan.Tag != "v1.0.2" {
		t.Fatalf("plan image %q tag %q: %v", plan.Image, plan.Tag, err)
	}

	op := runBound(t, s, c, Request{DeployRequest: api.DeployRequest{RequestID: "keep", App: "web", KeepVersion: true, Manifest: m}})
	if op.State != "succeeded" {
		t.Fatalf("state %s: %s", op.State, op.Err)
	}
	release, err := s.Applied(context.Background(), "web")
	if err != nil || release.Tag != "v1.0.2" || !strings.HasSuffix(release.Digest, "@"+keepDigest("b")) {
		t.Fatalf("release %s tag %q: %v", release.Digest, release.Tag, err)
	}
	if !strings.Contains(string(release.Manifest), `"GREETING":"changed"`) {
		t.Fatalf("the new manifest was not applied: %s", release.Manifest)
	}
	if release.ID == 0 || release.OperationID != op.ID {
		t.Fatalf("no new release was recorded: %+v", release)
	}
}

func TestKeepVersionKeepsADigestDeployWithoutATag(t *testing.T) {
	s := openStore(t)
	seedRelease(t, s, "current", keepDigest("b"))
	engine2 := &boundFake{}
	c := &Controller{rolloutHold: zeroTestRolloutHold(), Engine: engine2, Hosts: hostOf(engine2), Store: s, Environment: "test"}
	op := runBound(t, s, c, Request{DeployRequest: api.DeployRequest{RequestID: "keep", App: "web", KeepVersion: true, Manifest: dockerManifest(nil)}})
	if op.State != "succeeded" {
		t.Fatalf("state %s: %s", op.State, op.Err)
	}
	release, err := s.Applied(context.Background(), "web")
	if err != nil || release.Tag != "" || !strings.HasSuffix(release.Digest, "@"+keepDigest("b")) {
		t.Fatalf("release %s tag %q: %v", release.Digest, release.Tag, err)
	}
}

func TestKeepVersionRefusals(t *testing.T) {
	s := openStore(t)
	engine3 := &boundFake{}
	c := &Controller{rolloutHold: zeroTestRolloutHold(), Engine: engine3, Hosts: hostOf(engine3), Store: s, Environment: "test"}
	ctx := context.Background()
	actor := Actor{ID: "admin", Admin: true}
	for _, tc := range []struct {
		name     string
		req      Request
		want     string
		wantCode reason.Code
	}{
		{"never deployed", Request{DeployRequest: api.DeployRequest{RequestID: "a", App: "web", KeepVersion: true, Manifest: dockerManifest(nil)}}, "app web is not deployed yet: give --version web=REF", reason.DeployKeepNotDeployed},
		{"with a version", Request{DeployRequest: api.DeployRequest{RequestID: "b", App: "web", KeepVersion: true, Version: "v1", Manifest: dockerManifest(nil)}}, "keep_version and version are exclusive", reason.KeepVersionExclude},
		{"compose app", Request{DeployRequest: api.DeployRequest{RequestID: "c", App: "db", KeepVersion: true, Manifest: composeApp(false), ComposeFile: "services: {}\n"}}, "keep_version applies to an image app", reason.KeepVersionImage},
		{"other kind", Request{DeployRequest: api.DeployRequest{RequestID: "d", App: "web", Kind: "restart", KeepVersion: true, Manifest: dockerManifest(nil)}}, "keep_version applies to a deploy", reason.KeepVersionKind},
		{"adoption", Request{DeployRequest: api.DeployRequest{RequestID: "e", App: "web", Adopt: true, KeepVersion: true, Manifest: dockerManifest(nil)}}, "keep_version applies to a deploy", reason.KeepVersionKind},
		{"keep_digest alone", Request{DeployRequest: api.DeployRequest{RequestID: "f", App: "web", KeepDigest: keepDigest("a"), Manifest: dockerManifest(nil)}}, "keep_digest applies with keep_version", reason.KeepDigestAlone},
	} {
		t.Run(tc.name, func(t *testing.T) {
			_, _, err := admit(t, c, ctx, actor, tc.req)
			if r, ok := reason.From(err); !ok || r.Text() != tc.want || r.Code() != tc.wantCode {
				t.Fatalf("Admit error %v (reason %+v, %v), want %q (%q)", err, r, ok, tc.want, tc.wantCode)
			}
			tc.req.DryRun = true
			_, err = c.Plan(ctx, actor, tc.req)
			if r, ok := reason.From(err); !ok || r.Text() != tc.want || r.Code() != tc.wantCode {
				t.Fatalf("Plan error %v (reason %+v, %v), want %q (%q)", err, r, ok, tc.want, tc.wantCode)
			}
		})
	}
}

func TestKeepVersionIsAllowedOnAProtectedEnvironment(t *testing.T) {
	s := openStore(t)
	seedTaggedRelease(t, s, "current", keepDigest("b"), "v1.0.2")
	engine4 := &boundFake{}
	c := &Controller{rolloutHold: zeroTestRolloutHold(), Engine: engine4, Hosts: hostOf(engine4), Store: s, Environment: "test", Protected: true}
	op := runBound(t, s, c, Request{DeployRequest: api.DeployRequest{RequestID: "keep", App: "web", KeepVersion: true, Manifest: dockerManifest(nil)}})
	if op.State != "succeeded" {
		t.Fatalf("state %s: %s", op.State, op.Err)
	}
}

// TestKeepVersionStillRefusesAnImageOfAnotherRepository: the applied digest is checked against the manifest's image like any
// version.
func TestKeepVersionStillRefusesAnImageOfAnotherRepository(t *testing.T) {
	s := openStore(t)
	seedRelease(t, s, "current", "other/repo@"+keepDigest("b"))
	engine5 := &boundFake{}
	c := &Controller{Engine: engine5, Hosts: hostOf(engine5), Store: s, Environment: "test"}
	_, err := c.Plan(context.Background(), Actor{ID: "admin", Admin: true}, Request{DeployRequest: api.DeployRequest{RequestID: "plan", App: "web", KeepVersion: true, DryRun: true, Manifest: dockerManifest(nil)}})
	if err == nil || !strings.Contains(err.Error(), "image repository does not match app") {
		t.Fatalf("error %v", err)
	}
}

// TestKeepVersionIsPartOfTheRequestHash: the same request id with keep_version is the same request, and with a version in
// its place a different one.
func TestKeepVersionIsPartOfTheRequestHash(t *testing.T) {
	s := openDurableStore(t)
	seedRelease(t, s, "current", keepDigest("b"))
	engine6 := &boundFake{}
	c := &Controller{rolloutHold: zeroTestRolloutHold(), Engine: engine6, Hosts: hostOf(engine6), Store: s, Environment: "test"}
	ctx := context.Background()
	keep := Request{DeployRequest: api.DeployRequest{RequestID: "same", App: "web", KeepVersion: true, Manifest: dockerManifest(nil)}}
	op := runBound(t, s, c, keep)
	if op.State != "succeeded" {
		t.Fatalf("state %s: %s", op.State, op.Err)
	}
	again, created, err := admit(t, c, ctx, Actor{ID: "admin"}, keep)
	if err != nil || created || again.ID != op.ID {
		t.Fatalf("a retry of the same request: op %s created %v: %v", again.ID, created, err)
	}
	explicit := keep
	explicit.KeepVersion = false
	explicit.Version = keepDigest("b")
	if _, _, err = admit(t, c, ctx, Actor{ID: "admin"}, explicit); !errors.Is(err, state.ErrConflict) {
		t.Fatalf("the same id with a version: %v", err)
	}
	checked := keep
	applied, err := s.Applied(ctx, "web")
	if err != nil {
		t.Fatal(err)
	}
	checked.KeepDigest = applied.Digest
	if _, _, err = admit(t, c, ctx, Actor{ID: "admin"}, checked); !errors.Is(err, state.ErrConflict) {
		t.Fatalf("the same id with a keep_digest: %v", err)
	}
}

// TestKeepVersionWithTheAppliedDigestDeploysIt: a keep_digest equal to the digest the app runs changes nothing.
func TestKeepVersionWithTheAppliedDigestDeploysIt(t *testing.T) {
	s := openStore(t)
	seedTaggedRelease(t, s, "current", keepDigest("b"), "v1.0.2")
	engine7 := &boundFake{}
	c := &Controller{rolloutHold: zeroTestRolloutHold(), Engine: engine7, Hosts: hostOf(engine7), Store: s, Environment: "test"}
	m := dockerManifest(nil)
	plan, err := c.Plan(context.Background(), Actor{ID: "admin", Admin: true}, Request{DeployRequest: api.DeployRequest{RequestID: "plan", App: "web", KeepVersion: true, KeepDigest: keepDigest("b"), DryRun: true, Manifest: m}})
	if err != nil || !strings.HasSuffix(plan.Image, "@"+keepDigest("b")) {
		t.Fatalf("plan image %q: %v", plan.Image, err)
	}
	op := runBound(t, s, c, Request{DeployRequest: api.DeployRequest{RequestID: "keep", App: "web", KeepVersion: true, KeepDigest: keepDigest("b"), Manifest: m}})
	if op.State != "succeeded" {
		t.Fatalf("state %s: %s", op.State, op.Err)
	}
	release, err := s.Applied(context.Background(), "web")
	if err != nil || release.Tag != "v1.0.2" || !strings.HasSuffix(release.Digest, "@"+keepDigest("b")) || release.OperationID != op.ID {
		t.Fatalf("release %+v: %v", release, err)
	}
}

const keepDigestChanged = "app web changed since its version was read: it runs sha256:bbbbbbbbbbbb now, not sha256:aaaaaaaaaaaa; deploy it again"

// TestKeepVersionRefusesADigestThatChanged: the client read version a, another deploy made it b, and the request is refused
// at once, with nothing deployed.
func TestKeepVersionRefusesADigestThatChanged(t *testing.T) {
	s := openStore(t)
	engine8 := &boundFake{}
	c := &Controller{rolloutHold: zeroTestRolloutHold(), Engine: engine8, Hosts: hostOf(engine8), Store: s, Environment: "test"}
	m := dockerManifest(nil)
	// What a client reads is the applied release's digest, with its repository.
	seedRelease(t, s, "first", "example/web@"+keepDigest("a"))
	seedRelease(t, s, "second", "example/web@"+keepDigest("b"))
	applied, err := s.Applied(context.Background(), "web")
	if err != nil {
		t.Fatal(err)
	}
	seen := "example/web@" + keepDigest("a")
	req := Request{DeployRequest: api.DeployRequest{RequestID: "keep", App: "web", KeepVersion: true, KeepDigest: seen, Manifest: m}}
	if _, _, err = admit(t, c, context.Background(), Actor{ID: "admin"}, req); err == nil {
		t.Fatalf("Admit succeeded, want %q", keepDigestChanged)
	} else if r, ok := reason.From(err); !ok || r.Text() != keepDigestChanged || r.Code() != reason.DeployKeepChanged {
		t.Fatalf("Admit error %v (reason %+v, %v), want %q (%q)", err, r, ok, keepDigestChanged, reason.DeployKeepChanged)
	}
	req.DryRun = true
	if _, err = c.Plan(context.Background(), Actor{ID: "admin"}, req); err == nil {
		t.Fatalf("Plan succeeded, want %q", keepDigestChanged)
	} else if r, ok := reason.From(err); !ok || r.Text() != keepDigestChanged || r.Code() != reason.DeployKeepChanged {
		t.Fatalf("Plan error %v (reason %+v, %v), want %q (%q)", err, r, ok, keepDigestChanged, reason.DeployKeepChanged)
	}
	if after, err := s.Applied(context.Background(), "web"); err != nil || after.ID != applied.ID {
		t.Fatalf("a release was recorded: %+v: %v", after, err)
	}
}

// TestKeepVersionRefusesAtExecuteWhenTheAppChangedAfterStart: the digest was current when the request was admitted, and
// another deploy landed before it ran. The operation fails with what changed, not with the generic preflight text.
func TestKeepVersionRefusesAtExecuteWhenTheAppChangedAfterStart(t *testing.T) {
	s := openStore(t)
	seedRelease(t, s, "first", keepDigest("a"))
	seedRelease(t, s, "second", keepDigest("b"))
	op, _, err := s.Admit(context.Background(), state.Admission{RequestID: "keep", ActorID: "admin", Kind: "deploy", App: "web", PublicRequest: []byte(`{}`)})
	if err != nil {
		t.Fatal(err)
	}
	engine9 := &boundFake{}
	c := &Controller{Engine: engine9, Hosts: hostOf(engine9), Store: s, Environment: "test"}
	c.execute(context.Background(), op, Actor{ID: "admin"}, Request{DeployRequest: api.DeployRequest{RequestID: "keep", App: "web", KeepVersion: true, KeepDigest: keepDigest("a"), Manifest: dockerManifest(nil)}})
	got, err := s.Operation(context.Background(), op.ID)
	const wantStep = "deploy failed before the rollout: version selection"
	if err != nil || got.State != "failed" || got.Err != keepDigestChanged || got.Reason != wantStep {
		t.Fatalf("operation %+v: %v (want err %q, reason %q)", got, err, keepDigestChanged, wantStep)
	}
	if got.Public.Category().Code() != reason.DeployKeepChanged || got.Public.Reason().Code() != reason.DeployVersion {
		t.Fatalf("Public = (%q, %q), want (%q, %q)", got.Public.Category().Code(), got.Public.Reason().Code(), reason.DeployKeepChanged, reason.DeployVersion)
	}
	if cat, exp := OperationMessages(got); cat != keepDigestChanged || exp != wantStep {
		t.Fatalf("GET OperationMessages = (%q, %q), want (%q, %q)", cat, exp, keepDigestChanged, wantStep)
	}
	if !PublicMessage(got.Err) {
		t.Fatalf("%q would not be shown to a client", got.Err)
	}
}

func TestShortDigestKeepsSha256AndTwelveHexCharacters(t *testing.T) {
	for in, want := range map[string]string{
		keepDigest("a"): "sha256:aaaaaaaaaaaa",
		"docker.io/library/nginx@" + keepDigest("b"): "sha256:bbbbbbbbbbbb",
		"1.4.2":        "1.4.2",
		"sha256:short": "sha256:short",
	} {
		if got := ShortDigest(in); got != want {
			t.Errorf("ShortDigest(%q) = %q, want %q", in, got, want)
		}
	}
}
