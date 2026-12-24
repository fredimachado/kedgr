package agent

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"kedgr/internal/api"
	"kedgr/internal/deploy"
	"kedgr/internal/state"
)

func (f *approvalFixture) keyBytes() []byte {
	f.t.Helper()
	b, err := os.ReadFile(filepath.Join(f.dir, "key"))
	if err != nil {
		f.t.Fatal(err)
	}
	return b
}

func TestKeyRotateRefusesACaseVariantDryRun(t *testing.T) {
	f := newApprovalFixture(t, false, nil)
	before := f.keyBytes()
	w := f.call("POST", "/key/rotate", apAdminToken, `{"dry_run":true,"DRY_RUN":false}`)
	if w.Code != 400 || strings.TrimSpace(w.Body.String()) != `{"code":"bad_request","message":"invalid request"}` || !bytes.Equal(before, f.keyBytes()) {
		t.Fatalf("rotate: %d %s key changed=%v", w.Code, w.Body.String(), !bytes.Equal(before, f.keyBytes()))
	}
}

func TestOnlyAnAdminPersonRotatesTheStateKey(t *testing.T) {
	for _, protected := range []bool{false, true} {
		f := newApprovalFixtureWithOpener(t, protected, nil, state.Open)
		before, id := f.keyBytes(), f.s.KeyID()
		for token, want := range map[string]int{apReadToken: 403, apDeployToken: 403, apAgentRead: 403, apAgentDeploy: 403, apAgentAdmin: 403} {
			w := f.call("POST", "/key/rotate", token, `{}`)
			if w.Code != want {
				t.Errorf("protected=%v token %s: %d %s", protected, token[:12], w.Code, w.Body.String())
			}
			if token == apAgentAdmin && !strings.Contains(w.Body.String(), "an agent token cannot rotate the state key") {
				t.Errorf("protected=%v: an agent token was refused for another reason: %s", protected, w.Body.String())
			}
		}
		if got, _ := f.s.Approvals(context.Background(), "", f.now); len(got) != 0 {
			t.Fatalf("protected=%v: a refused rotation was held: %+v", protected, got)
		}
		if f.s.KeyID() != id || !bytes.Equal(f.keyBytes(), before) {
			t.Fatalf("protected=%v: a refused rotation changed the key", protected)
		}
		if w := f.call("GET", "/key/rotate", apAdminToken, ""); w.Code != http.StatusMethodNotAllowed {
			t.Errorf("GET: %d", w.Code)
		}

		w := f.call("POST", "/key/rotate", apAdminToken, `{}`)
		var rep api.KeyRotation
		if w.Code != http.StatusOK || json.Unmarshal(w.Body.Bytes(), &rep) != nil {
			t.Fatalf("protected=%v: admin: %d %s", protected, w.Code, w.Body.String())
		}
		if rep.OldKeyID != id || rep.NewKeyID != f.s.KeyID() || rep.NewKeyID == id || rep.KeyFile != filepath.Join(f.dir, "key") || rep.DryRun {
			t.Fatalf("report %+v (old key %s)", rep, id)
		}
		if bytes.Equal(f.keyBytes(), before) {
			t.Fatal("the key file is the old key")
		}
		if strings.Contains(w.Body.String(), string(f.keyBytes())) {
			t.Fatal("the answer holds the key")
		}
		var audited bool
		for _, line := range f.audit() {
			audited = audited || line == "alice key_rotate succeeded"
		}
		if !audited {
			t.Fatalf("audit: %v", f.audit())
		}
	}
}

func TestRotateKeyDryRunChangesNothing(t *testing.T) {
	f := newApprovalFixture(t, false, nil)
	if w := f.call("POST", "/secrets", apAdminToken, `{"name":"A","value":"v"}`); w.Code != http.StatusOK {
		t.Fatal(w.Body.String())
	}
	before, id := f.keyBytes(), f.s.KeyID()
	w := f.call("POST", "/key/rotate", apAdminToken, `{"dry_run":true}`)
	var rep api.KeyRotation
	if w.Code != http.StatusOK || json.Unmarshal(w.Body.Bytes(), &rep) != nil {
		t.Fatalf("dry run: %d %s", w.Code, w.Body.String())
	}
	if !rep.DryRun || rep.OldKeyID != id || rep.NewKeyID != "" || rep.Values != 2 {
		t.Fatalf("dry run report %+v", rep)
	}
	if f.s.KeyID() != id || !bytes.Equal(f.keyBytes(), before) {
		t.Fatal("a dry run changed the key")
	}
	if _, err := os.Stat(filepath.Join(f.dir, "key.prev")); !os.IsNotExist(err) {
		t.Fatalf("a dry run kept a previous key: %v", err)
	}
}

func TestRotateKeyIsRefusedWhileTheEnvironmentIsLocked(t *testing.T) {
	f := newApprovalFixtureWithOpener(t, false, nil, state.Open)
	if w := f.call("POST", "/lock/acquire", apAdminToken, `{"message":"freeze"}`); w.Code != http.StatusOK {
		t.Fatal(w.Body.String())
	}
	id := f.s.KeyID()
	w := f.call("POST", "/key/rotate", apAdminToken, `{}`)
	if w.Code != http.StatusConflict || !strings.Contains(w.Body.String(), "the state key cannot be rotated while an operation runs or the deploy lock is held") {
		t.Fatalf("rotate while locked: %d %s", w.Code, w.Body.String())
	}
	if f.s.KeyID() != id {
		t.Fatal("a refused rotation changed the key")
	}
}

// keyRotationIncomplete is the agent's fixed answer while the state key files are not settled. It promises no restart outcome,
// because it covers a <key>.next that the agent settles when it starts and one whose rotation may not have committed.
const keyRotationIncomplete = `{"code":"key_rotation_incomplete","message":"the state key files are not settled; keep the key file and any .next file beside it as they are, and check which key the state is sealed with before restarting the agent"}`

// A <key>.next beside the key file belongs to a rotation the agent has not settled. A rotation and its dry run are refused
// with the fixed key_rotation_incomplete answer, and the files stay as they are.
func TestRotateKeyIsRefusedWhileItsKeyFilesAreUnsettled(t *testing.T) {
	f := newApprovalFixtureWithOpener(t, false, nil, state.Open)
	next := filepath.Join(f.dir, "key"+state.KeyNextSuffix)
	staged := bytes.Repeat([]byte{7}, 32)
	if err := os.WriteFile(next, staged, 0600); err != nil {
		t.Fatal(err)
	}
	before, id := f.keyBytes(), f.s.KeyID()
	for _, body := range []string{`{}`, `{"dry_run":true}`} {
		w := f.call("POST", "/key/rotate", apAdminToken, body)
		if w.Code != http.StatusInternalServerError || strings.TrimSpace(w.Body.String()) != keyRotationIncomplete {
			t.Fatalf("rotate %s: %d %s", body, w.Code, w.Body.String())
		}
	}
	if got, err := os.ReadFile(next); err != nil || !bytes.Equal(got, staged) {
		t.Fatalf("the refused rotation changed the next key: %v", err)
	}
	if f.s.KeyID() != id || !bytes.Equal(f.keyBytes(), before) {
		t.Fatal("the refused rotation changed the key")
	}
	if _, err := os.Stat(filepath.Join(f.dir, "key.prev")); !os.IsNotExist(err) {
		t.Fatalf("the refused rotation wrote a previous key: %v", err)
	}
}

// A commit that reports an error may have applied, so the rotation keeps <key>.next, which can hold the only copy of the key
// in use. The answer is key_rotation_incomplete, which tells the operator to keep it, not the generic failure.
func TestRotateKeyWithAFailedCommitAnswersKeyRotationIncomplete(t *testing.T) {
	f := newApprovalFixtureWithOpener(t, false, nil, state.Open)
	f.s.FailRotationCommitForTest(errors.New("the answer to the commit was lost"))
	w := f.call("POST", "/key/rotate", apAdminToken, `{}`)
	if w.Code != http.StatusInternalServerError || strings.TrimSpace(w.Body.String()) != keyRotationIncomplete {
		t.Fatalf("rotate with a failed commit: %d %s", w.Code, w.Body.String())
	}
	if _, err := os.Stat(filepath.Join(f.dir, "key"+state.KeyNextSuffix)); err != nil {
		t.Fatalf("the next key was not kept: %v", err)
	}
}

// After such a commit the store seals nothing until the agent restarts. Every request that stores a secret is refused with
// what the operator must do, and nothing is stored or held.
func TestAFailedRotationCommitRefusesToStoreSecrets(t *testing.T) {
	f := newApprovalFixtureWithOpener(t, true, nil, state.Open)
	f.s.FailRotationCommitForTest(errors.New("the answer to the commit was lost"))
	if w := f.call("POST", "/key/rotate", apAdminToken, `{}`); w.Code != http.StatusInternalServerError {
		t.Fatalf("rotate with a failed commit: %d %s", w.Code, w.Body.String())
	}
	for path, body := range map[string]string{
		"/secrets":          `{"name":"A","value":"v"}`,
		"/secrets/import":   `{"secrets":[{"name":"A","value":"v"}]}`,
		"/secrets/generate": `{"name":"A"}`,
	} {
		w := f.call("POST", path, apAdminToken, body)
		if w.Code != http.StatusInternalServerError || strings.TrimSpace(w.Body.String()) != keyRotationIncomplete {
			t.Errorf("%s: %d %s", path, w.Code, w.Body.String())
		}
	}
	if w := f.call("POST", "/secrets", apAgentAdmin, `{"name":"A","value":"v"}`); w.Code != http.StatusServiceUnavailable {
		t.Errorf("a request to hold: %d %s", w.Code, w.Body.String())
	}
	if got, err := f.s.Secrets(t.Context()); err != nil || len(got) != 0 {
		t.Errorf("a refused secret was stored: %+v %v", got, err)
	}
	if got, err := f.s.Approvals(t.Context(), "", f.now); err != nil || len(got) != 0 {
		t.Errorf("a refused request was held: %+v %v", got, err)
	}
}

func TestDoctorReportsTheActiveKeyIDAcrossRotation(t *testing.T) {
	f := newApprovalFixtureWithOpener(t, false, nil, state.Open)
	doctor := func() string {
		t.Helper()
		w := f.call("GET", "/doctor", apReadToken, "")
		var report struct {
			KeyID string `json:"key_id"`
		}
		if w.Code != http.StatusOK || json.Unmarshal(w.Body.Bytes(), &report) != nil {
			t.Fatalf("doctor: %d %s", w.Code, w.Body.String())
		}
		return report.KeyID
	}
	before, oldStoreID := doctor(), f.s.KeyID()
	w := f.call("POST", "/key/rotate", apAdminToken, `{}`)
	var rotation api.KeyRotation
	if w.Code != http.StatusOK || json.Unmarshal(w.Body.Bytes(), &rotation) != nil {
		t.Fatalf("rotate: %d %s", w.Code, w.Body.String())
	}
	after, newStoreID := doctor(), f.s.KeyID()
	if rotation.OldKeyID == "" || rotation.NewKeyID == "" || rotation.OldKeyID == rotation.NewKeyID ||
		before != oldStoreID || before != rotation.OldKeyID || after != newStoreID || after != rotation.NewKeyID {
		t.Fatalf("doctor IDs %q -> %q, rotation IDs %q -> %q, store IDs %q -> %q", before, after, rotation.OldKeyID, rotation.NewKeyID, oldStoreID, newStoreID)
	}
}

func TestDoctorSaysWhenAPreviousStateKeyIsKept(t *testing.T) {
	e, _ := doctorDocker(t, map[string]string{"demo": attachableOverlay})
	s := openIngressStoreWithOpener(t, state.Open)
	recordRelease(t, s, "release-key", monitoredManifest(""))
	h := NewDeploymentHandler(monitoringConfig(""), e, nil, &deploy.Controller{Store: s, Environment: "lab"})
	if c, ok := findCheck(doctorChecks(t, h), "state_key"); ok {
		t.Fatalf("a state that was never rotated reports its key: %+v", c)
	}
	if _, err := s.RotateKey(context.Background(), state.Actor{ID: "admin", Name: "admin"}, false); err != nil {
		t.Fatal(err)
	}
	c, ok := findCheck(doctorChecks(t, h), "state_key")
	if !ok || !c.OK || c.Critical || c.Detail != "previous key kept until the next state snapshot succeeds" {
		t.Fatalf("after a rotation: %+v found %v", c, ok)
	}
}
