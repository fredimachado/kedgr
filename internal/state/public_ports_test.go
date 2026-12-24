package state

import (
	"errors"
	"maps"
	"testing"
)

// claimedClusterStore is a store claimed by the cluster's owner, with its directory and key so a test can reopen it.
func claimedClusterStore(t *testing.T) (s *Store, dir, key string) {
	t.Helper()
	s, dir, key = testStoreEnv(t, ClusterEnvironment)
	if err := s.Claim(t.Context(), ClusterProject); err != nil {
		t.Fatal(err)
	}
	return s, dir, key
}

func reopenStore(t *testing.T, s *Store, dir, key string) *Store {
	t.Helper()
	if err := s.Close(); err != nil {
		t.Fatal(err)
	}
	reopened, err := Open(dir, key, ClusterEnvironment)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { reopened.Close() })
	return reopened
}

func wantAccepted(t *testing.T, s *Store, keys ...string) {
	t.Helper()
	want := map[string]bool{}
	for _, k := range keys {
		want[k] = true
	}
	got, err := s.AcceptedPublicPorts(t.Context())
	if err != nil || got == nil || !maps.Equal(got, want) {
		t.Fatalf("accepted public ports = %v, error %v, want %v", got, err, want)
	}
}

// Only a store claimed for the cluster's project and environment reads or replaces the accepted set: an environment's
// store refuses even when its recorded owner is the cluster, and so do a cluster store of another project and an
// unclaimed one.
func TestAcceptedPublicPortsRequireClusterOwner(t *testing.T) {
	ctx := t.Context()
	environment, _, _ := testStore(t)
	if _, err := environment.db.ExecContext(ctx, `INSERT INTO metadata VALUES('project',?),('environment',?)`,
		[]byte(ClusterProject), []byte(ClusterEnvironment)); err != nil {
		t.Fatal(err)
	}
	otherProject, _, _ := testStoreEnv(t, ClusterEnvironment)
	if err := otherProject.Claim(ctx, "alpha"); err != nil {
		t.Fatal(err)
	}
	unclaimed, _, _ := testStoreEnv(t, ClusterEnvironment)
	for name, s := range map[string]*Store{"environment": environment, "alpha/cluster": otherProject, "unclaimed": unclaimed} {
		if err := s.ReplaceAcceptedPublicPorts(ctx, []string{"tcp/5432/0.0.0.0/host"}); err == nil {
			t.Errorf("%s: ReplaceAcceptedPublicPorts succeeded, want a refusal", name)
		}
		if got, err := s.AcceptedPublicPorts(ctx); err == nil || got != nil {
			t.Errorf("%s: AcceptedPublicPorts = %v, error %v, want a refusal", name, got, err)
		}
		var rows int
		if err := s.db.QueryRowContext(ctx, `SELECT count(*) FROM accepted_public_ports`).Scan(&rows); err != nil || rows != 0 {
			t.Errorf("%s: accepted_public_ports rows = %d, error %v, want 0", name, rows, err)
		}
	}
	var owner *OwnerError
	if err := otherProject.ReplaceAcceptedPublicPorts(ctx, nil); !errors.As(err, &owner) {
		t.Errorf("alpha/cluster ReplaceAcceptedPublicPorts = %v, want an OwnerError", err)
	}
	if _, err := unclaimed.AcceptedPublicPorts(ctx); !errors.Is(err, ErrNoOwner) {
		t.Errorf("unclaimed AcceptedPublicPorts = %v, want ErrNoOwner", err)
	}
}

func TestAcceptedPublicPortsReplaceAndClear(t *testing.T) {
	ctx := t.Context()
	s, dir, key := claimedClusterStore(t)
	const a, b, c = "tcp/22/0.0.0.0/host", "tcp/6501/0.0.0.0/host", "tcp/8080/::/published"
	wantAccepted(t, s)
	for range 2 {
		if err := s.ReplaceAcceptedPublicPorts(ctx, []string{a, b}); err != nil {
			t.Fatal(err)
		}
		wantAccepted(t, s, a, b)
	}
	if err := s.ReplaceAcceptedPublicPorts(ctx, []string{b, c}); err != nil {
		t.Fatal(err)
	}
	wantAccepted(t, s, b, c)
	if err := s.PutCheck(ctx, CheckState{Name: "public_ports", State: "warning", DeliveredKeys: []string{a}}); err != nil {
		t.Fatal(err)
	}
	if err := s.DeleteCheck(ctx, "public_ports"); err != nil {
		t.Fatal(err)
	}
	wantAccepted(t, s, b, c)
	for name, keys := range map[string][]string{
		"empty key":     {a, ""},
		"repeated key":  {a, a},
		"invalid UTF-8": {a + "\xff"},
	} {
		if err := s.ReplaceAcceptedPublicPorts(ctx, keys); err == nil {
			t.Errorf("%s: ReplaceAcceptedPublicPorts accepted %q", name, keys)
		}
	}
	s = reopenStore(t, s, dir, key)
	wantAccepted(t, s, b, c)
	if err := s.ReplaceAcceptedPublicPorts(ctx, nil); err != nil {
		t.Fatal(err)
	}
	wantAccepted(t, s)
	s = reopenStore(t, s, dir, key)
	wantAccepted(t, s)
	if err := s.ReplaceAcceptedPublicPorts(ctx, []string{"café", "port\uFFFD"}); err != nil {
		t.Fatalf("valid UTF-8 accepted keys: %v", err)
	}
	wantAccepted(t, s, "café", "port\uFFFD")
}

// A replacement that fails after deleting the old set leaves the old set in place.
func TestAcceptedPublicPortsRollback(t *testing.T) {
	ctx := t.Context()
	s, dir, key := claimedClusterStore(t)
	const a, b, c = "tcp/22/0.0.0.0/host", "tcp/6501/0.0.0.0/host", "tcp/8080/::/published"
	if err := s.ReplaceAcceptedPublicPorts(ctx, []string{a, b}); err != nil {
		t.Fatal(err)
	}
	if _, err := s.db.ExecContext(ctx, `CREATE TRIGGER refuse_c BEFORE INSERT ON accepted_public_ports
		WHEN NEW.exposure='`+c+`' BEGIN SELECT RAISE(ABORT, 'refused by the test'); END`); err != nil {
		t.Fatal(err)
	}
	if err := s.ReplaceAcceptedPublicPorts(ctx, []string{b, c}); err == nil {
		t.Fatal("replacement through the refusing trigger succeeded")
	}
	if _, err := s.db.ExecContext(ctx, `DROP TRIGGER refuse_c`); err != nil {
		t.Fatal(err)
	}
	s = reopenStore(t, s, dir, key)
	wantAccepted(t, s, a, b)
}

// Each agent's cluster store holds its own server's acceptance.
func TestAcceptedPublicPortsStayWithTheirServer(t *testing.T) {
	ctx := t.Context()
	first, _, _ := claimedClusterStore(t)
	second, _, _ := claimedClusterStore(t)
	const exposure = "tcp/5432/0.0.0.0/host"
	if err := first.ReplaceAcceptedPublicPorts(ctx, []string{exposure}); err != nil {
		t.Fatal(err)
	}
	wantAccepted(t, first, exposure)
	wantAccepted(t, second)
}
