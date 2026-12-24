package state

import (
	"bytes"
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"reflect"
	"slices"
	"strings"
	"testing"
	"time"

	"kedgr/internal/cloudflare"
	"kedgr/internal/manifest"
)

func cfToken(id, accountID string, zoneIDs []string, expiresAt *time.Time) CloudflareToken {
	policies := []cloudflare.Policy{
		{Resource: "com.cloudflare.api.account." + accountID, GroupIDs: []string{"grp-tunnel-write"}},
	}
	for _, z := range zoneIDs {
		policies = append(policies, cloudflare.Policy{
			Resource: "com.cloudflare.api.account.zone." + z,
			GroupIDs: []string{"grp-dns-write", "grp-zone-read"},
		})
	}
	policy := cloudflare.CredentialPolicy{
		AccountID: accountID,
		Policies:  policies,
	}
	return CloudflareToken{
		ID:             id,
		Name:           "kedgr-shop-prod-" + id,
		AccountID:      accountID,
		ClientID:       "client-test-1",
		CreatedByKedgr: true,
		ZoneIDs:        slices.Clone(zoneIDs),
		Policy:         policy,
		PolicyHash:     policy.Hash(),
		ExpiresAt:      expiresAt,
		CreatedAt:      time.Date(2026, 12, 18, 10, 0, 0, 0, time.UTC),
	}
}

func openStoreEnv(t *testing.T, dir, keyFile, env string) *Store {
	t.Helper()
	s, err := Open(dir, keyFile, env)
	if err != nil {
		t.Fatalf("open env %s: %v", env, err)
	}
	t.Cleanup(func() { s.Close() })
	return s
}

func TestCloudflareUpgradeNeverAdoptsManualSecret(t *testing.T) {
	ctx := t.Context()
	dir, keyFile := frozenState(t, "testdata/schema-v33.sql")
	rawKey, err := os.ReadFile(keyFile)
	if err != nil {
		t.Fatal(err)
	}
	sk, err := newStateKey(rawKey)
	if err != nil {
		t.Fatal(err)
	}
	sealed, err := sealWith(sk, "test", secretRecord("CLOUDFLARE_API_TOKEN", ""), []byte("manual-v33-token"))
	if err != nil {
		t.Fatal(err)
	}
	db, err := sql.Open("sqlite", filepath.Join(dir, "state.db"))
	if err != nil {
		t.Fatal(err)
	}
	if _, err := db.ExecContext(ctx, `INSERT INTO secrets VALUES('test','CLOUDFLARE_API_TOKEN','',?);
		INSERT INTO ingress VALUES('test','acct-1','CLOUDFLARE_API_TOKEN','tun-1','demo-test',1,1000);
		INSERT INTO ingress_routes VALUES('test','app.example.com','web','http','http://svc:80','zone-1','rec-1',1,1,'');`, sealed); err != nil {
		db.Close()
		t.Fatal(err)
	}
	if err := db.Close(); err != nil {
		t.Fatal(err)
	}

	s, err := Open(dir, keyFile, "test")
	if err != nil {
		t.Fatalf("upgrade v33: %v", err)
	}
	defer s.Close()

	cred, err := s.CloudflareCredential(ctx)
	if err != nil {
		t.Fatalf("CloudflareCredential after upgrade: %v", err)
	}
	if cred.Revision != 0 || cred.Current != nil || cred.Previous != nil || cred.SecretName != "" || cred.AttemptID != "" {
		t.Fatalf("upgraded manual secret was adopted: %+v", cred)
	}
	ing, err := s.Ingress(ctx)
	if err != nil || ing.AccountID != "acct-1" || ing.APITokenSecret != "CLOUDFLARE_API_TOKEN" || ing.TunnelID != "tun-1" {
		t.Fatalf("ingress after upgrade: %+v %v", ing, err)
	}
	routes, err := s.IngressRoutes(ctx, "")
	if err != nil || len(routes) != 1 || routes[0].Hostname != "app.example.com" {
		t.Fatalf("routes after upgrade: %+v %v", routes, err)
	}
	if _, got, err := s.Secret(ctx, "CLOUDFLARE_API_TOKEN"); err != nil || string(got) != "manual-v33-token" {
		t.Fatalf("manual secret via ordinary Secret: %q %v", got, err)
	}
	actor := Actor{ID: "admin", Name: "Alice", Remote: "127.0.0.1:1"}
	if err := s.PutSecret(ctx, actor, SecretInfo{Name: "CLOUDFLARE_API_TOKEN"}, []byte("manual-updated")); err != nil {
		t.Fatalf("ordinary PutSecret on upgraded manual secret: %v", err)
	}
	if _, got, err := s.Secret(ctx, "CLOUDFLARE_API_TOKEN"); err != nil || string(got) != "manual-updated" {
		t.Fatalf("updated manual secret: %q %v", got, err)
	}
}

func TestCloudflareInstallValueAndMetadataAtomic(t *testing.T) {
	ctx := t.Context()
	s, _, _ := testStoreEnv(t, "prod")
	actor := Actor{ID: "admin", Name: "Alice", Remote: "127.0.0.1:1"}

	if err := s.PutSecret(ctx, actor, SecretInfo{Name: "CLOUDFLARE_API_TOKEN"}, []byte("manual-original")); err != nil {
		t.Fatal(err)
	}
	// Trigger fires on cloudflare_credentials write, AFTER putSecretTx has written secrets.
	if _, err := s.db.ExecContext(ctx, `CREATE TRIGGER fail_cf_insert BEFORE INSERT ON cloudflare_credentials BEGIN SELECT RAISE(ABORT, 'injected insert failure'); END`); err != nil {
		t.Fatal(err)
	}
	tok1 := cfToken("tok-1", "acct-1", []string{"zone-1"}, nil)
	err := s.InstallCloudflareCredential(ctx, actor, CloudflareChange{
		SecretName:       "CLOUDFLARE_API_TOKEN",
		ExpectedRevision: 0,
		AttemptID:        "att-1",
		Candidate:        tok1,
	}, []byte("managed-v1"))
	if err == nil {
		t.Fatal("install with injected metadata insert failure succeeded")
	}
	if _, err := s.db.ExecContext(ctx, `DROP TRIGGER fail_cf_insert`); err != nil {
		t.Fatal(err)
	}
	// Neither secret value nor metadata may have changed.
	if _, val, err := s.Secret(ctx, "CLOUDFLARE_API_TOKEN"); err != nil || string(val) != "manual-original" {
		t.Fatalf("secret after failed atomic insert: %q %v, want manual-original", val, err)
	}
	cred, err := s.CloudflareCredential(ctx)
	if err != nil || cred.Revision != 0 || cred.Current != nil || cred.Previous != nil {
		t.Fatalf("metadata after failed atomic insert: %+v %v", cred, err)
	}
	// Now install cleanly.
	if err := s.InstallCloudflareCredential(ctx, actor, CloudflareChange{
		SecretName:       "CLOUDFLARE_API_TOKEN",
		ExpectedRevision: 0,
		AttemptID:        "att-1",
		Candidate:        tok1,
	}, []byte("managed-v1")); err != nil {
		t.Fatalf("initial install: %v", err)
	}
	// Inject failure on UPDATE during replacement.
	if _, err := s.db.ExecContext(ctx, `CREATE TRIGGER fail_cf_update BEFORE UPDATE ON cloudflare_credentials BEGIN SELECT RAISE(ABORT, 'injected update failure'); END`); err != nil {
		t.Fatal(err)
	}
	tok2 := cfToken("tok-2", "acct-1", []string{"zone-1"}, nil)
	if err := s.InstallCloudflareCredential(ctx, actor, CloudflareChange{
		SecretName:       "CLOUDFLARE_API_TOKEN",
		ExpectedRevision: 1,
		AttemptID:        "att-2",
		Candidate:        tok2,
	}, []byte("managed-v2")); err == nil {
		t.Fatal("replacement with injected metadata update failure succeeded")
	}
	if _, err := s.db.ExecContext(ctx, `DROP TRIGGER fail_cf_update`); err != nil {
		t.Fatal(err)
	}
	if _, val, err := s.CloudflareSecret(ctx, "CLOUDFLARE_API_TOKEN"); err != nil || string(val) != "managed-v1" {
		t.Fatalf("secret after failed atomic replacement: %q %v, want managed-v1", val, err)
	}
	cred, err = s.CloudflareCredential(ctx)
	if err != nil || cred.Revision != 1 || cred.Current == nil || cred.Current.ID != "tok-1" || cred.Previous != nil {
		t.Fatalf("metadata after failed atomic replacement: %+v %v", cred, err)
	}
}

func TestCloudflareRevisionAndAttemptIdempotence(t *testing.T) {
	ctx := t.Context()
	s, dir, key := testStoreEnv(t, "prod")
	actor := Actor{ID: "admin", Name: "Alice", Remote: "127.0.0.1:1"}

	tokA := cfToken("tok-a", "acct-1", []string{"zone-1"}, nil)
	tokB := cfToken("tok-b", "acct-1", []string{"zone-1"}, nil)
	changeA := CloudflareChange{SecretName: "CLOUDFLARE_API_TOKEN", ExpectedRevision: 0, AttemptID: "att-a", Candidate: tokA}
	changeB := CloudflareChange{SecretName: "CLOUDFLARE_API_TOKEN", ExpectedRevision: 0, AttemptID: "att-b", Candidate: tokB}

	if err := s.InstallCloudflareCredential(ctx, actor, changeA, []byte("val-a")); err != nil {
		t.Fatalf("writer A install: %v", err)
	}
	// Competing writer B sharing ExpectedRevision 0 must fail.
	if err := s.InstallCloudflareCredential(ctx, actor, changeB, []byte("val-b")); !errors.Is(err, ErrConflict) {
		t.Fatalf("stale writer B error = %v, want ErrConflict", err)
	}
	// Winning writer A replaying the exact same attempt is idempotent.
	auditBefore, err := s.AuditLog(ctx, 50)
	if err != nil {
		t.Fatal(err)
	}
	if err := s.InstallCloudflareCredential(ctx, actor, changeA, []byte("val-a")); err != nil {
		t.Fatalf("winning replay: %v", err)
	}
	auditAfter, err := s.AuditLog(ctx, 50)
	if err != nil {
		t.Fatal(err)
	}
	if len(auditAfter) != len(auditBefore) {
		t.Fatalf("idempotent replay wrote %d extra audit rows", len(auditAfter)-len(auditBefore))
	}
	cred, err := s.CloudflareCredential(ctx)
	if err != nil || cred.Revision != 1 || cred.AttemptID != "att-a" || cred.Current == nil || cred.Current.ID != "tok-a" || cred.Previous != nil {
		t.Fatalf("state after replay: %+v %v", cred, err)
	}
	// Same attempt ID with a different value or different candidate must be refused.
	if err := s.InstallCloudflareCredential(ctx, actor, changeA, []byte("val-different")); !errors.Is(err, ErrConflict) {
		t.Fatalf("same attempt with different value = %v, want ErrConflict", err)
	}
	changeAMutated := changeA
	changeAMutated.Candidate = tokB
	if err := s.InstallCloudflareCredential(ctx, actor, changeAMutated, []byte("val-a")); !errors.Is(err, ErrConflict) {
		t.Fatalf("same attempt with different candidate = %v, want ErrConflict", err)
	}

	// Replacement competition at revision 1 and idempotent replay while Previous is set.
	tokC := cfToken("tok-c", "acct-1", []string{"zone-1", "zone-2"}, nil)
	tokD := cfToken("tok-d", "acct-1", []string{"zone-1"}, nil)
	changeC := CloudflareChange{SecretName: "CLOUDFLARE_API_TOKEN", ExpectedRevision: 1, AttemptID: "att-c", Candidate: tokC}
	changeD := CloudflareChange{SecretName: "CLOUDFLARE_API_TOKEN", ExpectedRevision: 1, AttemptID: "att-d", Candidate: tokD}
	if err := s.InstallCloudflareCredential(ctx, actor, changeC, []byte("val-c")); err != nil {
		t.Fatalf("writer C replacement: %v", err)
	}
	if err := s.InstallCloudflareCredential(ctx, actor, changeD, []byte("val-d")); !errors.Is(err, ErrConflict) {
		t.Fatalf("stale writer D replacement = %v, want ErrConflict", err)
	}
	if err := s.InstallCloudflareCredential(ctx, actor, changeC, []byte("val-c")); err != nil {
		t.Fatalf("replacement winning replay: %v", err)
	}
	cred, err = s.CloudflareCredential(ctx)
	if err != nil || cred.Revision != 2 || cred.Current == nil || cred.Current.ID != "tok-c" || cred.Previous == nil || cred.Previous.ID != "tok-a" {
		t.Fatalf("state after replacement replay: %+v %v", cred, err)
	}

	// Second environment in the same database has independent revision and metadata.
	if err := s.Close(); err != nil {
		t.Fatal(err)
	}
	staging := openStoreEnv(t, dir, key, "staging")
	tokStaging := cfToken("tok-staging", "acct-2", []string{"zone-s"}, nil)
	if err := staging.InstallCloudflareCredential(ctx, actor, CloudflareChange{
		SecretName:       "CLOUDFLARE_API_TOKEN",
		ExpectedRevision: 0,
		AttemptID:        "att-staging",
		Candidate:        tokStaging,
	}, []byte("val-staging")); err != nil {
		staging.Close()
		t.Fatalf("staging install: %v", err)
	}
	if err := staging.Close(); err != nil {
		t.Fatal(err)
	}
	prod := openStoreEnv(t, dir, key, "prod")
	defer prod.Close()
	cred, err = prod.CloudflareCredential(ctx)
	if err != nil || cred.Revision != 2 || cred.Current == nil || cred.Current.ID != "tok-c" || cred.Previous == nil || cred.Previous.ID != "tok-a" {
		t.Fatalf("prod state after staging write: %+v %v", cred, err)
	}
	if _, val, err := prod.CloudflareSecret(ctx, "CLOUDFLARE_API_TOKEN"); err != nil || string(val) != "val-c" {
		t.Fatalf("prod value after staging write: %q %v", val, err)
	}
}

func TestCloudflareNullableCredentialTransitions(t *testing.T) {
	ctx := t.Context()
	s, _, _ := testStoreEnv(t, "prod")
	actor := Actor{ID: "admin", Name: "Alice", Remote: "127.0.0.1:1"}

	// State 1: (Absent, Absent), Revision 0.
	cred, err := s.CloudflareCredential(ctx)
	if err != nil || cred.Revision != 0 || cred.Current != nil || cred.Previous != nil {
		t.Fatalf("initial state: %+v %v", cred, err)
	}
	if err := s.DetachCloudflareCredential(ctx, actor, 1, "att-d0"); !errors.Is(err, ErrConflict) {
		t.Fatalf("detach without credential = %v, want ErrConflict", err)
	}
	if err := s.FinishCloudflareRetirement(ctx, actor, 1, "tok-1"); !errors.Is(err, ErrConflict) {
		t.Fatalf("retire without credential = %v, want ErrConflict", err)
	}
	// Reserved tunnel token name and registry secrets cannot become managed credentials.
	tok1 := cfToken("tok-1", "acct-1", []string{"zone-1"}, nil)
	if err := s.InstallCloudflareCredential(ctx, actor, CloudflareChange{
		SecretName: manifest.TunnelTokenSecret, ExpectedRevision: 0, AttemptID: "att-res", Candidate: tok1,
	}, []byte("v")); err == nil {
		t.Fatal("accepted reserved tunnel token secret name")
	}
	if err := s.PutSecret(ctx, actor, SecretInfo{Name: "REG_PASS", Registry: "ghcr.io"}, []byte("pull")); err != nil {
		t.Fatal(err)
	}
	var regErr RegistrySecretError
	if err := s.InstallCloudflareCredential(ctx, actor, CloudflareChange{
		SecretName: "REG_PASS", ExpectedRevision: 0, AttemptID: "att-reg", Candidate: tok1,
	}, []byte("v")); !errors.As(err, &regErr) || regErr.Name != "REG_PASS" {
		t.Fatalf("install over registry secret = %v, want RegistrySecretError", err)
	}

	// State 2: (Present, Absent), Revision 1.
	tok1Input := tok1
	tok1Input.CreatedByKedgr = false // Store sets CreatedByKedgr on valid managed install.
	if err := s.InstallCloudflareCredential(ctx, actor, CloudflareChange{
		SecretName: "CLOUDFLARE_API_TOKEN", ExpectedRevision: 0, AttemptID: "att-1", Candidate: tok1Input,
	}, []byte("val-1")); err != nil {
		t.Fatalf("install tok1: %v", err)
	}
	cred, err = s.CloudflareCredential(ctx)
	if err != nil || cred.Revision != 1 || cred.Current == nil || !cred.Current.CreatedByKedgr || cred.Current.ID != "tok-1" || cred.Previous != nil {
		t.Fatalf("state 2: %+v %v", cred, err)
	}
	// Identical current ID, wrong secret name, and wrong account must be refused.
	if err := s.InstallCloudflareCredential(ctx, actor, CloudflareChange{
		SecretName: "CLOUDFLARE_API_TOKEN", ExpectedRevision: 1, AttemptID: "att-same-id", Candidate: tok1,
	}, []byte("val-dup")); !errors.Is(err, ErrConflict) {
		t.Fatalf("same token ID install = %v, want ErrConflict", err)
	}
	if err := s.InstallCloudflareCredential(ctx, actor, CloudflareChange{
		SecretName: "OTHER_CF_TOKEN", ExpectedRevision: 1, AttemptID: "att-rename", Candidate: cfToken("tok-2", "acct-1", []string{"zone-1"}, nil),
	}, []byte("val-2")); !errors.Is(err, ErrConflict) {
		t.Fatalf("secret rename install = %v, want ErrConflict", err)
	}
	if err := s.InstallCloudflareCredential(ctx, actor, CloudflareChange{
		SecretName: "CLOUDFLARE_API_TOKEN", ExpectedRevision: 1, AttemptID: "att-acct", Candidate: cfToken("tok-2", "acct-other", []string{"zone-1"}, nil),
	}, []byte("val-2")); !errors.Is(err, ErrConflict) {
		t.Fatalf("account switch install = %v, want ErrConflict", err)
	}

	// State 3: (Present, Present), Revision 2.
	exp := time.Date(2027, 6, 1, 0, 0, 0, 0, time.UTC)
	tok2 := cfToken("tok-2", "acct-1", []string{"zone-1", "zone-2"}, &exp)
	if err := s.InstallCloudflareCredential(ctx, actor, CloudflareChange{
		SecretName: "CLOUDFLARE_API_TOKEN", ExpectedRevision: 1, AttemptID: "att-2", Candidate: tok2,
	}, []byte("val-2")); err != nil {
		t.Fatalf("replace with tok2: %v", err)
	}
	cred, err = s.CloudflareCredential(ctx)
	if err != nil || cred.Revision != 2 || cred.Current == nil || cred.Current.ID != "tok-2" || cred.Previous == nil || cred.Previous.ID != "tok-1" {
		t.Fatalf("state 3: %+v %v", cred, err)
	}
	// Pending-retirement exclusion: neither another install nor a detach may proceed while Previous remains.
	tok3 := cfToken("tok-3", "acct-1", []string{"zone-1"}, nil)
	if err := s.InstallCloudflareCredential(ctx, actor, CloudflareChange{
		SecretName: "CLOUDFLARE_API_TOKEN", ExpectedRevision: 2, AttemptID: "att-3", Candidate: tok3,
	}, []byte("val-3")); !errors.Is(err, ErrConflict) {
		t.Fatalf("install while previous pending = %v, want ErrConflict", err)
	}
	if err := s.DetachCloudflareCredential(ctx, actor, 2, "att-detach-blocked"); !errors.Is(err, ErrConflict) {
		t.Fatalf("detach while previous pending = %v, want ErrConflict", err)
	}
	// Exact previous-ID and revision clearing.
	if err := s.FinishCloudflareRetirement(ctx, actor, 2, "tok-2"); !errors.Is(err, ErrConflict) {
		t.Fatalf("retire current ID = %v, want ErrConflict", err)
	}
	if err := s.FinishCloudflareRetirement(ctx, actor, 2, "tok-unknown"); !errors.Is(err, ErrConflict) {
		t.Fatalf("retire wrong ID = %v, want ErrConflict", err)
	}
	if err := s.FinishCloudflareRetirement(ctx, actor, 1, "tok-1"); !errors.Is(err, ErrConflict) {
		t.Fatalf("retire stale revision = %v, want ErrConflict", err)
	}
	if err := s.FinishCloudflareRetirement(ctx, actor, 2, "tok-1"); err != nil {
		t.Fatalf("finish retirement of tok-1: %v", err)
	}
	// Repeating completion cannot succeed or clear anything else.
	if err := s.FinishCloudflareRetirement(ctx, actor, 2, "tok-1"); !errors.Is(err, ErrConflict) {
		t.Fatalf("repeat retirement = %v, want ErrConflict", err)
	}
	cred, err = s.CloudflareCredential(ctx)
	if err != nil || cred.Revision != 3 || cred.Current == nil || cred.Current.ID != "tok-2" || cred.Previous != nil {
		t.Fatalf("after retiring tok-1: %+v %v", cred, err)
	}

	// Detach dependency blockers: applied ingress, routes, connector, and tunnel token block; kept tunnel alone does not.
	op := openIngressOp(t, s, "ing-dep")
	if err := s.SetIngress(ctx, op.ID, IngressState{AccountID: "acct-1", APITokenSecret: "CLOUDFLARE_API_TOKEN", TunnelID: "t-1", TunnelName: "demo-prod", DNS: true}); err != nil {
		t.Fatal(err)
	}
	if err := s.SetIngressRoute(ctx, op.ID, IngressRoute{Hostname: "a.example.com", App: "api", Role: "web", Service: "http://svc:80", ZoneID: "zone-2", DNSRecordID: "dns-1", RouteCreated: true, DNSCreated: true}); err != nil {
		t.Fatal(err)
	}
	if err := s.PutOperationSecret(ctx, op.ID, manifest.TunnelTokenSecret, []byte("conn-tok")); err != nil {
		t.Fatal(err)
	}
	if err := s.Finish(ctx, op.ID, Outcome{State: "succeeded"}); err != nil {
		t.Fatal(err)
	}
	// Install omitting a required DNS route zone must also be refused.
	if err := s.InstallCloudflareCredential(ctx, actor, CloudflareChange{
		SecretName: "CLOUDFLARE_API_TOKEN", ExpectedRevision: 3, AttemptID: "att-drop-zone", Candidate: cfToken("tok-no-z2", "acct-1", []string{"zone-1"}, nil),
	}, []byte("val-no-z2")); !errors.Is(err, ErrConflict) {
		t.Fatalf("install omitting active route zone = %v, want ErrConflict", err)
	}
	if err := s.DetachCloudflareCredential(ctx, actor, 3, "att-d-ing"); !errors.Is(err, ErrConflict) {
		t.Fatalf("detach with applied ingress = %v, want ErrConflict", err)
	}
	// Clear ingress and routes, but leave TUNNEL_TOKEN -> still blocked.
	op2 := openIngressOp(t, s, "ing-clean-1")
	if err := s.ClearIngress(ctx, op2.ID); err != nil {
		t.Fatal(err)
	}
	if err := s.SetKeptTunnel(ctx, op2.ID, IngressState{AccountID: "acct-1", APITokenSecret: "CLOUDFLARE_API_TOKEN", TunnelID: "t-1", TunnelName: "demo-prod"}); err != nil {
		t.Fatal(err)
	}
	if err := s.Finish(ctx, op2.ID, Outcome{State: "succeeded"}); err != nil {
		t.Fatal(err)
	}
	if err := s.DetachCloudflareCredential(ctx, actor, 3, "att-d-tuntok"); !errors.Is(err, ErrConflict) {
		t.Fatalf("detach with tunnel token secret remaining = %v, want ErrConflict", err)
	}
	// Remove tunnel token, leaving only kept_tunnel -> detach must succeed.
	op3 := openIngressOp(t, s, "ing-clean-2")
	if err := s.DeleteOperationSecret(ctx, op3.ID, manifest.TunnelTokenSecret); err != nil {
		t.Fatal(err)
	}
	if err := s.Finish(ctx, op3.ID, Outcome{State: "succeeded"}); err != nil {
		t.Fatal(err)
	}
	// A manual lock refuses managed credential mutations.
	if err := s.AcquireManual(ctx, actor, "Alice", "maintenance"); err != nil {
		t.Fatal(err)
	}
	if err := s.DetachCloudflareCredential(ctx, actor, 3, "att-locked"); !errors.Is(err, ErrConflict) {
		t.Fatalf("detach while locked = %v, want ErrConflict", err)
	}
	if err := s.InstallCloudflareCredential(ctx, actor, CloudflareChange{
		SecretName: "CLOUDFLARE_API_TOKEN", ExpectedRevision: 3, AttemptID: "att-locked", Candidate: tok3,
	}, []byte("v")); !errors.Is(err, ErrConflict) {
		t.Fatalf("install while locked = %v, want ErrConflict", err)
	}
	if err := s.ReleaseManual(ctx, actor); err != nil {
		t.Fatal(err)
	}

	// State 4: (Absent, Present), Revision 4.
	if err := s.DetachCloudflareCredential(ctx, actor, 3, "att-detach"); err != nil {
		t.Fatalf("detach with kept tunnel only: %v", err)
	}
	// Idempotent detach replay succeeds.
	if err := s.DetachCloudflareCredential(ctx, actor, 3, "att-detach"); err != nil {
		t.Fatalf("idempotent detach replay: %v", err)
	}
	cred, err = s.CloudflareCredential(ctx)
	if err != nil || cred.Revision != 4 || cred.Current != nil || cred.Previous == nil || cred.Previous.ID != "tok-2" {
		t.Fatalf("state 4: %+v %v", cred, err)
	}
	if _, _, err := s.CloudflareSecret(ctx, "CLOUDFLARE_API_TOKEN"); !errors.Is(err, sql.ErrNoRows) {
		t.Fatalf("secret after detach = %v, want sql.ErrNoRows", err)
	}
	if err := s.InstallCloudflareCredential(ctx, actor, CloudflareChange{
		SecretName: "CLOUDFLARE_API_TOKEN", ExpectedRevision: 4, AttemptID: "att-while-detached", Candidate: tok3,
	}, []byte("val-3")); !errors.Is(err, ErrConflict) {
		t.Fatalf("install while detached retirement pending = %v, want ErrConflict", err)
	}

	// Finish retirement -> (Absent, Absent) with retained Revision 5.
	if err := s.FinishCloudflareRetirement(ctx, actor, 4, "tok-2"); err != nil {
		t.Fatalf("finish detached retirement: %v", err)
	}
	cred, err = s.CloudflareCredential(ctx)
	if err != nil || cred.Revision != 5 || cred.Current != nil || cred.Previous != nil || cred.SecretName != "" {
		t.Fatalf("retained empty row: %+v %v", cred, err)
	}
	// Stale revision 0 or 4 is rejected by the retained row.
	if err := s.InstallCloudflareCredential(ctx, actor, CloudflareChange{
		SecretName: "CLOUDFLARE_API_TOKEN", ExpectedRevision: 0, AttemptID: "att-stale-0", Candidate: tok3,
	}, []byte("val-3")); !errors.Is(err, ErrConflict) {
		t.Fatalf("stale rev 0 after disconnect = %v, want ErrConflict", err)
	}
	// After complete disconnect, ordinary manual secret writes work again.
	if err := s.PutSecret(ctx, actor, SecretInfo{Name: "CLOUDFLARE_API_TOKEN"}, []byte("manual-again")); err != nil {
		t.Fatalf("manual PutSecret after complete disconnect: %v", err)
	}
	if _, v, err := s.Secret(ctx, "CLOUDFLARE_API_TOKEN"); err != nil || string(v) != "manual-again" {
		t.Fatalf("manual secret after complete disconnect: %q %v", v, err)
	}
	// Reconnecting at Revision 5 works.
	if err := s.InstallCloudflareCredential(ctx, actor, CloudflareChange{
		SecretName: "CLOUDFLARE_API_TOKEN", ExpectedRevision: 5, AttemptID: "att-reconnect", Candidate: tok3,
	}, []byte("val-3")); err != nil {
		t.Fatalf("reconnect at rev 5: %v", err)
	}
	cred, err = s.CloudflareCredential(ctx)
	if err != nil || cred.Revision != 6 || cred.Current == nil || cred.Current.ID != "tok-3" || cred.Previous != nil {
		t.Fatalf("after reconnect: %+v %v", cred, err)
	}

	// Corrupt stored metadata: mutate one field at a time on the valid stored curRaw so each check is tested independently.
	var curRaw []byte
	if err := s.db.QueryRowContext(ctx, `SELECT current_metadata FROM cloudflare_credentials WHERE env='prod'`).Scan(&curRaw); err != nil {
		t.Fatal(err)
	}
	if _, err := s.db.ExecContext(ctx, `UPDATE cloudflare_credentials SET previous_metadata=? WHERE env='prod'`, curRaw); err != nil {
		t.Fatal(err)
	}
	if _, err := s.CloudflareCredential(ctx); err == nil {
		t.Fatal("accepted identical current and previous token IDs")
	}
	mutateStored := func(t *testing.T, mutate func(map[string]any)) []byte {
		t.Helper()
		var fields map[string]any
		if err := json.Unmarshal(curRaw, &fields); err != nil {
			t.Fatal(err)
		}
		mutate(fields)
		out, err := json.Marshal(fields)
		if err != nil {
			t.Fatal(err)
		}
		return out
	}
	for _, tc := range []struct {
		name   string
		mutate func(map[string]any)
	}{
		{"unsupported version", func(m map[string]any) { m["version"] = 2 }},
		{"unknown field", func(m map[string]any) { m["extra"] = "bad" }},
		{"created_by_kedgr false", func(m map[string]any) { m["created_by_kedgr"] = false }},
	} {
		raw := mutateStored(t, tc.mutate)
		if _, err := s.db.ExecContext(ctx, `UPDATE cloudflare_credentials SET previous_metadata=NULL, current_metadata=? WHERE env='prod'`, raw); err != nil {
			t.Fatal(err)
		}
		if _, err := s.CloudflareCredential(ctx); err == nil {
			t.Fatalf("accepted stored metadata with %s", tc.name)
		}
	}
}

func TestCloudflareManagedSecretMutationGuards(t *testing.T) {
	ctx := t.Context()
	s, dir, key := testStoreEnv(t, "prod")
	actor := Actor{ID: "admin", Name: "Alice", Remote: "127.0.0.1:1"}

	if err := s.PutSecret(ctx, actor, SecretInfo{Name: "OTHER"}, []byte("other-v1")); err != nil {
		t.Fatal(err)
	}
	tokProd := cfToken("tok-prod", "acct-1", []string{"zone-1"}, nil)
	if err := s.InstallCloudflareCredential(ctx, actor, CloudflareChange{
		SecretName:       "CLOUDFLARE_API_TOKEN",
		ExpectedRevision: 0,
		AttemptID:        "att-prod",
		Candidate:        tokProd,
	}, []byte("prod-managed-value")); err != nil {
		t.Fatal(err)
	}

	assertManagedErr := func(op string, err error) {
		t.Helper()
		var ce CloudflareSecretError
		if !errors.As(err, &ce) || ce.Name != "CLOUDFLARE_API_TOKEN" {
			t.Fatalf("%s: err = %v, want CloudflareSecretError for CLOUDFLARE_API_TOKEN", op, err)
		}
	}

	assertManagedErr("PutSecret plain", s.PutSecret(ctx, actor, SecretInfo{Name: "CLOUDFLARE_API_TOKEN"}, []byte("overwrite")))
	assertManagedErr("PutSecret registry", s.PutSecret(ctx, actor, SecretInfo{Name: "CLOUDFLARE_API_TOKEN", Registry: "ghcr.io"}, []byte("overwrite")))
	_, err := s.GenerateSecret(ctx, actor, "CLOUDFLARE_API_TOKEN", false, []byte("gen"))
	assertManagedErr("GenerateSecret create", err)
	_, err = s.GenerateSecret(ctx, actor, "CLOUDFLARE_API_TOKEN", true, []byte("gen"))
	assertManagedErr("GenerateSecret replace", err)
	_, _, err = s.ClassifySecrets(ctx, []string{"NEW_A", "CLOUDFLARE_API_TOKEN", "OTHER"})
	assertManagedErr("ClassifySecrets", err)
	// Bulk import containing the managed name among others must refuse and write NOTHING.
	_, _, err = s.PutSecrets(ctx, actor, []SecretWrite{
		{Name: "NEW_A", Value: []byte("a")},
		{Name: "OTHER", Value: []byte("other-changed")},
		{Name: "CLOUDFLARE_API_TOKEN", Value: []byte("bulk-overwrite")},
	})
	assertManagedErr("PutSecrets bulk import", err)
	assertManagedErr("DeleteSecret", s.DeleteSecret(ctx, actor, "CLOUDFLARE_API_TOKEN"))

	// Operation secret writes/deletes must also refuse the managed name while allowing other names.
	op, _, err := s.Admit(ctx, Admission{RequestID: "op-guard", ActorID: "admin", Kind: "ingress", PublicRequest: json.RawMessage(`{}`)})
	if err != nil {
		t.Fatal(err)
	}
	assertManagedErr("PutOperationSecret", s.PutOperationSecret(ctx, op.ID, "CLOUDFLARE_API_TOKEN", []byte("op-overwrite")))
	assertManagedErr("DeleteOperationSecret", s.DeleteOperationSecret(ctx, op.ID, "CLOUDFLARE_API_TOKEN"))
	if err := s.PutOperationSecret(ctx, op.ID, manifest.TunnelTokenSecret, []byte("tunnel-ok")); err != nil {
		t.Fatalf("PutOperationSecret for TUNNEL_TOKEN: %v", err)
	}
	if err := s.DeleteOperationSecret(ctx, op.ID, manifest.TunnelTokenSecret); err != nil {
		t.Fatalf("DeleteOperationSecret for TUNNEL_TOKEN: %v", err)
	}
	if err := s.Finish(ctx, op.ID, Outcome{State: "succeeded"}); err != nil {
		t.Fatal(err)
	}

	// Verify active managed value, metadata, and untouched secrets are preserved.
	if _, val, err := s.CloudflareSecret(ctx, "CLOUDFLARE_API_TOKEN"); err != nil || string(val) != "prod-managed-value" {
		t.Fatalf("managed value changed: %q %v", val, err)
	}
	if cred, err := s.CloudflareCredential(ctx); err != nil || cred.Revision != 1 || cred.Current == nil || cred.Current.ID != "tok-prod" {
		t.Fatalf("managed metadata changed: %+v %v", cred, err)
	}
	if _, val, err := s.Secret(ctx, "OTHER"); err != nil || string(val) != "other-v1" {
		t.Fatalf("OTHER modified by rejected bulk import: %q %v", val, err)
	}
	if _, _, err := s.Secret(ctx, "NEW_A"); !errors.Is(err, sql.ErrNoRows) {
		t.Fatalf("NEW_A written by rejected bulk import: %v", err)
	}

	// Ordinary secret paths still work for non-managed names in prod.
	if err := s.PutSecret(ctx, actor, SecretInfo{Name: "APP_SECRET"}, []byte("app-v1")); err != nil {
		t.Fatalf("ordinary PutSecret on non-managed name: %v", err)
	}
	if err := s.DeleteSecret(ctx, actor, "APP_SECRET"); err != nil {
		t.Fatalf("ordinary DeleteSecret on non-managed name: %v", err)
	}

	// Same secret name in another environment (staging) is manual and remains fully writable/deletable.
	if err := s.Close(); err != nil {
		t.Fatal(err)
	}
	staging := openStoreEnv(t, dir, key, "staging")
	if err := staging.PutSecret(ctx, actor, SecretInfo{Name: "CLOUDFLARE_API_TOKEN"}, []byte("staging-manual")); err != nil {
		staging.Close()
		t.Fatalf("staging manual PutSecret: %v", err)
	}
	if _, _, err := staging.PutSecrets(ctx, actor, []SecretWrite{
		{Name: "CLOUDFLARE_API_TOKEN", Value: []byte("staging-manual-v2")},
		{Name: "S_OTHER", Value: []byte("s")},
	}); err != nil {
		staging.Close()
		t.Fatalf("staging manual PutSecrets: %v", err)
	}
	if err := staging.DeleteSecret(ctx, actor, "CLOUDFLARE_API_TOKEN"); err != nil {
		staging.Close()
		t.Fatalf("staging manual DeleteSecret: %v", err)
	}
	if err := staging.Close(); err != nil {
		t.Fatal(err)
	}

	// Prod managed credential survived staging's mutations on the same secret name.
	prod := openStoreEnv(t, dir, key, "prod")
	defer prod.Close()
	if _, val, err := prod.CloudflareSecret(ctx, "CLOUDFLARE_API_TOKEN"); err != nil || string(val) != "prod-managed-value" {
		t.Fatalf("prod managed value after staging delete: %q %v", val, err)
	}
}

func TestCloudflareManagedSecretPurpose(t *testing.T) {
	ctx := t.Context()
	s, dir, key := testStoreEnv(t, "prod")
	actor := Actor{ID: "admin", Name: "Alice", Remote: "127.0.0.1:1"}

	if err := s.PutSecret(ctx, actor, SecretInfo{Name: "DB_PASSWORD"}, []byte("db-manual")); err != nil {
		t.Fatal(err)
	}
	if err := s.PutSecret(ctx, actor, SecretInfo{Name: "PULL_TOKEN", Registry: "ghcr.io"}, []byte("pull-secret")); err != nil {
		t.Fatal(err)
	}
	tok := cfToken("tok-purpose", "acct-1", []string{"zone-1"}, nil)
	if err := s.InstallCloudflareCredential(ctx, actor, CloudflareChange{
		SecretName:       "CLOUDFLARE_API_TOKEN",
		ExpectedRevision: 0,
		AttemptID:        "att-purpose",
		Candidate:        tok,
	}, []byte("managed-secret-value")); err != nil {
		t.Fatal(err)
	}

	// Ordinary Secret refuses the managed Cloudflare value and leaks no bytes.
	_, val, err := s.Secret(ctx, "CLOUDFLARE_API_TOKEN")
	var ce CloudflareSecretError
	if !errors.As(err, &ce) || ce.Name != "CLOUDFLARE_API_TOKEN" || len(val) != 0 {
		t.Fatalf("ordinary Secret on managed name: val=%q err=%v, want CloudflareSecretError and nil bytes", val, err)
	}
	// Explicit internal accessor reads both managed and manual values.
	if info, got, err := s.CloudflareSecret(ctx, "CLOUDFLARE_API_TOKEN"); err != nil || info.Name != "CLOUDFLARE_API_TOKEN" || string(got) != "managed-secret-value" {
		t.Fatalf("CloudflareSecret on managed name: %+v %q %v", info, got, err)
	}
	if _, got, err := s.CloudflareSecret(ctx, "DB_PASSWORD"); err != nil || string(got) != "db-manual" {
		t.Fatalf("CloudflareSecret on manual name: %q %v", got, err)
	}
	// Ordinary Secret remains compatible for manual and registry secrets.
	if _, got, err := s.Secret(ctx, "DB_PASSWORD"); err != nil || string(got) != "db-manual" {
		t.Fatalf("ordinary Secret on manual name: %q %v", got, err)
	}
	if info, got, err := s.Secret(ctx, "PULL_TOKEN"); err != nil || info.Registry != "ghcr.io" || string(got) != "pull-secret" {
		t.Fatalf("ordinary Secret on registry name: %+v %q %v", info, got, err)
	}
	// Secrets inventory stays non-secret and includes all three names.
	list, err := s.Secrets(ctx)
	if err != nil || len(list) != 3 {
		t.Fatalf("Secrets inventory: %+v %v", list, err)
	}

	// Same secret name stored as a manual secret in another environment stays readable via ordinary Secret.
	if err := s.Close(); err != nil {
		t.Fatal(err)
	}
	staging := openStoreEnv(t, dir, key, "staging")
	defer staging.Close()
	if err := staging.PutSecret(ctx, actor, SecretInfo{Name: "CLOUDFLARE_API_TOKEN"}, []byte("staging-manual-cf")); err != nil {
		t.Fatal(err)
	}
	if _, got, err := staging.Secret(ctx, "CLOUDFLARE_API_TOKEN"); err != nil || string(got) != "staging-manual-cf" {
		t.Fatalf("staging ordinary Secret on same name: %q %v", got, err)
	}
}

func TestCloudflareMetadataSurvivesReopenRotationAndRestore(t *testing.T) {
	ctx := t.Context()
	oldKey := randomKey(t)
	s, dir, keyFile := keyedStore(t, oldKey)
	actor := Actor{ID: "admin", Name: "Alice", Remote: "127.0.0.1:1"}

	exp := time.Date(2027, 9, 15, 12, 30, 0, 0, time.UTC)
	tok1 := cfToken("tok-rot-1", "acct-1", []string{"zone-b", "zone-a"}, nil)
	tok2 := cfToken("tok-rot-2", "acct-1", []string{"zone-a", "zone-c"}, &exp)
	if err := s.InstallCloudflareCredential(ctx, actor, CloudflareChange{
		SecretName: "CLOUDFLARE_API_TOKEN", ExpectedRevision: 0, AttemptID: "att-1", Candidate: tok1,
	}, []byte("prod-cf-token-v1-sentinel")); err != nil {
		t.Fatal(err)
	}
	if err := s.InstallCloudflareCredential(ctx, actor, CloudflareChange{
		SecretName: "CLOUDFLARE_API_TOKEN", ExpectedRevision: 1, AttemptID: "att-2", Candidate: tok2,
	}, []byte("prod-cf-token-v2-sentinel")); err != nil {
		t.Fatal(err)
	}
	wantProd, err := s.CloudflareCredential(ctx)
	if err != nil {
		t.Fatal(err)
	}
	// Seed a second managed environment in the same database.
	if err := s.Close(); err != nil {
		t.Fatal(err)
	}
	staging := openStoreEnv(t, dir, keyFile, "staging")
	tokStaging := cfToken("tok-stg-1", "acct-2", []string{"zone-s"}, nil)
	if err := staging.InstallCloudflareCredential(ctx, actor, CloudflareChange{
		SecretName: "CLOUDFLARE_API_TOKEN", ExpectedRevision: 0, AttemptID: "att-stg", Candidate: tokStaging,
	}, []byte("staging-cf-token-sentinel")); err != nil {
		staging.Close()
		t.Fatal(err)
	}
	wantStaging, err := staging.CloudflareCredential(ctx)
	if err != nil {
		staging.Close()
		t.Fatal(err)
	}
	if err := staging.Close(); err != nil {
		t.Fatal(err)
	}

	assertEnvMatches := func(t *testing.T, st *Store, want CloudflareCredential, wantSecret string) {
		t.Helper()
		got, err := st.CloudflareCredential(ctx)
		if err != nil {
			t.Fatalf("CloudflareCredential: %v", err)
		}
		if !reflect.DeepEqual(got, want) {
			t.Fatalf("metadata mismatch:\ngot:  %+v\nwant: %+v", got, want)
		}
		if _, val, err := st.CloudflareSecret(ctx, want.SecretName); err != nil || string(val) != wantSecret {
			t.Fatalf("CloudflareSecret = %q %v, want %q", val, err, wantSecret)
		}
		if _, _, err := st.Secret(ctx, want.SecretName); !errors.As(err, new(CloudflareSecretError)) {
			t.Fatalf("ordinary Secret = %v, want CloudflareSecretError", err)
		}
	}

	// 1. Reopen (agent restart).
	reopened := openStoreEnv(t, dir, keyFile, "prod")
	assertEnvMatches(t, reopened, wantProd, "prod-cf-token-v2-sentinel")

	// 2. Key rotation + dropping the previous key.
	if _, err := reopened.RotateKey(ctx, actor, false); err != nil {
		reopened.Close()
		t.Fatalf("RotateKey: %v", err)
	}
	if err := reopened.ForgetPreviousKey(ctx, reopened.KeyID()); err != nil {
		reopened.Close()
		t.Fatalf("ForgetPreviousKey: %v", err)
	}
	newKey, err := os.ReadFile(keyFile)
	if err != nil {
		reopened.Close()
		t.Fatal(err)
	}
	assertEnvMatches(t, reopened, wantProd, "prod-cf-token-v2-sentinel")

	// 3. Snapshot backup and restore into a fresh directory with only the new key.
	restoreDir := filepath.Join(t.TempDir(), "restored")
	if err := os.Mkdir(restoreDir, 0700); err != nil {
		reopened.Close()
		t.Fatal(err)
	}
	snapPath := filepath.Join(restoreDir, "state.db")
	snapKeyID, err := reopened.Snapshot(ctx, snapPath)
	if err != nil || snapKeyID != reopened.KeyID() {
		reopened.Close()
		t.Fatalf("Snapshot: keyID=%q err=%v", snapKeyID, err)
	}
	if err := reopened.Close(); err != nil {
		t.Fatal(err)
	}
	rawSnap, err := os.ReadFile(snapPath)
	if err != nil {
		t.Fatal(err)
	}
	for _, sentinel := range [][]byte{newKey, oldKey, []byte("prod-cf-token-v2-sentinel"), []byte("staging-cf-token-sentinel")} {
		if bytes.Contains(rawSnap, sentinel) {
			t.Fatal("snapshot contains raw key or plaintext managed Cloudflare token")
		}
	}

	onlyNewKey := writeKey(t, filepath.Join(t.TempDir(), "key"), newKey)
	restoredProd := openStoreEnv(t, restoreDir, onlyNewKey, "prod")
	assertEnvMatches(t, restoredProd, wantProd, "prod-cf-token-v2-sentinel")
	if err := restoredProd.Close(); err != nil {
		t.Fatal(err)
	}
	restoredStaging := openStoreEnv(t, restoreDir, onlyNewKey, "staging")
	defer restoredStaging.Close()
	assertEnvMatches(t, restoredStaging, wantStaging, "staging-cf-token-sentinel")
}

func TestCloudflarePolicyMustMatchAccountAndZones(t *testing.T) {
	ctx := t.Context()
	s, _, _ := testStoreEnv(t, "prod")
	actor := Actor{ID: "admin", Name: "Alice", Remote: "127.0.0.1:1"}

	// Install a valid managed credential covering zone-1 and zone-2, with an active DNS route in zone-2.
	tok1 := cfToken("tok-1", "acct-1", []string{"zone-1", "zone-2"}, nil)
	if err := s.InstallCloudflareCredential(ctx, actor, CloudflareChange{
		SecretName:       "CLOUDFLARE_API_TOKEN",
		ExpectedRevision: 0,
		AttemptID:        "att-1",
		Candidate:        tok1,
	}, []byte("val-1")); err != nil {
		t.Fatalf("initial install: %v", err)
	}
	op := openIngressOp(t, s, "seed-dns-zone-2")
	if err := s.SetIngress(ctx, op.ID, IngressState{AccountID: "acct-1", APITokenSecret: "CLOUDFLARE_API_TOKEN", TunnelID: "t-1", TunnelName: "demo-prod", DNS: true}); err != nil {
		t.Fatal(err)
	}
	if err := s.SetIngressRoute(ctx, op.ID, IngressRoute{
		Hostname: "app.example.com", App: "web", Role: "http", Service: "http://svc:80",
		ZoneID: "zone-2", DNSRecordID: "rec-2", RouteCreated: true, DNSCreated: true,
	}); err != nil {
		t.Fatal(err)
	}
	if err := s.Finish(ctx, op.ID, Outcome{State: "succeeded"}); err != nil {
		t.Fatal(err)
	}

	// Contradictory metadata: ZoneIDs claims zone-2, but Policy only grants the account-level tunnel policy.
	accountOnlyPolicy := cloudflare.CredentialPolicy{
		AccountID: "acct-1",
		Policies: []cloudflare.Policy{
			{Resource: "com.cloudflare.api.account.acct-1", GroupIDs: []string{"grp-tunnel-write"}},
		},
	}
	contradictory := CloudflareToken{
		ID:             "tok-missing-zone-policy",
		Name:           "kedgr-shop-prod-bad",
		AccountID:      "acct-1",
		ClientID:       "client-test-1",
		CreatedByKedgr: true,
		ZoneIDs:        []string{"zone-2"},
		Policy:         accountOnlyPolicy,
		PolicyHash:     accountOnlyPolicy.Hash(),
		CreatedAt:      time.Date(2026, 12, 18, 10, 0, 0, 0, time.UTC),
	}
	if err := s.InstallCloudflareCredential(ctx, actor, CloudflareChange{
		SecretName:       "CLOUDFLARE_API_TOKEN",
		ExpectedRevision: 1,
		AttemptID:        "att-contradictory",
		Candidate:        contradictory,
	}, []byte("val-bad")); err == nil {
		t.Fatal("accepted candidate listing zone-2 in ZoneIDs without zone-2 in Policy")
	}

	// Extra zone in Policy omitted from ZoneIDs must also be refused.
	extraZone := cfToken("tok-extra-policy-zone", "acct-1", []string{"zone-1", "zone-2"}, nil)
	extraZone.ZoneIDs = []string{"zone-2"}
	if err := s.InstallCloudflareCredential(ctx, actor, CloudflareChange{
		SecretName:       "CLOUDFLARE_API_TOKEN",
		ExpectedRevision: 1,
		AttemptID:        "att-extra-zone",
		Candidate:        extraZone,
	}, []byte("val-bad")); err == nil {
		t.Fatal("accepted candidate whose Policy grants a zone omitted from ZoneIDs")
	}

	// Policy missing the exact account resource or naming another account must be refused.
	wrongAccountPolicy := cloudflare.CredentialPolicy{
		AccountID: "acct-1",
		Policies: []cloudflare.Policy{
			{Resource: "com.cloudflare.api.account.acct-other", GroupIDs: []string{"grp-tunnel-write"}},
			{Resource: "com.cloudflare.api.account.zone.zone-2", GroupIDs: []string{"grp-dns-write", "grp-zone-read"}},
		},
	}
	wrongAccount := contradictory
	wrongAccount.ID = "tok-wrong-account-resource"
	wrongAccount.Policy = wrongAccountPolicy
	wrongAccount.PolicyHash = wrongAccountPolicy.Hash()
	if err := s.InstallCloudflareCredential(ctx, actor, CloudflareChange{
		SecretName:       "CLOUDFLARE_API_TOKEN",
		ExpectedRevision: 1,
		AttemptID:        "att-wrong-acct-res",
		Candidate:        wrongAccount,
	}, []byte("val-bad")); err == nil {
		t.Fatal("accepted candidate whose Policy account resource does not match AccountID")
	}

	// Wildcard zone resource must be refused even when all required DNS zones (zone-2) are also granted.
	wildcardPolicy := cloudflare.CredentialPolicy{
		AccountID: "acct-1",
		Policies: []cloudflare.Policy{
			{Resource: "com.cloudflare.api.account.acct-1", GroupIDs: []string{"grp-tunnel-write"}},
			{Resource: "com.cloudflare.api.account.zone.zone-2", GroupIDs: []string{"grp-dns-write", "grp-zone-read"}},
			{Resource: "com.cloudflare.api.account.zone.*", GroupIDs: []string{"grp-dns-write"}},
		},
	}
	wildcard := contradictory
	wildcard.ID = "tok-wildcard"
	wildcard.ZoneIDs = []string{"zone-2", "*"}
	wildcard.Policy = wildcardPolicy
	wildcard.PolicyHash = wildcardPolicy.Hash()
	if err := s.InstallCloudflareCredential(ctx, actor, CloudflareChange{
		SecretName:       "CLOUDFLARE_API_TOKEN",
		ExpectedRevision: 1,
		AttemptID:        "att-wildcard",
		Candidate:        wildcard,
	}, []byte("val-bad")); err == nil {
		t.Fatal("accepted candidate with wildcard zone resource")
	}

	// Working credential and metadata must remain intact after all refusals.
	if cred, err := s.CloudflareCredential(ctx); err != nil || cred.Revision != 1 || cred.Current == nil || cred.Current.ID != "tok-1" {
		t.Fatalf("credential changed after refusals: %+v %v", cred, err)
	}
	if _, val, err := s.CloudflareSecret(ctx, "CLOUDFLARE_API_TOKEN"); err != nil || string(val) != "val-1" {
		t.Fatalf("secret changed after refusals: %q %v", val, err)
	}

	// Valid replacement whose Policy and ZoneIDs both cover zone-2 succeeds.
	validReplacement := cfToken("tok-2", "acct-1", []string{"zone-2"}, nil)
	if err := s.InstallCloudflareCredential(ctx, actor, CloudflareChange{
		SecretName:       "CLOUDFLARE_API_TOKEN",
		ExpectedRevision: 1,
		AttemptID:        "att-valid-2",
		Candidate:        validReplacement,
	}, []byte("val-2")); err != nil {
		t.Fatalf("valid replacement with matching policy and zones: %v", err)
	}
}

func TestCloudflarePolicyHashMustMatchCanonicalPolicy(t *testing.T) {
	ctx := t.Context()
	s, _, _ := testStoreEnv(t, "prod")
	actor := Actor{ID: "admin", Name: "Alice", Remote: "127.0.0.1:1"}

	tok := cfToken("tok-hash", "acct-1", []string{"zone-1"}, nil)
	otherTok := cfToken("tok-other", "acct-1", []string{"zone-2"}, nil)

	// Install with otherwise valid metadata and a mismatched PolicyHash must fail.
	badHash := tok
	badHash.PolicyHash = otherTok.Policy.Hash()
	if err := s.InstallCloudflareCredential(ctx, actor, CloudflareChange{
		SecretName:       "CLOUDFLARE_API_TOKEN",
		ExpectedRevision: 0,
		AttemptID:        "att-bad-hash",
		Candidate:        badHash,
	}, []byte("val-bad-hash")); err == nil {
		t.Fatal("accepted installation with PolicyHash belonging to a different policy")
	}

	// Install with the canonical Policy.Hash() succeeds.
	if err := s.InstallCloudflareCredential(ctx, actor, CloudflareChange{
		SecretName:       "CLOUDFLARE_API_TOKEN",
		ExpectedRevision: 0,
		AttemptID:        "att-good-hash",
		Candidate:        tok,
	}, []byte("val-good-hash")); err != nil {
		t.Fatalf("install with canonical PolicyHash: %v", err)
	}

	// Tampering only policy_hash in the stored JSON must be rejected on decode.
	var curRaw []byte
	if err := s.db.QueryRowContext(ctx, `SELECT current_metadata FROM cloudflare_credentials WHERE env='prod'`).Scan(&curRaw); err != nil {
		t.Fatal(err)
	}
	var fields map[string]any
	if err := json.Unmarshal(curRaw, &fields); err != nil {
		t.Fatal(err)
	}
	fields["policy_hash"] = otherTok.Policy.Hash()
	tampered, err := json.Marshal(fields)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := s.db.ExecContext(ctx, `UPDATE cloudflare_credentials SET current_metadata=? WHERE env='prod'`, tampered); err != nil {
		t.Fatal(err)
	}
	if _, err := s.CloudflareCredential(ctx); err == nil {
		t.Fatal("decoded stored metadata whose policy_hash does not match policy")
	}
}

func TestInstallCloudflareCredentialRefusesAccessStateTransactionally(t *testing.T) {
	cases := []struct {
		name string
		seed func(t *testing.T, s *Store, opID string)
	}{
		{
			name: "protected intent only",
			seed: func(t *testing.T, s *Store, opID string) {
				if err := s.SetAccessIntents(t.Context(), opID, []AccessIntent{
					{Hostname: "priv.example.com", App: "web", Role: "main", Policy: "team"},
				}); err != nil {
					t.Fatal(err)
				}
			},
		},
		{
			name: "application only",
			seed: func(t *testing.T, s *Store, opID string) {
				if err := s.SetAccessApplication(t.Context(), opID, AccessApplication{
					Hostname: "priv.example.com", App: "web", Role: "main",
					AccountID: "acct-1", AppID: "app-1", Policy: "team", PolicyID: "pol-1",
					Audience: "aud-1", TeamName: "acme", Session: "24h", Created: true,
				}); err != nil {
					t.Fatal(err)
				}
			},
		},
		{
			name: "policy only",
			seed: func(t *testing.T, s *Store, opID string) {
				if err := s.SetAccessPolicy(t.Context(), opID, AccessPolicy{
					AccountID: "acct-1", Name: "team", PolicyID: "pol-1", Created: true,
				}); err != nil {
					t.Fatal(err)
				}
			},
		},
	}

	ctx := t.Context()
	actor := Actor{ID: "admin", Name: "Admin"}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			s, _, _ := testStoreEnv(t, "prod")
			if err := s.PutSecret(ctx, actor, SecretInfo{Name: "CLOUDFLARE_API_TOKEN"}, []byte("manual-secret")); err != nil {
				t.Fatal(err)
			}
			op, _, err := s.Admit(ctx, Admission{RequestID: "op-" + tc.name, ActorID: "admin", Kind: "ingress", PublicRequest: json.RawMessage(`{}`)})
			if err != nil {
				t.Fatal(err)
			}
			tc.seed(t, s, op.ID)
			if err := s.Finish(ctx, op.ID, Outcome{State: "succeeded"}); err != nil {
				t.Fatal(err)
			}

			tok := cfToken("tok-1", "acct-1", []string{"zone-a"}, nil)
			err = s.InstallCloudflareCredential(ctx, actor, CloudflareChange{
				SecretName:       "CLOUDFLARE_API_TOKEN",
				ExpectedRevision: 0,
				AttemptID:        "att-access-tx",
				Candidate:        tok,
			}, []byte("managed-val"))
			if !errors.Is(err, ErrConflict) {
				t.Fatalf("%s: err=%v, want ErrConflict", tc.name, err)
			}
			if _, val, sErr := s.Secret(ctx, "CLOUDFLARE_API_TOKEN"); sErr != nil || string(val) != "manual-secret" {
				t.Fatalf("%s: manual secret mutated: %q %v", tc.name, string(val), sErr)
			}
			if cred, cErr := s.CloudflareCredential(ctx); cErr != nil || cred.Revision != 0 || cred.Current != nil {
				t.Fatalf("%s: cloudflare_credentials mutated: %+v %v", tc.name, cred, cErr)
			}
		})
	}

	t.Run("empty public intent allows install and committed replay succeeds after Access appears", func(t *testing.T) {
		s, _, _ := testStoreEnv(t, "prod")
		op, _, err := s.Admit(ctx, Admission{RequestID: "op-public", ActorID: "admin", Kind: "ingress", PublicRequest: json.RawMessage(`{}`)})
		if err != nil {
			t.Fatal(err)
		}
		if err := s.SetAccessIntents(ctx, op.ID, []AccessIntent{
			{Hostname: "pub.example.com", App: "web", Role: "main", Policy: ""},
		}); err != nil {
			t.Fatal(err)
		}
		if err := s.Finish(ctx, op.ID, Outcome{State: "succeeded"}); err != nil {
			t.Fatal(err)
		}

		tok := cfToken("tok-pub", "acct-1", []string{"zone-a"}, nil)
		change := CloudflareChange{
			SecretName:       "CLOUDFLARE_API_TOKEN",
			ExpectedRevision: 0,
			AttemptID:        "att-pub",
			Candidate:        tok,
		}
		if err := s.InstallCloudflareCredential(ctx, actor, change, []byte("managed-val")); err != nil {
			t.Fatalf("install with public-only intent: %v", err)
		}

		// Add Access policy afterward, then replay the exact committed attempt: must remain idempotent.
		op2, _, err := s.Admit(ctx, Admission{RequestID: "op-pol", ActorID: "admin", Kind: "ingress", PublicRequest: json.RawMessage(`{}`)})
		if err != nil {
			t.Fatal(err)
		}
		if err := s.SetAccessPolicy(ctx, op2.ID, AccessPolicy{AccountID: "acct-1", Name: "team", PolicyID: "pol-1", Created: true}); err != nil {
			t.Fatal(err)
		}
		if err := s.Finish(ctx, op2.ID, Outcome{State: "succeeded"}); err != nil {
			t.Fatal(err)
		}
		if err := s.InstallCloudflareCredential(ctx, actor, change, []byte("managed-val")); err != nil {
			t.Fatalf("committed replay after Access added: %v", err)
		}
	})
}

const cfName = "CLOUDFLARE_API_TOKEN"

// managedIngressStore is a store whose applied ingress uses the managed credential tok-managed, at revision 1, with the
// value "managed-value". Its records are in zone-1 and zone-2, and it holds an Access application and policy.
func managedIngressStore(t *testing.T) (*Store, string, string) {
	t.Helper()
	ctx := t.Context()
	s, dir, key := testStoreEnv(t, "prod")
	exp := time.Date(2027, 6, 1, 0, 0, 0, 0, time.UTC)
	managed := cfToken("tok-managed", "acct-1", []string{"zone-1", "zone-2", "zone-unused"}, &exp)
	managed.AccessPermissions = true
	if err := s.InstallCloudflareCredential(ctx, Actor{ID: "admin"}, CloudflareChange{SecretName: cfName, AttemptID: "att-install", Candidate: managed}, []byte("managed-value")); err != nil {
		t.Fatal(err)
	}
	inIngressOp(t, s, "seed", func(opID string) error {
		return errors.Join(
			s.SetIngress(ctx, opID, IngressState{AccountID: "acct-1", APITokenSecret: cfName, TunnelID: "t-1", TunnelName: "demo-prod", DNS: true}),
			s.SetIngressRoute(ctx, opID, IngressRoute{Hostname: "a.example.com", App: "api", Role: "web", Service: "http://svc:80", ZoneID: "zone-1", DNSRecordID: "dns-1", RouteCreated: true, DNSCreated: true}),
			s.SetIngressRoute(ctx, opID, IngressRoute{Hostname: "b.example.org", App: "api", Role: "web", Service: "http://svc:80", ZoneID: "zone-2", DNSRecordID: "dns-2"}),
			s.SetAccessPolicy(ctx, opID, AccessPolicy{AccountID: "acct-1", Name: "team", PolicyID: "pol-1", Created: true}),
			s.PutOperationSecret(ctx, opID, manifest.TunnelTokenSecret, []byte("connector-token")),
		)
	})
	return s, dir, key
}

func inIngressOp(t *testing.T, s *Store, requestID string, change func(opID string) error) {
	t.Helper()
	op := openIngressOp(t, s, requestID)
	if err := change(op.ID); err != nil {
		t.Fatal(err)
	}
	if err := s.Finish(t.Context(), op.ID, Outcome{State: "succeeded"}); err != nil {
		t.Fatal(err)
	}
}

// manualChange is a valid replacement of managedIngressStore's credential.
func manualChange() CloudflareManualChange {
	return CloudflareManualChange{SecretName: cfName, ExpectedRevision: 1, AttemptID: "att-manual",
		Reads: cloudflare.CredentialReads{AccountID: "acct-1", ZoneIDs: []string{"zone-1", "zone-2"}, Access: true}}
}

// credentialTuple is everything a replacement may change, and what it must leave alone.
type credentialTuple struct {
	Credential CloudflareCredential
	Value      string
	Audit      int
	Ingress    IngressState
	Routes     []IngressRoute
	Connector  string
}

func readCredentialTuple(t *testing.T, s *Store) credentialTuple {
	t.Helper()
	ctx := t.Context()
	var got credentialTuple
	var err error
	if got.Credential, err = s.CloudflareCredential(ctx); err != nil {
		t.Fatal(err)
	}
	// Some refusals damage or remove the stored value first; its absence is part of the tuple.
	_, value, err := s.CloudflareSecret(ctx, cfName)
	if got.Value = string(value); err != nil {
		got.Value = "error: " + err.Error()
	}
	audit, err := s.AuditLog(ctx, 100)
	if err != nil {
		t.Fatal(err)
	}
	got.Audit = len(audit)
	if got.Ingress, err = s.Ingress(ctx); err != nil {
		t.Fatal(err)
	}
	if got.Routes, err = s.IngressRoutes(ctx, ""); err != nil {
		t.Fatal(err)
	}
	_, connector, err := s.Secret(ctx, manifest.TunnelTokenSecret)
	if err != nil {
		t.Fatal(err)
	}
	got.Connector = string(connector)
	return got
}

func TestReplaceCloudflareCredentialWithManual(t *testing.T) {
	ctx := t.Context()
	actor := Actor{ID: "admin", Name: "Alice", Remote: "127.0.0.1:1"}
	const manual = "manual-value-sentinel"

	t.Run("replaces the value and keeps the managed token for retirement", func(t *testing.T) {
		s, dir, key := managedIngressStore(t)
		before := readCredentialTuple(t, s)
		if err := s.ReplaceCloudflareCredentialWithManual(ctx, actor, manualChange(), []byte(manual)); err != nil {
			t.Fatal(err)
		}
		want := before
		want.Credential = CloudflareCredential{SecretName: cfName, Revision: 2, AttemptID: "att-manual", Previous: before.Credential.Current}
		want.Value = manual
		want.Audit++
		after := readCredentialTuple(t, s)
		if !reflect.DeepEqual(after, want) {
			t.Fatalf("after the replacement:\ngot  %+v\nwant %+v", after, want)
		}
		if _, v, err := s.Secret(ctx, cfName); err != nil || string(v) != manual {
			t.Fatalf("ordinary read = %q %v, want the supplied value", v, err)
		}
		audit, err := s.AuditLog(ctx, 1)
		if err != nil || audit[0].Action != "secret_set:"+cfName || audit[0].ActorID != "admin" || strings.Contains(fmt.Sprintf("%+v", audit), manual) {
			t.Fatalf("audit %+v %v", audit, err)
		}

		// The same request again is stale, not a second success.
		if err := s.ReplaceCloudflareCredentialWithManual(ctx, actor, manualChange(), []byte(manual)); !errors.Is(err, ErrConflict) {
			t.Fatalf("the same request again = %v, want ErrConflict", err)
		}
		if err := s.Close(); err != nil {
			t.Fatal(err)
		}
		s = openStoreEnv(t, dir, key, "prod")
		if got := readCredentialTuple(t, s); !reflect.DeepEqual(got, want) {
			t.Fatalf("after a second request and a reopen:\ngot  %+v\nwant %+v", got, want)
		}

		// Retiring the managed token leaves the supplied value and the ingress alone.
		if err := s.FinishCloudflareRetirement(ctx, actor, 2, "tok-managed"); err != nil {
			t.Fatal(err)
		}
		want.Credential = CloudflareCredential{Revision: 3, AttemptID: "att-manual"}
		want.Audit++
		if got := readCredentialTuple(t, s); !reflect.DeepEqual(got, want) {
			t.Fatalf("after the retirement:\ngot  %+v\nwant %+v", got, want)
		}
	})

	for name, trigger := range map[string]string{
		"value write fails":    `CREATE TRIGGER fail BEFORE UPDATE ON secrets BEGIN SELECT RAISE(ABORT, 'injected'); END`,
		"audit write fails":    `CREATE TRIGGER fail BEFORE INSERT ON audit BEGIN SELECT RAISE(ABORT, 'injected'); END`,
		"metadata write fails": `CREATE TRIGGER fail BEFORE UPDATE ON cloudflare_credentials BEGIN SELECT RAISE(ABORT, 'injected'); END`,
		// The metadata write must name the revision this request read.
		"revision moves before the metadata write": `CREATE TRIGGER fail AFTER UPDATE ON secrets BEGIN UPDATE cloudflare_credentials SET revision=revision+1; END`,
	} {
		t.Run(name, func(t *testing.T) {
			s, _, _ := managedIngressStore(t)
			before := readCredentialTuple(t, s)
			if _, err := s.db.ExecContext(ctx, trigger); err != nil {
				t.Fatal(err)
			}
			err := s.ReplaceCloudflareCredentialWithManual(ctx, actor, manualChange(), []byte(manual))
			if err == nil || strings.Contains(err.Error(), manual) {
				t.Fatalf("got %v, want a failure without the value", err)
			}
			if _, err := s.db.ExecContext(ctx, `DROP TRIGGER fail`); err != nil {
				t.Fatal(err)
			}
			if got := readCredentialTuple(t, s); !reflect.DeepEqual(got, before) {
				t.Fatalf("a failed replacement changed state:\ngot  %+v\nwant %+v", got, before)
			}
		})
	}
}

func TestManualReplacementRefusals(t *testing.T) {
	ctx := t.Context()
	actor := Actor{ID: "admin", Name: "Alice", Remote: "127.0.0.1:1"}
	const manual = "manual-value-sentinel"
	exec := func(t *testing.T, s *Store, query string) {
		t.Helper()
		if _, err := s.db.ExecContext(ctx, query); err != nil {
			t.Fatal(err)
		}
	}
	for _, tc := range []struct {
		name  string
		actor *Actor
		edit  func(*CloudflareManualChange)
		value string // manual when empty; "-" for no bytes
		seed  func(t *testing.T, s *Store)
		want  error // nil for a refusal of the request's own fields
	}{
		{name: "no actor", actor: &Actor{}},
		{name: "no name", edit: func(c *CloudflareManualChange) { c.SecretName = "" }},
		{name: "reserved name", edit: func(c *CloudflareManualChange) { c.SecretName = manifest.TunnelTokenSecret }},
		{name: "revision zero", edit: func(c *CloudflareManualChange) { c.ExpectedRevision = 0 }},
		{name: "no attempt", edit: func(c *CloudflareManualChange) { c.AttemptID = "" }},
		{name: "no account", edit: func(c *CloudflareManualChange) { c.Reads.AccountID = "" }},
		{name: "unusable zone", edit: func(c *CloudflareManualChange) { c.Reads.ZoneIDs = append(c.Reads.ZoneIDs, "") }},
		{name: "empty value", value: "-"},

		{name: "stale revision", edit: func(c *CloudflareManualChange) { c.ExpectedRevision = 2 }, want: ErrConflict},
		{name: "another name", edit: func(c *CloudflareManualChange) { c.SecretName = "OTHER" }, want: ErrConflict},
		{name: "another account", edit: func(c *CloudflareManualChange) { c.Reads.AccountID = "acct-2" }, want: ErrConflict},
		{name: "never managed", seed: func(t *testing.T, s *Store) { exec(t, s, `DELETE FROM cloudflare_credentials`) }, want: ErrConflict},
		{name: "no managed current", seed: func(t *testing.T, s *Store) {
			exec(t, s, `UPDATE cloudflare_credentials SET current_metadata=NULL`)
		}, want: ErrConflict},
		{name: "retirement pending", seed: func(t *testing.T, s *Store) {
			next := cfToken("tok-next", "acct-1", []string{"zone-1", "zone-2"}, nil)
			next.AccessPermissions = true
			if err := s.InstallCloudflareCredential(ctx, actor, CloudflareChange{SecretName: cfName, ExpectedRevision: 1, AttemptID: "att-next", Candidate: next}, []byte("next-value")); err != nil {
				t.Fatal(err)
			}
		}, edit: func(c *CloudflareManualChange) { c.ExpectedRevision = 2 }, want: ErrConflict},

		{name: "the managed token's own bytes", value: "managed-value", want: cloudflare.ErrRetiringToken},
		{name: "stored value missing", seed: func(t *testing.T, s *Store) { exec(t, s, `DELETE FROM secrets WHERE name='`+cfName+`'`) }, want: ErrConflict},
		{name: "stored value unreadable", seed: func(t *testing.T, s *Store) {
			exec(t, s, `UPDATE secrets SET sealed=x'00' WHERE name='`+cfName+`'`)
		}, want: ErrConflict},
		{name: "registry password", seed: func(t *testing.T, s *Store) {
			exec(t, s, `UPDATE secrets SET registry='ghcr.io' WHERE name='`+cfName+`'`)
		}, want: ErrConflict},

		{name: "locked", seed: func(t *testing.T, s *Store) {
			if err := s.AcquireManual(ctx, actor, "Alice", "maintenance"); err != nil {
				t.Fatal(err)
			}
		}, want: ErrConflict},
		{name: "moving to another server", seed: func(t *testing.T, s *Store) {
			if err := s.Claim(ctx, "alpha"); err != nil {
				t.Fatal(err)
			}
			if _, err := s.BeginPark(ctx, mover, moveFrom, moveTo, nil, nil); err != nil {
				t.Fatal(err)
			}
		}, want: ErrMoving},

		{name: "ingress moved to another account", seed: func(t *testing.T, s *Store) { exec(t, s, `UPDATE ingress SET account_id='acct-2'`) }, want: ErrConflict},
		{name: "ingress uses another secret", seed: func(t *testing.T, s *Store) { exec(t, s, `UPDATE ingress SET api_token_secret='OTHER'`) }, want: ErrConflict},
		{name: "a recorded zone was not read", edit: func(c *CloudflareManualChange) { c.Reads.ZoneIDs = []string{"zone-1"} }, want: ErrConflict},
		{name: "a zone was recorded since the check", seed: func(t *testing.T, s *Store) {
			inIngressOp(t, s, "new-zone", func(opID string) error {
				return s.SetIngressRoute(ctx, opID, IngressRoute{Hostname: "c.example.net", App: "api", Role: "web", Service: "http://svc:80", ZoneID: "zone-3", DNSRecordID: "dns-3"})
			})
		}, want: ErrConflict},
		{name: "outstanding Access was not read", edit: func(c *CloudflareManualChange) { c.Reads.Access = false }, want: ErrCloudflareAccessPermissionsMissing},
	} {
		t.Run(tc.name, func(t *testing.T) {
			s, _, _ := managedIngressStore(t)
			if tc.seed != nil {
				tc.seed(t, s)
			}
			change, by, value := manualChange(), actor, []byte(manual)
			if tc.edit != nil {
				tc.edit(&change)
			}
			if tc.actor != nil {
				by = *tc.actor
			}
			if tc.value != "" {
				value = []byte(strings.TrimPrefix(tc.value, "-"))
			}
			before := readCredentialTuple(t, s)
			err := s.ReplaceCloudflareCredentialWithManual(ctx, by, change, value)
			if err == nil {
				t.Fatal("accepted")
			}
			if tc.want != nil && !errors.Is(err, tc.want) || tc.want == nil && errors.Is(err, ErrConflict) {
				t.Fatalf("got %v, want %v", err, tc.want)
			}
			if len(value) > 0 && strings.Contains(err.Error(), string(value)) {
				t.Fatalf("error text holds the value: %q", err.Error())
			}
			if got := readCredentialTuple(t, s); !reflect.DeepEqual(got, before) {
				t.Fatalf("a refused replacement changed state:\ngot  %+v\nwant %+v", got, before)
			}
		})
	}
}

func TestCloudflarePreviousDoesNotReserveSecret(t *testing.T) {
	ctx := t.Context()
	actor := Actor{ID: "admin", Name: "Alice", Remote: "127.0.0.1:1"}
	s, _, _ := managedIngressStore(t)
	mutations := []struct {
		name string
		run  func(value string) error
	}{
		{"set", func(v string) error { return s.PutSecret(ctx, actor, SecretInfo{Name: cfName}, []byte(v)) }},
		{"import", func(v string) error {
			_, _, err := s.PutSecrets(ctx, actor, []SecretWrite{{Name: cfName, Value: []byte(v)}})
			return err
		}},
		{"generate", func(v string) error {
			_, err := s.GenerateSecret(ctx, actor, cfName, true, []byte(v))
			return err
		}},
		{"classify", func(string) error {
			_, _, err := s.ClassifySecrets(ctx, []string{cfName})
			return err
		}},
	}
	for _, m := range mutations {
		if err := m.run("refused"); !errors.As(err, new(CloudflareSecretError)) {
			t.Fatalf("%s of an active managed credential = %v, want CloudflareSecretError", m.name, err)
		}
	}
	if err := s.DeleteSecret(ctx, actor, cfName); !errors.As(err, new(CloudflareSecretError)) {
		t.Fatalf("delete of an active managed credential = %v, want CloudflareSecretError", err)
	}

	if err := s.ReplaceCloudflareCredentialWithManual(ctx, actor, manualChange(), []byte("manual-value")); err != nil {
		t.Fatal(err)
	}
	pending, err := s.CloudflareCredential(ctx)
	if err != nil {
		t.Fatal(err)
	}
	for _, m := range mutations {
		if err := m.run("by-" + m.name); err != nil {
			t.Fatalf("%s while a retirement is pending: %v", m.name, err)
		}
		if m.name == "classify" {
			continue
		}
		if _, v, err := s.Secret(ctx, cfName); err != nil || string(v) != "by-"+m.name {
			t.Fatalf("value after %s: %q %v", m.name, v, err)
		}
	}
	if err := s.DeleteSecret(ctx, actor, cfName); err != nil {
		t.Fatalf("delete while a retirement is pending: %v", err)
	}
	if got, err := s.CloudflareCredential(ctx); err != nil || !reflect.DeepEqual(got, pending) {
		t.Fatalf("ordinary changes touched the pending retirement: %+v %v, want %+v", got, err, pending)
	}
}
