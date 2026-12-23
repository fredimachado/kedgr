package state

import (
	"bytes"
	"context"
	"database/sql"
	"encoding/json"
	"path/filepath"
	"slices"
	"strings"
	"testing"

	"kedgr/internal/api"
	"kedgr/internal/reason"
)

func TestSchema36PreservesLegacyOperations(t *testing.T) {
	dir, keyFile := frozenState(t, "testdata/schema-v35.sql")
	db, err := sql.Open("sqlite", filepath.Join(dir, "state.db"))
	if err != nil {
		t.Fatal(err)
	}
	ctx := t.Context()
	rows := []struct {
		id, reqID, state, errText, reasonText string
	}{
		{"op-ok", "req-ok", "succeeded", "", ""},
		{"op-known", "req-known", "failed", "secret LATE_DB is not set", ""},
		{"op-ev", "req-ev", "failed", "rollout failed", "role web: task exited with code 1"},
		{"op-unsafe", "req-unsafe", "failed", "private sqlite error", "bad\nline"},
		{"op-unknown", "req-unknown", "failed", "internal private error", ""},
		{"op-rec", "req-rec", "recovery_required", "service recovery required", "role web: task exited with code 1"},
	}
	for i, r := range rows {
		_, err = db.ExecContext(ctx,
			`INSERT INTO operations(id,environment,request_id,actor_id,actor_name,remote,kind,app,commit_sha,request_hash,public_request,state,started,error,schema_before,schema_after,reason,modified,no_return)
			 VALUES(?,'test',?,'actor','actor','127.0.0.1','deploy','web','',?,?, ?,?,?, '', '', ?, 0, '')`,
			r.id, r.reqID, make([]byte, 32), []byte(`{}`), r.state, 1000+i, r.errText, r.reasonText)
		if err != nil {
			t.Fatal(err)
		}
	}
	if err := db.Close(); err != nil {
		t.Fatal(err)
	}

	// Open and reopen twice to prove legacy rows stay legacy (NULL reason_meta) without backfilling.
	for attempt := range 2 {
		s, err := Open(dir, keyFile, "test")
		if err != nil {
			t.Fatalf("open %d: %v", attempt+1, err)
		}
		if version, err := s.SchemaVersion(ctx); err != nil || version != schemaVersion {
			s.Close()
			t.Fatalf("open %d: schema version = %d, err = %v; want %d", attempt+1, version, err, schemaVersion)
		}
		for _, want := range rows {
			got, err := s.Operation(ctx, want.id)
			if err != nil {
				s.Close()
				t.Fatalf("open %d: Operation(%s): %v", attempt+1, want.id, err)
			}
			if got.State != want.state || got.Err != want.errText || got.Reason != want.reasonText || !got.Public.IsZero() {
				s.Close()
				t.Fatalf("open %d: Operation(%s) = {state:%q err:%q reason:%q public:%+v}; want legacy {state:%q err:%q reason:%q zero public}",
					attempt+1, want.id, got.State, got.Err, got.Reason, got.Public, want.state, want.errText, want.reasonText)
			}
			var meta []byte
			if err := s.db.QueryRowContext(ctx, `SELECT reason_meta FROM operations WHERE id=?`, want.id).Scan(&meta); err != nil {
				s.Close()
				t.Fatal(err)
			}
			if meta != nil {
				s.Close()
				t.Fatalf("open %d: legacy operation %s had reason_meta backfilled: %q", attempt+1, want.id, string(meta))
			}
		}
		history, err := s.DeployHistory(ctx, "web")
		if err != nil {
			s.Close()
			t.Fatal(err)
		}
		if len(history) != 4 {
			s.Close()
			t.Fatalf("open %d: DeployHistory len = %d, want 4 failed rows", attempt+1, len(history))
		}
		for _, h := range history {
			if !h.Public.IsZero() {
				s.Close()
				t.Fatalf("open %d: legacy history row %s gained typed Public %+v", attempt+1, h.OperationID, h.Public)
			}
		}
		if err := s.Close(); err != nil {
			t.Fatal(err)
		}
	}
}

func TestTypedOperationReasonRoundTrip(t *testing.T) {
	s, dir, keyFile := testStore(t)
	ctx := t.Context()

	cases := []struct {
		name     string
		reqID    string
		state    string
		record   reason.Record
		checkAct bool
	}{
		{
			name:   "fixed step fallback",
			reqID:  "rt-fixed",
			state:  "failed",
			record: reason.RecordOf(reason.Fixed(reason.OperationFailed), reason.Fixed(reason.DeployPlan)),
		},
		{
			name:   "parameterised refusal",
			reqID:  "rt-param",
			state:  "failed",
			record: reason.RecordOf(reason.MissingSecret("LATE_DB"), reason.MissingSecret("LATE_DB")),
		},
		{
			name:   "fixed refusal with advice",
			reqID:  "rt-advice-fixed",
			state:  "failed",
			record: reason.RecordOf(reason.Fixed(reason.ReleaseRetired), reason.Fixed(reason.ReleaseRetired)),
		},
		{
			name:   "parameterised refusal with advice",
			reqID:  "rt-advice-param",
			state:  "failed",
			record: reason.RecordOf(reason.RoleHealthcheck("web", "worker"), reason.RoleHealthcheck("web", "worker")),
		},
		{
			name:   "long category with bounded step fallback",
			reqID:  "rt-long-fallback",
			state:  "failed",
			record: reason.RecordOf(reason.MissingSecret(strings.Repeat("A", 16384)), reason.Fixed(reason.DeployPlan)),
		},
		{
			name:     "active recovery_required with typed record",
			reqID:    "rt-active-rec",
			state:    "recovery_required",
			record:   reason.RecordOf(reason.Fixed(reason.OperationFailed), reason.Fixed(reason.DeployRollout)),
			checkAct: true,
		},
	}

	ids := make(map[string]string, len(cases))
	for _, tc := range cases {
		op, _, err := s.Admit(ctx, Admission{RequestID: tc.reqID, ActorID: "admin", Kind: "deploy", App: "web", PublicRequest: json.RawMessage(`{}`)})
		if err != nil {
			t.Fatalf("%s: Admit: %v", tc.name, err)
		}
		if err := s.Finish(ctx, op.ID, Outcome{State: tc.state, Public: tc.record}); err != nil {
			t.Fatalf("%s: Finish: %v", tc.name, err)
		}
		ids[tc.reqID] = op.ID
	}

	if err := s.Close(); err != nil {
		t.Fatal(err)
	}
	reopened, err := Open(dir, keyFile, "test")
	if err != nil {
		t.Fatal(err)
	}
	defer reopened.Close()

	history, err := reopened.DeployHistory(ctx, "web")
	if err != nil {
		t.Fatal(err)
	}
	histByID := make(map[string]HistoryOperation, len(history))
	for _, h := range history {
		histByID[h.OperationID] = h
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			id := ids[tc.reqID]
			assertOp := func(label string, got Operation) {
				t.Helper()
				if got.Err != tc.record.Category().Text() || got.Reason != tc.record.Reason().Text() {
					t.Fatalf("%s: text mismatch err=%q reason=%q; want err=%q reason=%q",
						label, got.Err, got.Reason, tc.record.Category().Text(), tc.record.Reason().Text())
				}
				if got.Public != tc.record {
					t.Fatalf("%s: Public = %+v, want %+v", label, got.Public, tc.record)
				}
				if got.Public.Category().Code() != tc.record.Category().Code() ||
					got.Public.Reason().Code() != tc.record.Reason().Code() ||
					got.Public.Reason().Advice() != tc.record.Reason().Advice() ||
					got.Public.Category().Advice() != tc.record.Category().Advice() {
					t.Fatalf("%s: codes/advice mismatch got=%+v want=%+v", label, got.Public, tc.record)
				}
			}

			gotOp, err := reopened.Operation(ctx, id)
			if err != nil {
				t.Fatal(err)
			}
			assertOp("Operation", gotOp)

			gotReq, err := reopened.OperationForRequest(ctx, tc.reqID)
			if err != nil {
				t.Fatal(err)
			}
			assertOp("OperationForRequest", gotReq)

			if tc.checkAct {
				gotActive, err := reopened.Active(ctx)
				if err != nil {
					t.Fatal(err)
				}
				assertOp("Active", gotActive)

				gotLatest, ok, err := reopened.LatestOperation(ctx, "web", "deploy", 0)
				if err != nil || !ok {
					t.Fatalf("LatestOperation = (%+v, %v, %v)", gotLatest, ok, err)
				}
				assertOp("LatestOperation", gotLatest)
			} else {
				h, ok := histByID[id]
				if !ok {
					t.Fatalf("missing %s from DeployHistory", id)
				}
				if h.Err != tc.record.Category().Text() || h.Reason != tc.record.Reason().Text() || h.Public != tc.record {
					t.Fatalf("DeployHistory[%s] = {err:%q reason:%q public:%+v}; want {err:%q reason:%q public:%+v}",
						id, h.Err, h.Reason, h.Public, tc.record.Category().Text(), tc.record.Reason().Text(), tc.record)
				}
			}
		})
	}
}

func TestTypedOperationReasonMetadataContainsNoOperands(t *testing.T) {
	longSecret := "CANARY_SECRET_" + strings.Repeat("Z", 4096)
	rec := reason.RecordOf(reason.MissingSecret(longSecret), reason.Fixed(reason.DeployPlan))
	data, err := encodeOperationReason(rec)
	if err != nil {
		t.Fatal(err)
	}
	if strings.Contains(string(data), longSecret) || strings.Contains(string(data), "CANARY_SECRET") {
		t.Fatalf("metadata leaked secret name operand: %q", string(data))
	}
	if strings.Contains(string(data), "is not set") || strings.Contains(string(data), "deployment plan") {
		t.Fatalf("metadata contains rendered error/reason text: %q", string(data))
	}

	var members map[string]any
	if err := json.Unmarshal(data, &members); err != nil {
		t.Fatal(err)
	}
	allowed := []string{"version", "category_code", "reason_code", "advice"}
	for k := range members {
		if !slices.Contains(allowed, k) {
			t.Errorf("unexpected metadata member %q in %s", k, string(data))
		}
	}
	if _, hasAdvice := members["advice"]; hasAdvice {
		t.Errorf("expected advice omitted when empty: %s", string(data))
	}
}

func TestStoredParameterisedReasonKeepsItsRendering(t *testing.T) {
	// Historical wording for a parameterised code survives storage decoding without re-running constructors.
	const historical = "secret LEGACY_DB_NAME was missing in an older release"
	meta := []byte(`{"version":1,"category_code":"workload.secret_absent","reason_code":"workload.secret_absent"}`)
	got, err := decodeOperationReason(meta, historical, historical)
	if err != nil {
		t.Fatalf("decodeOperationReason rejected valid historical parameterised rendering: %v", err)
	}
	if got.Category().Code() != reason.WorkloadSecretAbsent || got.Category().Text() != historical {
		t.Fatalf("category = {code:%q text:%q}, want {%q, %q}", got.Category().Code(), got.Category().Text(), reason.WorkloadSecretAbsent, historical)
	}
	if got.Reason().Code() != reason.WorkloadSecretAbsent || got.Reason().Text() != historical || got.Reason().Advice() != "" {
		t.Fatalf("reason = {code:%q text:%q advice:%q}, want {%q, %q, \"\"}", got.Reason().Code(), got.Reason().Text(), got.Reason().Advice(), reason.WorkloadSecretAbsent, historical)
	}
}

func TestOperationReasonMetadataRejectsInvalidRecords(t *testing.T) {
	validText := "deploy failed before the rollout: deployment plan"
	retiredText := "rollback release is outside retained history; choose a release from kedgr history"
	retiredAdvice := "choose a release from kedgr history"

	cases := []struct {
		name     string
		meta     []byte
		category string
		text     string
	}{
		{"empty blob", []byte{}, validText, validText},
		{"malformed json spelling public error", []byte(`{bad`), "secret LATE_DB is not set", "secret LATE_DB is not set"},
		{"json null", []byte(`null`), validText, validText},
		{"json array", []byte(`[]`), validText, validText},
		{"wrong version 0", []byte(`{"version":0,"category_code":"operation.failed","reason_code":"deploy.plan"}`), "operation failed", validText},
		{"wrong version 2", []byte(`{"version":2,"category_code":"operation.failed","reason_code":"deploy.plan"}`), "operation failed", validText},
		{"missing version", []byte(`{"category_code":"operation.failed","reason_code":"deploy.plan"}`), "operation failed", validText},
		{"null version", []byte(`{"version":null,"category_code":"operation.failed","reason_code":"deploy.plan"}`), "operation failed", validText},
		{"missing category_code", []byte(`{"version":1,"reason_code":"deploy.plan"}`), "operation failed", validText},
		{"null category_code", []byte(`{"version":1,"category_code":null,"reason_code":"deploy.plan"}`), "operation failed", validText},
		{"missing reason_code", []byte(`{"version":1,"category_code":"operation.failed"}`), "operation failed", validText},
		{"null reason_code", []byte(`{"version":1,"category_code":"operation.failed","reason_code":null}`), "operation failed", validText},
		{"null advice", []byte(`{"version":1,"category_code":"operation.failed","reason_code":"deploy.plan","advice":null}`), "operation failed", validText},
		{"empty advice", []byte(`{"version":1,"category_code":"operation.failed","reason_code":"deploy.plan","advice":""}`), "operation failed", validText},
		{"extra field", []byte(`{"version":1,"category_code":"operation.failed","reason_code":"deploy.plan","extra":1}`), "operation failed", validText},
		{"duplicate key", []byte(`{"version":1,"version":1,"category_code":"operation.failed","reason_code":"deploy.plan"}`), "operation failed", validText},
		{"wrong case key", []byte(`{"Version":1,"category_code":"operation.failed","reason_code":"deploy.plan"}`), "operation failed", validText},
		{"mistyped version", []byte(`{"version":"1","category_code":"operation.failed","reason_code":"deploy.plan"}`), "operation failed", validText},
		{"mistyped advice", []byte(`{"version":1,"category_code":"rollback.release_retired","reason_code":"rollback.release_retired","advice":123}`), retiredText, retiredText},
		{"oversized metadata", append([]byte(`{"version":1,"category_code":"operation.failed","reason_code":"deploy.plan"}`), bytes.Repeat([]byte(" "), 16385)...), "operation failed", validText},
		{"both codes empty", []byte(`{"version":1,"category_code":"","reason_code":""}`), "", ""},
		{"unknown category code", []byte(`{"version":1,"category_code":"no.such.code","reason_code":"deploy.plan"}`), "something", validText},
		{"unknown reason code", []byte(`{"version":1,"category_code":"operation.failed","reason_code":"no.such.code"}`), "operation failed", "something"},
		{"fixed category text mismatch", []byte(`{"version":1,"category_code":"operation.failed","reason_code":"deploy.plan"}`), "secret LATE_DB is not set", validText},
		{"fixed reason text mismatch", []byte(`{"version":1,"category_code":"operation.failed","reason_code":"deploy.plan"}`), "operation failed", "deploy failed: compose up"},
		{"fixed advice mismatch", []byte(`{"version":1,"category_code":"rollback.release_retired","reason_code":"rollback.release_retired","advice":"kedgr history"}`), retiredText, retiredText},
		{"fixed advice omitted when required", []byte(`{"version":1,"category_code":"rollback.release_retired","reason_code":"rollback.release_retired"}`), retiredText, retiredText},
		{"advice on code that cannot carry advice", []byte(`{"version":1,"category_code":"operation.failed","reason_code":"deploy.plan","advice":"deployment plan"}`), "operation failed", validText},
		{"advice not suffix of explanation", []byte(`{"version":1,"category_code":"deploy.role_health_missing","reason_code":"deploy.role_health_missing","advice":"not a suffix"}`), "role web/main has no health check; set health on the role", "role web/main has no health check; set health on the role"},
		{"advice on absent explanation", []byte(`{"version":1,"category_code":"operation.failed","reason_code":"","advice":"do x"}`), "operation failed", ""},
		{"inconsistent actionable explanation vs different category", []byte(`{"version":1,"category_code":"operation.failed","reason_code":"rollback.release_retired","advice":"` + retiredAdvice + `"}`), "operation failed", retiredText},
		{"non-recovery category carrying parameterised actionable explanation", []byte(`{"version":1,"category_code":"operation.failed","reason_code":"deploy.role_health_missing","advice":"set health on the role or add a HEALTHCHECK to its image"}`), "operation failed", "role web/worker has no health check; set health on the role or add a HEALTHCHECK to its image"},
		{"inconsistent parameterised actionable texts", []byte(`{"version":1,"category_code":"workload.secret_absent","reason_code":"workload.secret_absent"}`), "secret A is not set", "secret B is not set"},
		{"actionable explanation without category", []byte(`{"version":1,"category_code":"","reason_code":"rollback.release_retired","advice":"` + retiredAdvice + `"}`), "", retiredText},
		{"non-printable category", []byte(`{"version":1,"category_code":"workload.secret_absent","reason_code":"deploy.plan"}`), "secret A\nB is not set", validText},
		{"non-printable explanation", []byte(`{"version":1,"category_code":"workload.secret_absent","reason_code":"workload.secret_absent"}`), "secret A\nB is not set", "secret A\nB is not set"},
		{"explanation over 300 bytes", []byte(`{"version":1,"category_code":"workload.secret_absent","reason_code":"workload.secret_absent"}`), "secret " + strings.Repeat("A", 300) + " is not set", "secret " + strings.Repeat("A", 300) + " is not set"},
		{"category code present with empty text", []byte(`{"version":1,"category_code":"operation.failed","reason_code":"deploy.plan"}`), "", validText},
		{"category code empty with non-empty text", []byte(`{"version":1,"category_code":"","reason_code":"deploy.plan"}`), "operation failed", validText},
		{"reason code empty with non-empty text", []byte(`{"version":1,"category_code":"operation.failed","reason_code":""}`), "operation failed", validText},
		{"category-only RecoveryResolved as explanation", []byte(`{"version":1,"category_code":"operation.failed","reason_code":"operation.recovery_resolved"}`), "operation failed", "recovery resolved by admin"},
		{"category-only OperationFailed as explanation", []byte(`{"version":1,"category_code":"operation.failed","reason_code":"operation.failed"}`), "operation failed", "operation failed"},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			if got, err := decodeOperationReason(tc.meta, tc.category, tc.text); err == nil {
				t.Fatalf("decodeOperationReason accepted invalid record: %+v", got)
			}
		})
	}

	if got := reason.RecordOf(reason.Fixed(reason.OperationFailed), reason.Fixed(reason.RecoveryResolved)); !got.IsZero() {
		t.Fatalf("RecordOf accepted category-only RecoveryResolved as explanation: %+v", got)
	}
	if got := reason.RecordOf(reason.Fixed(reason.OperationFailed), reason.Fixed(reason.OperationFailed)); !got.IsZero() {
		t.Fatalf("RecordOf accepted category-only OperationFailed as explanation: %+v", got)
	}
	if got := reason.RecordOf(reason.Fixed(reason.OperationFailed), reason.Fixed(reason.ReleaseRetired)); !got.IsZero() {
		t.Fatalf("RecordOf accepted non-RecoveryResolved category with fixed actionable explanation: %+v", got)
	}
	if got := reason.RecordOf(reason.Fixed(reason.OperationFailed), reason.RoleHealthcheck("web", "worker")); !got.IsZero() {
		t.Fatalf("RecordOf accepted non-RecoveryResolved category with parameterised actionable explanation: %+v", got)
	}

	// Prove a row with malformed non-null metadata in SQLite never falls through to displaying its text.
	s, _, _ := testStore(t)
	ctx := t.Context()
	op, _, err := s.Admit(ctx, Admission{RequestID: "bad-meta", ActorID: "admin", Kind: "deploy", App: "web", PublicRequest: json.RawMessage(`{}`)})
	if err != nil {
		t.Fatal(err)
	}
	if err := s.Finish(ctx, op.ID, Outcome{State: "failed", Public: reason.RecordOf(reason.MissingSecret("LATE_DB"), reason.MissingSecret("LATE_DB"))}); err != nil {
		t.Fatal(err)
	}
	if _, err := s.db.ExecContext(ctx, `UPDATE operations SET reason_meta=? WHERE id=?`, []byte(`{corrupt`), op.ID); err != nil {
		t.Fatal(err)
	}
	if got, err := s.Operation(ctx, op.ID); err == nil {
		t.Fatalf("Operation fell through on malformed non-null metadata: %+v", got)
	}
	if rows, err := s.DeployHistory(ctx, "web"); err == nil {
		t.Fatalf("DeployHistory fell through on malformed non-null metadata: %+v", rows)
	}
}

func TestEveryPublicRecordFitsOperationStorage(t *testing.T) {
	s, _, _ := testStore(t)
	ctx := t.Context()

	// 1. Run the real encoder and decoder across the entire fixed vocabulary.
	codes := reason.FixedCodes()
	if len(codes) == 0 {
		t.Fatal("FixedCodes returned empty slice")
	}
	for _, code := range codes {
		r := reason.Fixed(code)
		var rec reason.Record
		switch {
		case r.Actionable():
			rec = reason.RecordOf(r, r)
		case !reason.RecordOf(reason.Fixed(reason.OperationFailed), r).IsZero():
			rec = reason.RecordOf(reason.Fixed(reason.OperationFailed), r)
		default:
			rec = reason.RecordOf(r, reason.Fixed(reason.DeployPlan))
		}
		if rec.IsZero() {
			t.Fatalf("fixed code %q could not form a valid Record", code)
		}
		meta, err := encodeOperationReason(rec)
		if err != nil {
			t.Fatalf("encodeOperationReason(%q): %v", code, err)
		}
		if len(meta) == 0 || len(meta) > maxReasonMetadataBytes {
			t.Fatalf("fixed code %q metadata length = %d, want 1..%d", code, len(meta), maxReasonMetadataBytes)
		}
		decoded, err := decodeOperationReason(meta, rec.Category().Text(), rec.Reason().Text())
		if err != nil || decoded != rec {
			t.Fatalf("decodeOperationReason(%q) = (%+v, %v), want %+v", code, decoded, err, rec)
		}
	}

	// 2. Run the real encoder and store on a valid exactly-300-byte explanation.
	fitName := strings.Repeat("B", reason.MaxExplanationBytes-len("secret  is not set"))
	fitReason := reason.MissingSecret(fitName)
	if len(fitReason.Text()) != reason.MaxExplanationBytes || !fitReason.FitsExplanation() {
		t.Fatalf("expected 300-byte fitting explanation, got len=%d fits=%v", len(fitReason.Text()), fitReason.FitsExplanation())
	}
	fitRec := reason.RecordOf(fitReason, fitReason)
	fitMeta, err := encodeOperationReason(fitRec)
	if err != nil || len(fitMeta) > maxReasonMetadataBytes {
		t.Fatalf("encodeOperationReason(300-byte) = (len=%d, %v)", len(fitMeta), err)
	}
	fitOp, _, err := s.Admit(ctx, Admission{RequestID: "exact-300-fit", ActorID: "admin", Kind: "deploy", App: "web", PublicRequest: json.RawMessage(`{}`)})
	if err != nil {
		t.Fatal(err)
	}
	if err := s.Finish(ctx, fitOp.ID, Outcome{State: "failed", Public: fitRec}); err != nil {
		t.Fatalf("Finish rejected valid 300-byte explanation: %v", err)
	}
	gotFit, err := s.Operation(ctx, fitOp.ID)
	if err != nil || gotFit.Public != fitRec {
		t.Fatalf("re-read 300-byte record = (%+v, %v), want %+v", gotFit.Public, err, fitRec)
	}

	// 3. Metadata size is independent of a 16,384-character category operand.
	shortRec := reason.RecordOf(reason.MissingSecret("A"), reason.Fixed(reason.DeployPlan))
	longRec := reason.RecordOf(reason.MissingSecret(strings.Repeat("A", 16384)), reason.Fixed(reason.DeployPlan))
	shortMeta, err := encodeOperationReason(shortRec)
	if err != nil {
		t.Fatal(err)
	}
	longMeta, err := encodeOperationReason(longRec)
	if err != nil {
		t.Fatal(err)
	}
	if len(shortMeta) != len(longMeta) {
		t.Fatalf("metadata size depended on category length: short=%d long=%d", len(shortMeta), len(longMeta))
	}

	// Store the 16,384-character refusal in the real migrated database and confirm CHECK accepts it.
	op, _, err := s.Admit(ctx, Admission{RequestID: "long-secret-fit", ActorID: "admin", Kind: "deploy", App: "web", PublicRequest: json.RawMessage(`{}`)})
	if err != nil {
		t.Fatal(err)
	}
	if err := s.Finish(ctx, op.ID, Outcome{State: "failed", Public: longRec}); err != nil {
		t.Fatalf("Finish rejected valid 16,384-char category with bounded step: %v", err)
	}
	got, err := s.Operation(ctx, op.ID)
	if err != nil || got.Public != longRec {
		t.Fatalf("re-read long record = (%+v, %v), want %+v", got.Public, err, longRec)
	}

	// 4. Maximum-length legal code (96 bytes) and advice (300 bytes) with worst-case JSON escaping (6x) still fit well under 16,384 bytes.
	worst := reasonMetadata{
		Version:      1,
		CategoryCode: reason.Code(strings.Repeat("<", reason.MaxCodeBytes)),
		ReasonCode:   reason.Code(strings.Repeat(">", reason.MaxCodeBytes)),
		Advice:       strings.Repeat("&", reason.MaxAdviceBytes),
	}
	encodedWorst, err := json.Marshal(worst)
	if err != nil {
		t.Fatal(err)
	}
	if len(encodedWorst) > maxReasonMetadataBytes {
		t.Fatalf("worst-case bounded metadata length = %d, exceeds SQL limit %d", len(encodedWorst), maxReasonMetadataBytes)
	}

	// 5. Real SQLite CHECK constraint rejects oversized (>16384) and empty (0-byte) blobs and non-blob values.
	if _, err := s.db.ExecContext(ctx, `UPDATE operations SET reason_meta=? WHERE id=?`, bytes.Repeat([]byte(" "), maxReasonMetadataBytes+1), op.ID); err == nil {
		t.Fatal("SQLite CHECK accepted metadata > 16384 bytes")
	}
	if _, err := s.db.ExecContext(ctx, `UPDATE operations SET reason_meta=? WHERE id=?`, []byte{}, op.ID); err == nil {
		t.Fatal("SQLite CHECK accepted empty 0-byte metadata blob")
	}
	if _, err := s.db.ExecContext(ctx, `UPDATE operations SET reason_meta=? WHERE id=?`, "not-a-blob", op.ID); err == nil {
		t.Fatal("SQLite CHECK accepted TEXT in reason_meta")
	}
}

func TestFinishKeepsReasonAndMetadataTogether(t *testing.T) {
	ctx := t.Context()

	t.Run("atomic single update writes reason and metadata together", func(t *testing.T) {
		s, _, _ := testStore(t)
		// Abort if any UPDATE statement writes a failed reason before writing reason_meta.
		if _, err := s.db.ExecContext(ctx, `CREATE TEMP TRIGGER require_atomic_reason_meta BEFORE UPDATE ON operations BEGIN
			SELECT RAISE(ABORT, 'reason and metadata updated separately')
			WHERE NEW.state = 'failed' AND NEW.reason <> '' AND NEW.reason_meta IS NULL;
		END`); err != nil {
			t.Fatal(err)
		}
		op, _, err := s.Admit(ctx, Admission{RequestID: "atomic-1", ActorID: "admin", Kind: "deploy", App: "web", PublicRequest: json.RawMessage(`{}`)})
		if err != nil {
			t.Fatal(err)
		}
		rec := reason.RecordOf(reason.MissingSecret("LATE_DB"), reason.MissingSecret("LATE_DB"))
		if err := s.Finish(ctx, op.ID, Outcome{State: "failed", Public: rec}); err != nil {
			t.Fatalf("Finish failed atomic update check: %v", err)
		}
		// Default terminal event uses the selected typed reason.
		events, err := s.EventsAfter(ctx, op.ID, 0, 100)
		if err != nil || len(events) == 0 {
			t.Fatalf("events = %+v, %v", events, err)
		}
		var ev api.OutcomeEvent
		if err := json.Unmarshal(events[len(events)-1].Data, &ev); err != nil {
			t.Fatal(err)
		}
		if ev.State != "failed" || ev.Reason != "secret LATE_DB is not set" {
			t.Fatalf("default terminal event = %+v, want failed / secret LATE_DB is not set", ev)
		}
	})

	t.Run("explicit event precedence", func(t *testing.T) {
		s, _, _ := testStore(t)
		op, _, err := s.Admit(ctx, Admission{RequestID: "explicit-ev", ActorID: "admin", Kind: "deploy", App: "web", PublicRequest: json.RawMessage(`{}`)})
		if err != nil {
			t.Fatal(err)
		}
		rec := reason.RecordOf(reason.Fixed(reason.OperationFailed), reason.Fixed(reason.DeployPlan))
		custom := json.RawMessage(`{"state":"failed","reason":"custom explicit event"}`)
		if err := s.Finish(ctx, op.ID, Outcome{State: "failed", Public: rec, Event: custom}); err != nil {
			t.Fatal(err)
		}
		events, err := s.EventsAfter(ctx, op.ID, 0, 100)
		if err != nil || len(events) == 0 {
			t.Fatalf("events = %+v, %v", events, err)
		}
		if string(events[len(events)-1].Data) != string(custom) {
			t.Fatalf("explicit event overwritten: got %s, want %s", string(events[len(events)-1].Data), string(custom))
		}
	})

	t.Run("carries earlier typed reason and metadata forward together", func(t *testing.T) {
		s, _, _ := testStore(t)
		op, _, err := s.Admit(ctx, Admission{RequestID: "carry-1", ActorID: "admin", Kind: "deploy", App: "web", PublicRequest: json.RawMessage(`{}`)})
		if err != nil {
			t.Fatal(err)
		}
		first := reason.RecordOf(reason.Fixed(reason.OperationFailed), reason.Fixed(reason.DeployRollout))
		if err := s.Finish(ctx, op.ID, Outcome{State: "recovery_required", Public: first}); err != nil {
			t.Fatal(err)
		}
		// Finish again carrying no new explanation: earlier reason and metadata stay paired.
		if err := s.Finish(ctx, op.ID, Outcome{State: "failed", Public: reason.RecordOf(reason.Fixed(reason.OperationFailed), reason.Reason{})}); err != nil {
			t.Fatal(err)
		}
		got, err := s.Operation(ctx, op.ID)
		if err != nil {
			t.Fatal(err)
		}
		if got.Reason != first.Reason().Text() || got.Public != first {
			t.Fatalf("carried record = {reason:%q public:%+v}, want %+v", got.Reason, got.Public, first)
		}
		events, err := s.EventsAfter(ctx, op.ID, 0, 100)
		if err != nil || len(events) == 0 {
			t.Fatalf("events = %+v, %v", events, err)
		}
		var ev api.OutcomeEvent
		if err := json.Unmarshal(events[len(events)-1].Data, &ev); err != nil {
			t.Fatal(err)
		}
		if ev.Reason != first.Reason().Text() {
			t.Fatalf("default terminal event did not use carried reason: %+v", ev)
		}
	})

	t.Run("zero-public finish carries forward prior typed record whole", func(t *testing.T) {
		s, _, _ := testStore(t)
		op, _, err := s.Admit(ctx, Admission{RequestID: "carry-str-change", ActorID: "admin", Kind: "deploy", App: "web", PublicRequest: json.RawMessage(`{}`)})
		if err != nil {
			t.Fatal(err)
		}
		first := reason.RecordOf(reason.Fixed(reason.OperationFailed), reason.Fixed(reason.DeployRollout))
		if err := s.Finish(ctx, op.ID, Outcome{State: "recovery_required", Public: first}); err != nil {
			t.Fatal(err)
		}
		if err := s.Finish(ctx, op.ID, Outcome{State: "failed"}); err != nil {
			t.Fatal(err)
		}
		got, err := s.Operation(ctx, op.ID)
		if err != nil {
			t.Fatal(err)
		}
		if got.Err != first.Category().Text() || got.Reason != first.Reason().Text() || got.Public != first {
			t.Fatalf("carried record after changed string Err = {err:%q reason:%q public:%+v}, want {err:%q reason:%q public:%+v}",
				got.Err, got.Reason, got.Public, first.Category().Text(), first.Reason().Text(), first)
		}
		var meta []byte
		if err := s.db.QueryRowContext(ctx, `SELECT reason_meta FROM operations WHERE id=?`, op.ID).Scan(&meta); err != nil {
			t.Fatal(err)
		}
		if meta == nil {
			t.Fatal("string-only Finish dropped reason_meta while carrying prior reason text")
		}
	})

	t.Run("rejected settings, protection and transaction rollback leave operation unchanged", func(t *testing.T) {
		s, _, _ := testStore(t)
		op, _, err := s.Admit(ctx, Admission{RequestID: "rollback-1", ActorID: "admin", Kind: "deploy", App: "web", PublicRequest: json.RawMessage(`{}`)})
		if err != nil {
			t.Fatal(err)
		}
		rec := reason.RecordOf(reason.MissingSecret("LATE_DB"), reason.MissingSecret("LATE_DB"))

		if err := s.Finish(ctx, op.ID, Outcome{State: "failed", Public: rec, Settings: &Settings{}}); err == nil {
			t.Fatal("accepted settings without release")
		}
		if err := s.Finish(ctx, op.ID, Outcome{State: "failed", Public: rec, Protected: true}); err == nil {
			t.Fatal("accepted protection without release")
		}
		// Invalid event forces rollback AFTER UPDATE operations has already run inside the transaction.
		if err := s.Finish(ctx, op.ID, Outcome{State: "failed", Public: rec, Event: json.RawMessage(`not-json`)}); err == nil {
			t.Fatal("accepted invalid event JSON")
		}

		got, err := s.Operation(ctx, op.ID)
		if err != nil {
			t.Fatal(err)
		}
		if got.State != "running" || got.Err != "" || got.Reason != "" || !got.Public.IsZero() {
			t.Fatalf("rolled-back Finish mutated operation: %+v", got)
		}
		var meta []byte
		if err := s.db.QueryRowContext(ctx, `SELECT reason_meta FROM operations WHERE id=?`, op.ID).Scan(&meta); err != nil {
			t.Fatal(err)
		}
		if meta != nil {
			t.Fatalf("rolled-back Finish left reason_meta behind: %q", string(meta))
		}
	})

	t.Run("rejects RecoveryResolved category on ordinary Finish", func(t *testing.T) {
		s, _, _ := testStore(t)
		op, _, err := s.Admit(ctx, Admission{RequestID: "finish-recovery-cat", ActorID: "admin", Kind: "deploy", App: "web", PublicRequest: json.RawMessage(`{}`)})
		if err != nil {
			t.Fatal(err)
		}
		beforeEvents, err := s.EventsAfter(ctx, op.ID, 0, 100)
		if err != nil {
			t.Fatal(err)
		}
		forged := reason.RecordOf(reason.Fixed(reason.RecoveryResolved), reason.RoleHealthcheck("web", "worker"))
		if forged.IsZero() {
			t.Fatal("expected valid RecoveryResolved + actionable record")
		}
		if err := s.Finish(ctx, op.ID, Outcome{State: "failed", Public: forged}); err == nil {
			t.Fatal("Finish accepted RecoveryResolved category on an ordinary operation")
		}
		got, err := s.Operation(ctx, op.ID)
		if err != nil {
			t.Fatal(err)
		}
		if got.State != "running" || got.Err != "" || got.Reason != "" || !got.Public.IsZero() {
			t.Fatalf("rejected Finish mutated operation: %+v", got)
		}
		var meta []byte
		if err := s.db.QueryRowContext(ctx, `SELECT reason_meta FROM operations WHERE id=?`, op.ID).Scan(&meta); err != nil {
			t.Fatal(err)
		}
		if meta != nil {
			t.Fatalf("rejected Finish wrote reason_meta: %q", string(meta))
		}
		afterEvents, err := s.EventsAfter(ctx, op.ID, 0, 100)
		if err != nil {
			t.Fatal(err)
		}
		if len(afterEvents) != len(beforeEvents) {
			t.Fatalf("rejected Finish appended events: got %d, want %d", len(afterEvents), len(beforeEvents))
		}
	})
}

func TestResolveRecoveryPreservesTypedAndLegacyReasons(t *testing.T) {
	ctx := context.Background()
	admin := Actor{ID: "admin", Name: "admin", Remote: "127.0.0.1"}

	t.Run("no prior explanation uses typed resolution step", func(t *testing.T) {
		s, _, _ := testStore(t)
		op, _, err := s.Admit(ctx, Admission{RequestID: "rr-none", ActorID: "actor", Kind: "deploy", App: "web", PublicRequest: json.RawMessage(`{}`)})
		if err != nil {
			t.Fatal(err)
		}
		if err := s.Finish(ctx, op.ID, Outcome{State: "recovery_required", Public: reason.RecordOf(reason.Fixed(reason.ServiceRecoveryRequired), reason.Reason{})}); err != nil {
			t.Fatal(err)
		}
		if err := s.ResolveRecovery(ctx, admin, op.ID, "private operator note", reason.Fixed(reason.OperationResolution)); err != nil {
			t.Fatal(err)
		}
		got, err := s.Operation(ctx, op.ID)
		if err != nil {
			t.Fatal(err)
		}
		wantRec := reason.RecordOf(reason.Fixed(reason.RecoveryResolved), reason.Fixed(reason.OperationResolution))
		if got.State != "failed" || got.Err != "recovery resolved by admin" || got.Reason != "operation failed: recovery resolution" || got.Public != wantRec {
			t.Fatalf("got = {state:%q err:%q reason:%q public:%+v}, want %+v", got.State, got.Err, got.Reason, got.Public, wantRec)
		}
		events, err := s.EventsAfter(ctx, op.ID, 0, 100)
		if err != nil || len(events) == 0 {
			t.Fatalf("events = %+v, %v", events, err)
		}
		var ev api.OutcomeEvent
		if err := json.Unmarshal(events[len(events)-1].Data, &ev); err != nil {
			t.Fatal(err)
		}
		if ev.Reason != "private operator note" {
			t.Fatalf("event note = %q, want private operator note", ev.Reason)
		}
	})

	t.Run("prior typed reason is preserved", func(t *testing.T) {
		s, _, _ := testStore(t)
		op, _, err := s.Admit(ctx, Admission{RequestID: "rr-typed", ActorID: "actor", Kind: "deploy", App: "web", PublicRequest: json.RawMessage(`{}`)})
		if err != nil {
			t.Fatal(err)
		}
		prior := reason.RecordOf(reason.Fixed(reason.OperationFailed), reason.Fixed(reason.DeployRollout))
		if err := s.Finish(ctx, op.ID, Outcome{State: "recovery_required", Public: prior}); err != nil {
			t.Fatal(err)
		}
		if err := s.ResolveRecovery(ctx, admin, op.ID, "operator inspected service", reason.Fixed(reason.OperationResolution)); err != nil {
			t.Fatal(err)
		}
		got, err := s.Operation(ctx, op.ID)
		if err != nil {
			t.Fatal(err)
		}
		wantRec := reason.RecordOf(reason.Fixed(reason.RecoveryResolved), reason.Fixed(reason.DeployRollout))
		if got.State != "failed" || got.Err != "recovery resolved by admin" || got.Reason != "deploy failed: service rollout" || got.Public != wantRec {
			t.Fatalf("got = {state:%q err:%q reason:%q public:%+v}, want %+v", got.State, got.Err, got.Reason, got.Public, wantRec)
		}
	})

	t.Run("prior actionable typed reason with advice survives reopen", func(t *testing.T) {
		s, dir, keyFile := testStore(t)
		op, _, err := s.Admit(ctx, Admission{RequestID: "rr-actionable-advice", ActorID: "actor", Kind: "deploy", App: "web", PublicRequest: json.RawMessage(`{}`)})
		if err != nil {
			t.Fatal(err)
		}
		actionable := reason.RoleHealthcheck("web", "worker")
		prior := reason.RecordOf(actionable, actionable)
		if err := s.Finish(ctx, op.ID, Outcome{State: "recovery_required", Public: prior}); err != nil {
			t.Fatal(err)
		}
		if err := s.ResolveRecovery(ctx, admin, op.ID, "operator inspected role", reason.Fixed(reason.OperationResolution)); err != nil {
			t.Fatal(err)
		}
		if err := s.Close(); err != nil {
			t.Fatal(err)
		}
		reopened, err := Open(dir, keyFile, "test")
		if err != nil {
			t.Fatal(err)
		}
		defer reopened.Close()
		got, err := reopened.Operation(ctx, op.ID)
		if err != nil {
			t.Fatal(err)
		}
		wantCat := reason.Fixed(reason.RecoveryResolved)
		wantRec := reason.RecordOf(wantCat, actionable)
		if got.State != "failed" || got.Err != wantCat.Text() || got.Reason != actionable.Text() || got.Public != wantRec {
			t.Fatalf("reopened actionable recovery = {state:%q err:%q reason:%q public:%+v}, want {state:\"failed\" err:%q reason:%q public:%+v}",
				got.State, got.Err, got.Reason, got.Public, wantCat.Text(), actionable.Text(), wantRec)
		}
		if got.Public.Category().Code() != reason.RecoveryResolved || got.Public.Category().Advice() != "" {
			t.Fatalf("reopened category code/advice = {%q, %q}, want {%q, \"\"}",
				got.Public.Category().Code(), got.Public.Category().Advice(), reason.RecoveryResolved)
		}
		if got.Public.Reason().Code() != reason.RoleHealthMissing || got.Public.Reason().Advice() != actionable.Advice() {
			t.Fatalf("reopened reason code/advice = {%q, %q}, want {%q, %q}",
				got.Public.Reason().Code(), got.Public.Reason().Advice(), reason.RoleHealthMissing, actionable.Advice())
		}
		history, err := reopened.DeployHistory(ctx, "web")
		if err != nil {
			t.Fatal(err)
		}
		if len(history) != 1 || history[0].OperationID != op.ID || history[0].Err != wantCat.Text() || history[0].Reason != actionable.Text() || history[0].Public != wantRec {
			t.Fatalf("reopened DeployHistory = %+v, want 1 row with err=%q reason=%q public=%+v",
				history, wantCat.Text(), actionable.Text(), wantRec)
		}
		events, err := reopened.EventsAfter(ctx, op.ID, 0, 100)
		if err != nil || len(events) == 0 {
			t.Fatalf("reopened events = %+v, %v", events, err)
		}
		last := events[len(events)-1]
		var ev api.OutcomeEvent
		if err := json.Unmarshal(last.Data, &ev); err != nil {
			t.Fatal(err)
		}
		if last.Kind != "failed" || ev.State != "failed" || ev.Reason != "operator inspected role" {
			t.Fatalf("reopened final event = {kind:%q data:%+v}, want failed / operator inspected role", last.Kind, ev)
		}
	})

	t.Run("prior legacy reason stays a legacy projection", func(t *testing.T) {
		s, _, _ := testStore(t)
		op, _, err := s.Admit(ctx, Admission{RequestID: "rr-legacy", ActorID: "actor", Kind: "deploy", App: "web", PublicRequest: json.RawMessage(`{}`)})
		if err != nil {
			t.Fatal(err)
		}
		const richer = "role web: task exited with code 1"
		if err := s.Finish(ctx, op.ID, Outcome{State: "recovery_required"}); err != nil {
			t.Fatal(err)
		}
		if _, err := s.db.ExecContext(ctx, `UPDATE operations SET error=?, reason=?, reason_meta=NULL WHERE id=?`, "service recovery required", richer, op.ID); err != nil {
			t.Fatal(err)
		}
		if err := s.ResolveRecovery(ctx, admin, op.ID, "operator deleted container", reason.Fixed(reason.OperationResolution)); err != nil {
			t.Fatal(err)
		}
		got, err := s.Operation(ctx, op.ID)
		if err != nil {
			t.Fatal(err)
		}
		if got.State != "failed" || got.Err != "recovery resolved by admin" || got.Reason != richer || !got.Public.IsZero() {
			t.Fatalf("got = {state:%q err:%q reason:%q public:%+v}, want legacy projection with %q", got.State, got.Err, got.Reason, got.Public, richer)
		}
		var meta []byte
		if err := s.db.QueryRowContext(ctx, `SELECT reason_meta FROM operations WHERE id=?`, op.ID).Scan(&meta); err != nil {
			t.Fatal(err)
		}
		if meta != nil {
			t.Fatalf("legacy recovery row unexpectedly gained metadata: %q", string(meta))
		}
	})
}

// A text-only row from an older agent (NULL reason_meta) that stored the surplus-
// removal wording as its error must still read as failed in the operation and in
// history after the live code became actionable.
func TestLegacyUnitRemovalFailedTextOnlyRowStillReadable(t *testing.T) {
	unit := reason.Fixed(reason.UnitRemovalFailed)
	if !unit.Actionable() {
		t.Fatalf("live UnitRemovalFailed is not actionable")
	}
	s, _, _ := testStore(t)
	ctx := t.Context()
	op, _, err := s.Admit(ctx, Admission{RequestID: "legacy-unit-removal-text", ActorID: "admin", Kind: "deploy", App: "web", PublicRequest: json.RawMessage(`{}`)})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := s.db.ExecContext(ctx, `UPDATE operations SET state='failed', error=?, reason=?, reason_meta=NULL WHERE id=?`, unit.Text(), "", op.ID); err != nil {
		t.Fatal(err)
	}
	read, err := s.Operation(ctx, op.ID)
	if err != nil {
		t.Fatalf("Operation rejected text-only unit-removal row: %v", err)
	}
	if read.State != "failed" || read.Err != unit.Text() || read.Reason != "" || !read.Public.IsZero() {
		t.Fatalf("Operation = {state:%q err:%q reason:%q public:%+v}, want failed legacy text-only row", read.State, read.Err, read.Reason, read.Public)
	}
	history, err := s.DeployHistory(ctx, "web")
	if err != nil {
		t.Fatalf("DeployHistory rejected text-only unit-removal row: %v", err)
	}
	if len(history) != 1 || history[0].State != "failed" || history[0].Err != unit.Text() || history[0].Reason != "" || !history[0].Public.IsZero() {
		t.Fatalf("DeployHistory = %+v, want one failed legacy text-only entry", history)
	}
}

// Older agents stored UnitRemovalFailed as a category with the surplus-removal step
// as the explanation and no advice field. That shape must keep decoding after the
// code becomes actionable, so history can still read the failed operation.
func TestOldUnitRemovalFailedCategoryWithStepStillDecodes(t *testing.T) {
	unit := reason.Fixed(reason.UnitRemovalFailed)
	step := reason.Fixed(reason.DeploySurplusRemoval)
	meta := []byte(`{"version":1,"category_code":"deploy.unit_removal_failed","reason_code":"deploy.surplus_removal"}`)
	got, err := decodeOperationReason(meta, unit.Text(), step.Text())
	if err != nil {
		t.Fatalf("decodeOperationReason rejected older unit-removal category with step explanation: %v", err)
	}
	if got.Category().Code() != reason.UnitRemovalFailed || got.Category().Text() != unit.Text() {
		t.Fatalf("category = {code:%q text:%q}, want {%q, %q}", got.Category().Code(), got.Category().Text(), reason.UnitRemovalFailed, unit.Text())
	}
	if got.Reason().Code() != reason.DeploySurplusRemoval || got.Reason().Text() != step.Text() {
		t.Fatalf("reason = {code:%q text:%q}, want {%q, %q}", got.Reason().Code(), got.Reason().Text(), reason.DeploySurplusRemoval, step.Text())
	}

	s, _, _ := testStore(t)
	ctx := t.Context()
	op, _, err := s.Admit(ctx, Admission{RequestID: "old-unit-removal", ActorID: "admin", Kind: "deploy", App: "web", PublicRequest: json.RawMessage(`{}`)})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := s.db.ExecContext(ctx, `UPDATE operations SET state='failed', error=?, reason=?, reason_meta=? WHERE id=?`, unit.Text(), step.Text(), meta, op.ID); err != nil {
		t.Fatal(err)
	}
	read, err := s.Operation(ctx, op.ID)
	if err != nil {
		t.Fatalf("Operation rejected older unit-removal record: %v", err)
	}
	if read.State != "failed" || read.Err != unit.Text() || read.Reason != step.Text() || read.Public != got {
		t.Fatalf("Operation = {state:%q err:%q reason:%q public:%+v}, want failed with decoded record", read.State, read.Err, read.Reason, read.Public)
	}
	history, err := s.DeployHistory(ctx, "web")
	if err != nil {
		t.Fatalf("DeployHistory rejected older unit-removal record: %v", err)
	}
	if len(history) != 1 || history[0].State != "failed" || history[0].Err != unit.Text() || history[0].Reason != step.Text() {
		t.Fatalf("DeployHistory = %+v, want one failed entry with older category and step texts", history)
	}
}
