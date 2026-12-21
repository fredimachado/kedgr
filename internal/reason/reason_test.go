package reason

import (
	"encoding/json"
	"errors"
	"fmt"
	"math"
	"reflect"
	"strings"
	"testing"
	"time"
)

type lookalikeReason struct {
	code Code
	text string
}

func (l lookalikeReason) Code() Code    { return l.code }
func (l lookalikeReason) Text() string  { return l.text }
func (l lookalikeReason) Error() string { return l.text }

func TestFixedReasonVocabulary(t *testing.T) {
	if len(fixedDefinitions) == 0 {
		t.Fatal("fixedDefinitions is empty")
	}

	// Verify Reason has no exported fields and does not implement json.Unmarshaler.
	rt := reflect.TypeOf(Reason{})
	for i := range rt.NumField() {
		if rt.Field(i).IsExported() {
			t.Errorf("Reason field %q must be unexported", rt.Field(i).Name)
		}
	}
	if reflect.TypeOf((*Reason)(nil)).Implements(reflect.TypeOf((*json.Unmarshaler)(nil)).Elem()) {
		t.Error("Reason must not implement json.Unmarshaler")
	}

	seenCodes := make(map[Code]bool, len(fixedDefinitions))
	seenStepTexts := make(map[string]Code)

	for _, def := range fixedDefinitions {
		if def.code == "" {
			t.Errorf("empty code in fixedDefinitions: %+v", def)
		}
		if len(def.code) > MaxCodeBytes {
			t.Errorf("code %q length %d exceeds MaxCodeBytes (%d)", def.code, len(def.code), MaxCodeBytes)
		}
		if !isPrintableASCII(string(def.code)) {
			t.Errorf("code %q is not printable ASCII", def.code)
		}
		if seenCodes[def.code] {
			t.Errorf("duplicate fixed code %q", def.code)
		}
		seenCodes[def.code] = true

		if def.kind != category && def.kind != actionable {
			t.Errorf("fixed code %q has invalid kind %d", def.code, def.kind)
		}
		if def.text == "" {
			t.Errorf("fixed code %q has empty text", def.code)
		}
		if !isPrintableASCII(def.text) {
			t.Errorf("fixed code %q text %q is not printable ASCII", def.code, def.text)
		}
		if len(def.text) > MaxExplanationBytes {
			t.Errorf("fixed code %q text length %d exceeds MaxExplanationBytes (%d)", def.code, len(def.text), MaxExplanationBytes)
		}
		if def.advice != "" {
			if len(def.advice) > MaxAdviceBytes {
				t.Errorf("fixed code %q advice length %d exceeds MaxAdviceBytes (%d)", def.code, len(def.advice), MaxAdviceBytes)
			}
			if !isPrintableASCII(def.advice) {
				t.Errorf("fixed code %q advice %q is not printable ASCII", def.code, def.advice)
			}
			if !strings.HasSuffix(def.text, def.advice) {
				t.Errorf("fixed code %q text %q does not end with advice %q", def.code, def.text, def.advice)
			}
			if strings.Count(def.text, def.advice) != 1 {
				t.Errorf("fixed code %q advice %q appears %d times in %q", def.code, def.advice, strings.Count(def.text, def.advice), def.text)
			}
		}

		got := Fixed(def.code)
		if got.IsZero() {
			t.Errorf("Fixed(%q) returned zero", def.code)
		}
		if got.Code() != def.code || got.Text() != def.text || got.Error() != def.text || got.Advice() != def.advice {
			t.Errorf("Fixed(%q) = {code:%q text:%q advice:%q}, want %+v", def.code, got.Code(), got.Text(), got.Advice(), def)
		}
		if got.Actionable() != (def.kind == actionable) {
			t.Errorf("Fixed(%q).Actionable() = %v, want %v", def.code, got.Actionable(), def.kind == actionable)
		}
		if got.Evidence() {
			t.Errorf("Fixed(%q).Evidence() = true, want false", def.code)
		}
		if !got.FitsExplanation() {
			t.Errorf("Fixed(%q).FitsExplanation() = false, want true", def.code)
		}

		if def.kind == category && def.code != OperationFailed {
			if prev, dup := seenStepTexts[def.text]; dup {
				t.Errorf("duplicate step text %q shared by %q and %q", def.text, prev, def.code)
			}
			seenStepTexts[def.text] = def.code
		}
	}

	// Pin key fixed definitions for exact code, text, classification and advice.
	for _, tc := range []struct {
		code       Code
		text       string
		advice     string
		actionable bool
	}{
		{OperationFailed, "operation failed", "", false},
		{DeployPlan, "deploy failed before the rollout: deployment plan", "", false},
		{ComposeUp, "deploy failed: compose up", "", false},
		{ReleaseRetired, "rollback release is outside retained history; choose a release from kedgr history", "choose a release from kedgr history", true},
		{PruneImageRecording, "prune failed: image removal recording", "", false},
	} {
		got := Fixed(tc.code)
		if got.Code() != tc.code || got.Text() != tc.text || got.Advice() != tc.advice || got.Actionable() != tc.actionable {
			t.Errorf("Fixed(%q) = {code:%q text:%q advice:%q actionable:%v}; want {code:%q text:%q advice:%q actionable:%v}",
				tc.code, got.Code(), got.Text(), got.Advice(), got.Actionable(),
				tc.code, tc.text, tc.advice, tc.actionable)
		}
	}

	// Unknown and parameterised codes must never manufacture a message.
	fallback := Fixed(OperationFailed)
	for _, bad := range []Code{
		"",
		"unknown.code",
		"secret LATE_DB is not set",
		"deploy.plan ",
		"DEPLOY.PLAN",
		WorkloadSecretAbsent,
		WorkloadSecretManagedCredential,
		WorkloadSecretRegistryPassword,
		RoleHealthMissing,
		RunTimedOut,
	} {
		got := Fixed(bad)
		if got != fallback {
			t.Errorf("Fixed(%q) = %+v, want fallback %+v", bad, got, fallback)
		}
	}
}

func TestReasonConstructorsRejectInvalidOperands(t *testing.T) {
	fallback := Fixed(OperationFailed)

	// Valid endpoints for secret constructors.
	for _, name := range []string{"A", "_", "_0", "LATE_DB", "a_1_Z"} {
		if got := MissingSecret(name); got.Code() != WorkloadSecretAbsent || got.Text() != "secret "+name+" is not set" || !got.Actionable() || got.Evidence() {
			t.Errorf("MissingSecret(%q) = %+v", name, got)
		}
		if got := ManagedCredential(name); got.Code() != WorkloadSecretManagedCredential || got.Text() != "secret "+name+" is a managed Cloudflare credential, not a workload secret" || !got.Actionable() {
			t.Errorf("ManagedCredential(%q) = %+v", name, got)
		}
		if got := RegistryPassword(name); got.Code() != WorkloadSecretRegistryPassword || got.Text() != "secret "+name+" is a registry password, not a workload secret" || !got.Actionable() {
			t.Errorf("RegistryPassword(%q) = %+v", name, got)
		}
	}

	// Invalid secret names: empty, malformed, controls, non-ASCII, credential-shaped, oversized.
	invalidSecrets := []string{
		"",
		"1BAD",
		"BAD-NAME",
		"BAD.NAME",
		"BAD NAME",
		"A\nB",
		"A\rB",
		"A\tB",
		"A\x00B",
		"A\x1fB",
		"SECRET_Ω",
		"café",
		"bty.proj.env.secret-token",
		"postgres://user:pass@host/db",
		"Bearer tok123",
		"ghp_abc123\ninjected",
		strings.Repeat("A", MaxCategoryBytes),
	}
	for _, bad := range invalidSecrets {
		for _, tc := range []struct {
			name string
			fn   func(string) Reason
		}{
			{"MissingSecret", MissingSecret},
			{"ManagedCredential", ManagedCredential},
			{"RegistryPassword", RegistryPassword},
		} {
			got := tc.fn(bad)
			label := fmt.Sprintf("%q", bad)
			if len(bad) > 64 {
				label = fmt.Sprintf("len=%d", len(bad))
			}
			if got != fallback {
				t.Errorf("%s(%s) = %+v, want fallback %+v", tc.name, label, got, fallback)
			}
			if bad != "" && strings.Contains(got.Text(), bad) {
				t.Errorf("%s leaked invalid operand %s", tc.name, label)
			}
		}
	}

	// Valid endpoints for RoleHealthcheck (1-byte and 63-byte manifest identifiers).
	maxID := "a" + strings.Repeat("b", 61) + "9"
	for _, tc := range []struct{ app, role string }{
		{"a", "0"},
		{"web", "worker"},
		{"my-app_1", "bg_job-2"},
		{maxID, maxID},
	} {
		got := RoleHealthcheck(tc.app, tc.role)
		want := "role " + tc.app + "/" + tc.role + " has no health check; set health on the role or add a HEALTHCHECK to its image"
		if got.Code() != RoleHealthMissing || got.Text() != want || !got.Actionable() || !got.FitsExplanation() {
			t.Errorf("RoleHealthcheck(%q, %q) = %+v, want %q", tc.app, tc.role, got, want)
		}
	}

	// Invalid operands for RoleHealthcheck.
	tooLongID := strings.Repeat("a", 64)
	for _, tc := range []struct{ app, role string }{
		{"", "main"},
		{"web", ""},
		{"Web", "main"},
		{"web", "Main"},
		{"-web", "main"},
		{"_web", "main"},
		{"web", "-main"},
		{"web.1", "main"},
		{"web/1", "main"},
		{"web main", "main"},
		{"web\nmain", "main"},
		{"web\x00", "main"},
		{"wéb", "main"},
		{"web", "café"},
		{tooLongID, "main"},
		{"web", tooLongID},
		{"Bearer tok", "main"},
		{"postgres://u:p@h/d", "main"},
	} {
		got := RoleHealthcheck(tc.app, tc.role)
		if got != fallback {
			t.Errorf("RoleHealthcheck(%q, %q) = %+v, want fallback %+v", tc.app, tc.role, got, fallback)
		}
	}

	// Valid endpoints for RunTimeout (1s..24h).
	for _, tc := range []struct {
		d    time.Duration
		want string
	}{
		{time.Second, "run timed out after 1s"},
		{90 * time.Second, "run timed out after 1m30s"},
		{24 * time.Hour, "run timed out after 24h0m0s"},
	} {
		got := RunTimeout(tc.d)
		if got.Code() != RunTimedOut || got.Text() != tc.want || !got.Actionable() || !got.FitsExplanation() || got.Advice() != "" {
			t.Errorf("RunTimeout(%v) = %+v, want %q", tc.d, got, tc.want)
		}
	}

	// Invalid durations for RunTimeout.
	for _, d := range []time.Duration{
		time.Duration(math.MinInt64),
		-time.Second,
		0,
		time.Nanosecond,
		500 * time.Millisecond,
		999 * time.Millisecond,
		24*time.Hour + time.Nanosecond,
		25 * time.Hour,
		time.Duration(math.MaxInt64),
	} {
		if got := RunTimeout(d); got != fallback {
			t.Errorf("RunTimeout(%v) = %+v, want fallback %+v", d, got, fallback)
		}
	}
}

func TestLongSecretRefusalKeepsTheCategory(t *testing.T) {
	longName := strings.Repeat("A", 16384)
	cases := []struct {
		name   string
		fn     func(string) Reason
		code   Code
		prefix string
		suffix string
	}{
		{"missing", MissingSecret, WorkloadSecretAbsent, "secret ", " is not set"},
		{"managed credential", ManagedCredential, WorkloadSecretManagedCredential, "secret ", " is a managed Cloudflare credential, not a workload secret"},
		{"registry password", RegistryPassword, WorkloadSecretRegistryPassword, "secret ", " is a registry password, not a workload secret"},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			// 16,384-character secret name keeps full error, valid code, and reports FitsExplanation() == false.
			got := tc.fn(longName)
			want := tc.prefix + longName + tc.suffix
			if got.Code() != tc.code {
				t.Fatalf("code = %q, want %q", got.Code(), tc.code)
			}
			if got.Error() != want || got.Text() != want {
				t.Fatalf("len(text) = %d, want %d (must not truncate)", len(got.Text()), len(want))
			}
			if !got.Actionable() {
				t.Error("expected Actionable() == true")
			}
			if got.FitsExplanation() {
				t.Error("expected FitsExplanation() == false for 16,384-char secret name")
			}

			// Exact 300-byte and 301-byte explanation boundaries.
			frameLen := len(tc.prefix) + len(tc.suffix)
			fitName := strings.Repeat("B", MaxExplanationBytes-frameLen)
			fit := tc.fn(fitName)
			if len(fit.Text()) != MaxExplanationBytes {
				t.Fatalf("fit len = %d, want %d", len(fit.Text()), MaxExplanationBytes)
			}
			if !fit.FitsExplanation() {
				t.Errorf("300-byte explanation reported FitsExplanation() == false")
			}

			overName := strings.Repeat("B", MaxExplanationBytes-frameLen+1)
			over := tc.fn(overName)
			if len(over.Text()) != MaxExplanationBytes+1 {
				t.Fatalf("over len = %d, want %d (must not truncate)", len(over.Text()), MaxExplanationBytes+1)
			}
			if over.Code() != tc.code {
				t.Errorf("301-byte code = %q, want %q", over.Code(), tc.code)
			}
			if over.FitsExplanation() {
				t.Errorf("301-byte explanation reported FitsExplanation() == true")
			}

			// Admission bound (1 MiB) fits well within MaxCategoryBytes, and exact MaxCategoryBytes / +1 boundaries hold.
			const oneMiB = 1 << 20
			admittedName := strings.Repeat("C", oneMiB)
			admitted := tc.fn(admittedName)
			if admitted.Code() != tc.code || len(admitted.Text()) != oneMiB+frameLen || admitted.FitsExplanation() {
				t.Errorf("1 MiB secret name failed storage bound compatibility: code=%q len=%d fits=%v", admitted.Code(), len(admitted.Text()), admitted.FitsExplanation())
			}

			exactMaxName := strings.Repeat("D", MaxCategoryBytes-frameLen)
			exactMax := tc.fn(exactMaxName)
			if exactMax.Code() != tc.code || len(exactMax.Text()) != MaxCategoryBytes || exactMax.FitsExplanation() {
				t.Errorf("exact MaxCategoryBytes failed: code=%q len=%d fits=%v", exactMax.Code(), len(exactMax.Text()), exactMax.FitsExplanation())
			}

			overMaxName := strings.Repeat("D", MaxCategoryBytes-frameLen+1)
			overMax := tc.fn(overMaxName)
			if overMax != Fixed(OperationFailed) {
				t.Errorf("MaxCategoryBytes+1 = {code:%q len:%d}, want fallback %q", overMax.Code(), len(overMax.Text()), OperationFailed)
			}
		})
	}
}

func TestReasonExtractionPreservesProvenance(t *testing.T) {
	var zero Reason
	if !zero.IsZero() || zero.Actionable() || zero.Evidence() || zero.FitsExplanation() || zero.Code() != "" || zero.Text() != "" || zero.Error() != "" || zero.Advice() != "" {
		t.Fatalf("zero Reason has unexpected properties: %+v", zero)
	}
	ev := Reason{code: DeployPlan, text: "role web: task exited with code 1", kind: evidence}
	if ev.IsZero() || ev.Actionable() || !ev.Evidence() || !ev.FitsExplanation() {
		t.Fatalf("evidence Reason has unexpected properties: %+v", ev)
	}
	nonPrintable := Reason{code: DeployPlan, text: "role web: bad\nline", kind: evidence}
	if nonPrintable.FitsExplanation() {
		t.Fatal("non-printable text reported FitsExplanation() == true")
	}

	direct := MissingSecret("LATE_DB")
	fixed := Fixed(DeployPlan)
	retired := Fixed(ReleaseRetired)

	for _, tc := range []struct {
		name string
		err  error
		want Reason
	}{
		{"direct parameterised", direct, direct},
		{"direct fixed", fixed, fixed},
		{"direct fixed with advice", retired, retired},
		{"wrapped once", fmt.Errorf("planning failed: %w", direct), direct},
		{"wrapped twice", fmt.Errorf("outer: %w", fmt.Errorf("inner: %w", fixed)), fixed},
		{"joined after plain", errors.Join(errors.New("plain"), direct), direct},
		{"joined before plain", errors.Join(retired, errors.New("plain")), retired},
	} {
		t.Run(tc.name, func(t *testing.T) {
			got, ok := From(tc.err)
			if !ok || got != tc.want {
				t.Fatalf("From(%v) = (%+v, %v), want (%+v, true)", tc.err, got, ok, tc.want)
			}
		})
	}

	for _, tc := range []struct {
		name string
		err  error
	}{
		{"nil", nil},
		{"zero value", Reason{}},
		{"wrapped zero value", fmt.Errorf("wrapped: %w", Reason{})},
		{"plain spelling fixed generic", errors.New("operation failed")},
		{"plain spelling fixed step", errors.New("deploy failed before the rollout: deployment plan")},
		{"plain spelling fixed refusal", errors.New("rollback release is outside retained history; choose a release from kedgr history")},
		{"plain spelling missing secret", errors.New("secret LATE_DB is not set")},
		{"plain spelling role health", errors.New("role web/main has no health check; set health on the role or add a HEALTHCHECK to its image")},
		{"plain spelling run timeout", errors.New("run timed out after 1s")},
		{"wrapped plain spelling", fmt.Errorf("plan: %w", errors.New("secret LATE_DB is not set"))},
		{"lookalike interface type", lookalikeReason{code: DeployPlan, text: "deploy failed before the rollout: deployment plan"}},
	} {
		t.Run("reject "+tc.name, func(t *testing.T) {
			got, ok := From(tc.err)
			if ok || !got.IsZero() {
				t.Fatalf("From(%v) = (%+v, %v), want (zero, false)", tc.err, got, ok)
			}
		})
	}
}

func TestReasonAdviceIsPartOfTextOnce(t *testing.T) {
	withAdvice := []struct {
		name       string
		r          Reason
		wantAdvice string
	}{
		{
			name:       "fixed refusal with guidance",
			r:          Fixed(ReleaseRetired),
			wantAdvice: "choose a release from kedgr history",
		},
		{
			name:       "parameterised refusal with guidance",
			r:          RoleHealthcheck("web", "worker"),
			wantAdvice: "set health on the role or add a HEALTHCHECK to its image",
		},
	}
	for _, tc := range withAdvice {
		t.Run(tc.name, func(t *testing.T) {
			if tc.r.Advice() != tc.wantAdvice {
				t.Fatalf("Advice() = %q, want %q", tc.r.Advice(), tc.wantAdvice)
			}
			if tc.r.Error() != tc.r.Text() {
				t.Fatalf("Error() %q != Text() %q", tc.r.Error(), tc.r.Text())
			}
			if !strings.HasSuffix(tc.r.Text(), tc.wantAdvice) {
				t.Fatalf("Text() %q does not end with Advice() %q", tc.r.Text(), tc.wantAdvice)
			}
			if count := strings.Count(tc.r.Text(), tc.wantAdvice); count != 1 {
				t.Fatalf("Advice() %q appears %d times in Text() %q, want 1", tc.wantAdvice, count, tc.r.Text())
			}
			if !tc.r.FitsExplanation() {
				t.Fatalf("expected FitsExplanation() == true for %q", tc.r.Text())
			}
		})
	}

	withoutAdvice := []struct {
		name string
		r    Reason
	}{
		{"fixed step", Fixed(DeployPlan)},
		{"missing secret", MissingSecret("LATE_DB")},
		{"run timeout", RunTimeout(5 * time.Second)},
	}
	for _, tc := range withoutAdvice {
		t.Run(tc.name, func(t *testing.T) {
			if tc.r.Advice() != "" {
				t.Fatalf("Advice() = %q, want empty", tc.r.Advice())
			}
			if tc.r.Error() != tc.r.Text() {
				t.Fatalf("Error() %q != Text() %q", tc.r.Error(), tc.r.Text())
			}
		})
	}
}
