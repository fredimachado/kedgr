package monitor

import (
	"fmt"
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"testing"
	"time"
	"unicode/utf8"

	"kedgr/internal/state"
)

func TestFindingDifferenceUsesKeys(t *testing.T) {
	delivered := []string{"b", "a", "a"}
	res := Result{Findings: []Finding{{"b", "renamed"}, {"d", "fourth"}, {"a", "also renamed"}, {"c", "third"}, {"d", "duplicate"}}}
	got := compareFindings(delivered, res)
	if !reflect.DeepEqual(got.retained, []string{"a", "b"}) || !reflect.DeepEqual(got.current, []string{"a", "b", "c", "d"}) || !reflect.DeepEqual(got.added, []Finding{{"d", "fourth"}, {"c", "third"}}) {
		t.Fatalf("difference: %+v", got)
	}
	got.current[0] = "changed"
	if !reflect.DeepEqual(delivered, []string{"b", "a", "a"}) || res.Findings[0].Key != "b" {
		t.Fatal("difference changed its input")
	}
}

func TestFindingDifferenceForgetsAbsentKeys(t *testing.T) {
	for _, partial := range []bool{false, true} {
		res := Result{Findings: []Finding{{"a", "A"}}, FindingsIncomplete: partial}
		want := []string{"a"}
		if partial {
			want = []string{"a", "b"}
		}
		got := compareFindings([]string{"b", "a"}, res)
		if !reflect.DeepEqual(got.retained, want) || !reflect.DeepEqual(got.current, want) || len(got.added) != 0 {
			t.Errorf("partial=%v: %+v, want %v", partial, got, want)
		}
	}
	for _, res := range []Result{{}, {Findings: []Finding{}}, {FindingsIncomplete: true}} {
		got := compareFindings([]string{"a"}, res)
		want := 1
		if res.Findings != nil {
			want = 0
		}
		if len(got.retained) != want || len(got.current) != want {
			t.Errorf("empty inventory %+v: %+v", res, got)
		}
	}
}

// portsResult reports each key as a finding shown as "port KEY", in order, with a detail that lists them.
func portsResult(st string, keys ...string) Result {
	findings := make([]Finding, 0, len(keys))
	lines := make([]string, 0, len(keys))
	for _, k := range keys {
		findings = append(findings, Finding{Key: k, Text: "port " + k})
		lines = append(lines, "port "+k)
	}
	return Result{State: st, Detail: "listening: " + strings.Join(lines, ", "), Findings: findings}
}

func expectDeliveredKeys(t *testing.T, r *rig, name string, want ...string) {
	t.Helper()
	if got := r.stored(name).DeliveredKeys; !reflect.DeepEqual(got, want) && (len(got) != 0 || len(want) != 0) {
		t.Fatalf("delivered keys = %q, want %q", got, want)
	}
}

func TestFindingAlertFollowsDeliveredIncident(t *testing.T) {
	for _, tc := range []struct{ state, full, finding string }{
		{Warning, "🟠 demo/lab ports: listening: port a", "🟠 new findings: demo/lab ports: port c, port b"},
		{Critical, "🔴 demo/lab ports: listening: port a", "🔴 new findings: demo/lab ports: port c, port b"},
	} {
		t.Run(tc.state, func(t *testing.T) {
			r := newRig(t, openStore(t))
			c := &scripted{name: "ports", interval: time.Minute, failures: 1}
			r.checks = []Check{c}
			c.setResult(portsResult(tc.state, "a"))
			r.step(0)
			c.setResult(portsResult(tc.state, "a", "c", "b"))
			r.step(time.Minute)
			r.step(time.Minute)
			expectMessages(t, r.notifier.messages(), tc.full, tc.finding)
			expectDeliveredKeys(t, r, "ports", "a", "b", "c")
			if got := r.stored("ports"); got.Detail != "listening: port a, port c, port b" || got.NotifiedState != tc.state {
				t.Fatalf("stored check after the finding alert: %+v", got)
			}
		})
	}
}

func TestFindingAlertIgnoresDisplayChanges(t *testing.T) {
	r := newRig(t, openStore(t))
	c := &scripted{name: "ports", interval: time.Minute, failures: 1}
	r.checks = []Check{c}
	c.setResult(portsResult(Warning, "a", "b"))
	r.step(0)
	c.setResult(Result{State: Warning, Detail: "listening: renamed b, renamed a. A firewall may sit in front.",
		Findings: []Finding{{Key: "b", Text: "renamed b"}, {Key: "a", Text: "renamed a"}}})
	r.step(time.Minute)
	r.step(time.Minute)
	expectMessages(t, r.notifier.messages(), "🟠 demo/lab ports: listening: port a, port b")
	expectDeliveredKeys(t, r, "ports", "a", "b")
}

func TestFindingReturnsAfterRemovalAndRestart(t *testing.T) {
	dir := filepath.Join(t.TempDir(), "state")
	if err := os.Mkdir(dir, 0700); err != nil {
		t.Fatal(err)
	}
	if err := state.CopyTestDatabase(dir); err != nil {
		t.Fatal(err)
	}
	s := openStoreAt(t, dir)
	r := newRig(t, s)
	c := &scripted{name: "ports", interval: time.Minute, failures: 1}
	r.checks = []Check{c}
	// The detail stays the same, so only the removed key changes what is stored.
	const detail = "public ports listening"
	c.setResult(Result{State: Warning, Detail: detail, Findings: []Finding{{"a", "port a"}, {"b", "port b"}}})
	r.step(0)
	c.setResult(Result{State: Warning, Detail: detail, Findings: []Finding{{"a", "port a"}}})
	r.step(time.Minute)
	expectMessages(t, r.notifier.messages(), "🟠 demo/lab ports: public ports listening")
	if err := s.Close(); err != nil {
		t.Fatal(err)
	}
	r.store = openStoreAt(t, dir)
	r.attach()
	c.setResult(Result{State: Warning, Detail: detail, Findings: []Finding{{"a", "port a"}, {"b", "port b"}}})
	r.step(time.Minute)
	r.step(time.Minute)
	expectMessages(t, r.notifier.messages(), "🟠 demo/lab ports: public ports listening", "🟠 new finding: demo/lab ports: port b")
}

func TestPartialFindingsKeepDeliveredKeys(t *testing.T) {
	r := newRig(t, openStore(t))
	c := &scripted{name: "ports", interval: time.Minute, failures: 1}
	r.checks = []Check{c}
	c.setResult(portsResult(Warning, "a", "b"))
	r.step(0)
	partial := portsResult(Warning, "a")
	partial.FindingsIncomplete = true
	c.setResult(partial)
	r.step(time.Minute)
	expectDeliveredKeys(t, r, "ports", "a", "b")
	c.setResult(portsResult(Warning, "a", "b"))
	r.step(time.Minute)
	partial = portsResult(Warning, "a", "c")
	partial.FindingsIncomplete = true
	c.setResult(partial)
	r.step(time.Minute)
	r.step(time.Minute)
	expectMessages(t, r.notifier.messages(), "🟠 demo/lab ports: listening: port a, port b", "🟠 new finding: demo/lab ports: port c")
	expectDeliveredKeys(t, r, "ports", "a", "b", "c")
}

func TestFindingDeliveryRetries(t *testing.T) {
	r := newRig(t, openStore(t))
	c := &scripted{name: "ports", interval: time.Second, failures: 1}
	r.checks = []Check{c}
	c.setResult(portsResult(Warning, "a"))
	r.step(0)
	r.notifier.down = true
	c.setResult(portsResult(Warning, "a", "b"))
	r.step(time.Second)
	if r.notifier.attempts != 2 {
		t.Fatalf("attempts after the new finding: %d", r.notifier.attempts)
	}
	expectDeliveredKeys(t, r, "ports", "a")
	for range 29 {
		r.step(time.Second)
	}
	if r.notifier.attempts != 2 {
		t.Fatalf("finding alert retried before %s: %d attempts", retryAfter, r.notifier.attempts)
	}
	r.notifier.down = false
	r.step(time.Second)
	expectMessages(t, r.notifier.messages(), "🟠 demo/lab ports: listening: port a", "🟠 new finding: demo/lab ports: port b")
	expectDeliveredKeys(t, r, "ports", "a", "b")

	// An alert that one channel took is delivered even when another refused it.
	r.notifier.partial = true
	c.setResult(portsResult(Warning, "a", "b", "c"))
	for range 40 {
		r.step(time.Second)
	}
	expectMessages(t, r.notifier.messages(), "🟠 demo/lab ports: listening: port a", "🟠 new finding: demo/lab ports: port b",
		"🟠 new finding: demo/lab ports: port c")
	expectDeliveredKeys(t, r, "ports", "a", "b", "c")
	if r.notifier.attempts != 4 {
		t.Fatalf("attempts after delivery: %d, want 4", r.notifier.attempts)
	}
}

func TestFindingCheckpointClearsOnRecovery(t *testing.T) {
	r := newRig(t, openStore(t))
	c := &scripted{name: "ports", interval: time.Minute, failures: 1}
	r.checks = []Check{c}
	c.setResult(portsResult(Warning, "a"))
	r.step(0)
	expectDeliveredKeys(t, r, "ports", "a")
	c.setResult(Result{State: OK, Detail: "no port listens on a public address", Findings: []Finding{}})
	r.step(time.Minute)
	expectDeliveredKeys(t, r, "ports")
	c.setResult(portsResult(Warning, "a"))
	r.step(time.Minute)
	r.step(time.Minute)
	expectMessages(t, r.notifier.messages(), "🟠 demo/lab ports: listening: port a", "✅ demo/lab ports recovered",
		"🟠 demo/lab ports: listening: port a")
	expectDeliveredKeys(t, r, "ports", "a")
}

func TestFindingSeverityTransitionUsesFullAlert(t *testing.T) {
	r := newRig(t, openStore(t))
	c := &scripted{name: "ports", interval: time.Minute, failures: 1}
	r.checks = []Check{c}
	c.setResult(portsResult(Warning, "a"))
	r.step(0)
	c.setResult(portsResult(Critical, "a", "b"))
	r.step(time.Minute)
	r.step(time.Minute)
	expectMessages(t, r.notifier.messages(), "🟠 demo/lab ports: listening: port a", "🔴 demo/lab ports: listening: port a, port b")
	expectDeliveredKeys(t, r, "ports", "a", "b")
}

// slowRecovery is a scripted check that needs two ok results in a row to recover.
type slowRecovery struct{ *scripted }

func (slowRecovery) Successes() int { return 2 }

func TestFindingsRespectEffectiveState(t *testing.T) {
	r := newRig(t, openStore(t))
	c := &scripted{name: "ports", interval: time.Minute, failures: 3}
	r.checks = []Check{slowRecovery{c}}
	okEmpty := Result{State: OK, Detail: "no port listens on a public address", Findings: []Finding{}}
	unknown := portsResult(Unknown, "b")
	unknown.FindingsIncomplete = true
	for i, res := range []Result{
		portsResult(Warning, "a"), portsResult(Warning, "a"), portsResult(Warning, "a"), // reaches the threshold
		okEmpty,                         // a pending recovery cannot establish absence
		portsResult(Critical, "a", "b"), // below the threshold: the stored state stays warning
		okEmpty,
		portsResult(Warning, "a"), // a was never forgotten
		unknown,                   // unknown evidence cannot add b to the warning
	} {
		c.setResult(res)
		r.step(time.Minute)
		if got := r.stored("ports"); i >= 2 && got.State != Warning {
			t.Fatalf("result %d moved the stored state: %+v", i, got)
		}
	}
	expectMessages(t, r.notifier.messages(), "🟠 demo/lab ports: listening: port a")
	expectDeliveredKeys(t, r, "ports", "a")
	c.setResult(portsResult(Warning, "a", "b"))
	r.step(time.Minute)
	expectMessages(t, r.notifier.messages(), "🟠 demo/lab ports: listening: port a", "🟠 new finding: demo/lab ports: port b")
	expectDeliveredKeys(t, r, "ports", "a", "b")
}

func TestFindingAlertKeepsReminderDeadline(t *testing.T) {
	r := newRig(t, openStore(t))
	r.reminder = 4 * time.Hour
	c := &scripted{name: "ports", interval: time.Minute, failures: 1}
	r.checks = []Check{c}
	c.setResult(portsResult(Warning, "a"))
	r.step(0)
	for range 238 {
		r.step(time.Minute)
	}
	c.setResult(portsResult(Warning, "a", "b"))
	r.step(time.Minute) // a minute before the reminder is due
	full, findingB := "🟠 demo/lab ports: listening: port a", "🟠 new finding: demo/lab ports: port b"
	expectMessages(t, r.notifier.messages(), full, findingB)
	r.step(time.Minute) // four hours after the first alert
	firstReminder := "🔁 demo/lab still failing: ports: listening: port a, port b"
	expectMessages(t, r.notifier.messages(), full, findingB, firstReminder)

	// A finding that appears when a reminder is due goes first, then the reminder, and the finding stays delivered.
	for range 239 {
		r.step(time.Minute)
	}
	c.setResult(portsResult(Warning, "a", "b", "c"))
	r.step(time.Minute)
	secondReminder := "🔁 demo/lab still failing: ports: listening: port a, port b, port c"
	findingC := "🟠 new finding: demo/lab ports: port c"
	expectMessages(t, r.notifier.messages(), full, findingB, firstReminder, findingC, secondReminder)
	expectDeliveredKeys(t, r, "ports", "a", "b", "c")
	r.step(time.Minute)
	expectMessages(t, r.notifier.messages(), full, findingB, firstReminder, findingC, secondReminder)
}

func TestFindingKeysSurviveDetailTruncation(t *testing.T) {
	r := newRig(t, openStore(t))
	c := &scripted{name: "ports", interval: time.Minute, failures: 1}
	r.checks = []Check{c}
	keys := make([]string, 100)
	for i := range keys {
		keys[i] = fmt.Sprintf("0.0.0.0:%d", 10000+i)
	}
	res := portsResult(Warning, keys...)
	if len(res.Detail) <= maxDetail {
		t.Fatalf("fixture detail fits: %d bytes", len(res.Detail))
	}
	c.setResult(res)
	r.step(0)
	if got := len(r.notifier.messages()); got != 1 {
		t.Fatalf("messages after the first warning: %d", got)
	}
	r.attach()
	r.step(time.Minute)
	if got := len(r.notifier.messages()); got != 1 {
		t.Fatalf("an unchanged warning alerted again after a restart: %q", r.notifier.messages()[1:])
	}
	c.setResult(portsResult(Warning, append(keys, "0.0.0.0:20000")...))
	r.step(time.Minute)
	r.attach()
	r.step(time.Minute)
	if got := r.notifier.messages(); len(got) != 2 || got[1] != "🟠 new finding: demo/lab ports: port 0.0.0.0:20000" {
		t.Fatalf("messages after a finding beyond the detail: %q", got[1:])
	}
}

func TestNormalizeReservesDetailSuffix(t *testing.T) {
	const suffix = "Not checked: container ports."
	fill := maxDetail - len(" "+suffix)
	for _, tc := range []struct{ name, detail, suffix, want string }{
		{"no suffix", strings.Repeat("a", maxDetail+1), "", strings.Repeat("a", maxDetail-3) + "..."},
		{"short", "port a.", suffix, "port a. " + suffix},
		{"suffix alone", "", suffix, suffix},
		{"at the limit", strings.Repeat("a", fill), suffix, strings.Repeat("a", fill) + " " + suffix},
		{"over the limit", strings.Repeat("a", fill+1), suffix, strings.Repeat("a", fill-3) + "... " + suffix},
		{"cut inside a character", strings.Repeat("a", fill-4) + "éé" + strings.Repeat("a", 9), suffix, strings.Repeat("a", fill-4) + "... " + suffix},
		{"suffix over the limit", "port a.", strings.Repeat("s", maxDetail), "port a. " + strings.Repeat("s", maxDetail-11) + "..."},
	} {
		r := Result{State: Warning, Detail: tc.detail, Findings: []Finding{{Key: "a", Text: "port a"}}}
		full := tc.detail
		if tc.suffix != "" {
			r.AppendDetailSuffix(tc.suffix)
			full = strings.TrimPrefix(tc.detail+" "+tc.suffix, " ")
		}
		if r.Detail != full {
			t.Errorf("%s: live detail = %q, want all of it", tc.name, r.Detail)
		}
		want := Result{State: Warning, Detail: tc.want, Findings: r.Findings}
		if got := normalize(r); !reflect.DeepEqual(got, want) || len(got.Detail) > maxDetail || !utf8.ValidString(got.Detail) {
			t.Errorf("%s: stored %+v, want %+v", tc.name, got, want)
		}
	}
}

func TestFindingWaitsForNotifier(t *testing.T) {
	r := newRig(t, openStore(t))
	r.nilNote = true
	c := &scripted{name: "ports", interval: time.Minute, failures: 1}
	r.checks = []Check{c}
	c.setResult(portsResult(Warning, "a"))
	r.step(0)
	c.setResult(portsResult(Warning, "a", "b"))
	r.step(time.Minute)
	expectDeliveredKeys(t, r, "ports")
	r.nilNote = false
	r.step(time.Minute)
	r.step(time.Minute)
	expectMessages(t, r.notifier.messages(), "🟠 demo/lab ports: listening: port a, port b")
	expectDeliveredKeys(t, r, "ports", "a", "b")
}
