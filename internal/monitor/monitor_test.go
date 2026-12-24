package monitor

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"net/url"
	"os"
	"path/filepath"
	"reflect"
	"runtime"
	"strings"
	"sync"
	"testing"
	"testing/synctest"
	"time"

	"kedgr/internal/state"
)

// openStore returns an empty encrypted state store for environment lab.
func openStore(t *testing.T) *state.Store {
	t.Helper()
	dir := t.TempDir()
	if err := os.Chmod(dir, 0700); err != nil {
		t.Fatal(err)
	}
	if err := state.CopyTestDatabase(dir); err != nil {
		t.Fatal(err)
	}
	return openStoreAt(t, dir)
}

func openStoreAt(t *testing.T, dir string) *state.Store {
	t.Helper()
	if err := os.Chmod(dir, 0700); err != nil {
		t.Fatal(err)
	}
	key := filepath.Join(dir, "key")
	if err := os.WriteFile(key, make([]byte, 32), 0600); err != nil {
		t.Fatal(err)
	}
	s, err := state.Open(dir, key, "lab")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { s.Close() })
	return s
}

func TestMonitorStateFailuresOmitDriverText(t *testing.T) {
	for _, tc := range []struct {
		name, inject, want string
		check              Check
	}{
		{"read", `ALTER TABLE checks RENAME TO original_checks; CREATE VIEW checks AS SELECT * FROM private_monitor_driver;`, "check states unavailable", nil},
		{"delete", `CREATE TRIGGER fail_check BEFORE DELETE ON checks BEGIN SELECT RAISE(ABORT, 'private_monitor_driver'); END;`, "removing a check state failed", nil},
		{"write", `CREATE TRIGGER fail_check BEFORE INSERT ON checks BEGIN SELECT RAISE(ABORT, 'private_monitor_driver'); END;`, "check state not stored for fixture", &scripted{name: "fixture", interval: time.Minute, failures: 1, res: Result{State: OK}}},
		{"notify", `CREATE TRIGGER fail_check BEFORE INSERT ON checks BEGIN SELECT RAISE(ABORT, 'private_monitor_driver'); END;`, "alert state not stored for fixture", &scripted{name: "fixture", interval: time.Minute, failures: 1, res: Result{State: Warning}}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			dir := t.TempDir()
			if err := os.Chmod(dir, 0700); err != nil {
				t.Fatal(err)
			}
			if err := state.CopyTestDatabase(dir); err != nil {
				t.Fatal(err)
			}
			s := openStoreAt(t, dir)
			r := newRig(t, s)
			r.m.Checks = func(context.Context) []Check { return []Check{tc.check} }
			if err := s.PutCheck(t.Context(), state.CheckState{Name: "fixture", State: Unknown, Since: r.now}); err != nil {
				t.Fatal(err)
			}
			db, err := sql.Open("sqlite", filepath.Join(dir, "state.db"))
			if err != nil {
				t.Fatal(err)
			}
			defer db.Close()
			if _, err := db.ExecContext(t.Context(), tc.inject); err != nil {
				t.Fatal(err)
			}
			r.step(0)
			notices := strings.Join(r.logs, "\n")
			if !strings.Contains(notices, tc.want) || strings.Contains(notices, "private_monitor_driver") {
				t.Errorf("want %q without driver detail, got %q", tc.want, notices)
			}
		})
	}
}

// scripted is a check whose next result the test sets.
type scripted struct {
	name     string
	interval time.Duration
	failures int
	mu       sync.Mutex
	res      Result
	panics   bool
}

func (c *scripted) Name() string            { return c.name }
func (c *scripted) Interval() time.Duration { return c.interval }
func (c *scripted) Failures() int           { return c.failures }
func (c *scripted) Successes() int          { return 1 }
func (c *scripted) set(st, detail string) {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.res = Result{State: st, Detail: detail}
}
func (c *scripted) setResult(res Result) {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.res = res
}
func (c *scripted) Run(context.Context) Result {
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.panics {
		panic("broken check")
	}
	return c.res
}

// recorder is a notifier that keeps what it was asked to send. down makes every send fail.
type recorder struct {
	mu       sync.Mutex
	sent     []string
	alerts   []Alert
	attempts int
	down     bool
	// partial makes every send reach the recorder and still report a failure of another channel, as Notifiers does.
	partial bool
}

func (n *recorder) Notify(_ context.Context, a Alert) error {
	n.mu.Lock()
	defer n.mu.Unlock()
	n.attempts++
	if n.down {
		return ErrTelegramUnavailable
	}
	n.sent = append(n.sent, a.Text)
	n.alerts = append(n.alerts, a)
	if n.partial {
		return &DeliveryError{Err: errors.New("webhook: webhook unavailable"), Delivered: 1}
	}
	return nil
}

func (n *recorder) messages() []string {
	n.mu.Lock()
	defer n.mu.Unlock()
	return append([]string(nil), n.sent...)
}

// rig drives a monitor with a fake clock. Each step runs every due check synchronously.
type rig struct {
	t        *testing.T
	m        *Monitor
	store    *state.Store
	now      time.Time
	checks   []Check
	notifier *recorder
	reminder time.Duration
	nilNote  bool
	logs     []string
}

func newRig(t *testing.T, store *state.Store) *rig {
	t.Helper()
	r := &rig{t: t, store: store, now: time.Date(2026, 11, 16, 10, 0, 0, 0, time.UTC), notifier: &recorder{}}
	r.attach()
	return r
}

// attach builds a monitor on the rig's store. A second call models a restart of the agent.
func (r *rig) attach() {
	r.m = &Monitor{
		Project: "demo",
		Env:     "lab",
		Store:   r.store,
		Now:     func() time.Time { return r.now },
		Checks: func(context.Context) []Check {
			return append([]Check(nil), r.checks...)
		},
		Notifier: func(context.Context) (Notifier, time.Duration, error) {
			if r.nilNote {
				return nil, 0, nil
			}
			return r.notifier, r.reminder, nil
		},
		Log: func(s string) { r.logs = append(r.logs, s) },
	}
}

// step moves the clock forward and runs what is due.
func (r *rig) step(d time.Duration) {
	r.now = r.now.Add(d)
	r.m.tick(context.Background(), r.now, func(run func()) { run() })
}

func (r *rig) stored(name string) state.CheckState {
	r.t.Helper()
	checks, err := r.store.Checks(context.Background())
	if err != nil {
		r.t.Fatal(err)
	}
	for _, c := range checks {
		if c.Name == name {
			return c
		}
	}
	r.t.Fatalf("no stored state for %s", name)
	return state.CheckState{}
}

func expectMessages(t *testing.T, got []string, want ...string) {
	t.Helper()
	if strings.Join(got, "\n") != strings.Join(want, "\n") {
		t.Fatalf("messages:\n got: %q\nwant: %q", got, want)
	}
}

func TestThresholdEscalationAndRecovery(t *testing.T) {
	r := newRig(t, openStore(t))
	c := &scripted{name: "probe:site", interval: 30 * time.Second, failures: 3}
	r.checks = []Check{c}
	c.set(Warning, "HTTP 429")
	r.step(0)
	r.step(30 * time.Second)
	if got := r.stored("probe:site"); got.State != Unknown || got.Detail != "not checked yet" {
		t.Fatalf("state changed before the threshold: %+v", got)
	}
	r.step(30 * time.Second)
	if got := r.stored("probe:site"); got.State != Warning || got.NotifiedState != Warning || got.Detail != "HTTP 429" {
		t.Fatalf("threshold reached but state is %+v", got)
	}
	expectMessages(t, r.notifier.messages(), "🟠 demo/lab probe:site: HTTP 429")

	// A critical result in the same streak takes the state at once: the streak has already met the threshold.
	c.set(Critical, "HTTP 503")
	r.step(30 * time.Second)
	expectMessages(t, r.notifier.messages(), "🟠 demo/lab probe:site: HTTP 429", "🔴 demo/lab probe:site: HTTP 503")
	r.step(30 * time.Second)
	expectMessages(t, r.notifier.messages(), "🟠 demo/lab probe:site: HTTP 429", "🔴 demo/lab probe:site: HTTP 503")

	c.set(OK, "HTTP 200")
	r.step(30 * time.Second)
	if got := r.stored("probe:site"); got.State != OK || got.NotifiedState != OK {
		t.Fatalf("recovery not recorded: %+v", got)
	}
	expectMessages(t, r.notifier.messages(), "🟠 demo/lab probe:site: HTTP 429", "🔴 demo/lab probe:site: HTTP 503", "✅ demo/lab probe:site recovered")

	// After recovery a new failure needs the whole threshold again.
	c.set(Critical, "timeout")
	r.step(30 * time.Second)
	r.step(30 * time.Second)
	if got := r.stored("probe:site"); got.State != OK {
		t.Fatalf("failure below the threshold after recovery changed the state: %+v", got)
	}
	r.step(30 * time.Second)
	expectMessages(t, r.notifier.messages(), "🟠 demo/lab probe:site: HTTP 429", "🔴 demo/lab probe:site: HTTP 503", "✅ demo/lab probe:site recovered", "🔴 demo/lab probe:site: timeout")
}

func TestWarningsBelowThresholdNeverAlert(t *testing.T) {
	r := newRig(t, openStore(t))
	c := &scripted{name: "probe:flaky", interval: 30 * time.Second, failures: 3}
	r.checks = []Check{c}
	c.set(Warning, "HTTP 429")
	r.step(0)
	r.step(30 * time.Second)
	c.set(OK, "HTTP 200")
	r.step(30 * time.Second)
	r.step(30 * time.Second)
	got := r.stored("probe:flaky")
	if got.State != OK || got.NotifiedState != "" {
		t.Fatalf("short failure recorded as failing: %+v", got)
	}
	expectMessages(t, r.notifier.messages())
}

func TestRecoveryIsNotAlertedWhenNeverAlerted(t *testing.T) {
	r := newRig(t, openStore(t))
	c := &scripted{name: "memory", interval: 30 * time.Second, failures: 1}
	r.checks = []Check{c}
	c.set(OK, "80.0% available")
	r.step(0)
	r.step(30 * time.Second)
	expectMessages(t, r.notifier.messages())
	if got := r.stored("memory"); got.State != OK || got.NotifiedState != "" {
		t.Fatalf("ok state recorded as notified: %+v", got)
	}
}

func TestUnknownNeverAlerts(t *testing.T) {
	r := newRig(t, openStore(t))
	c := &scripted{name: "tunnel", interval: 30 * time.Second, failures: 1}
	r.checks = []Check{c}
	c.set(Unknown, "Cloudflare unavailable")
	r.step(0)
	r.step(30 * time.Second)
	if got := r.stored("tunnel"); got.State != Unknown || got.NotifiedState != "" {
		t.Fatalf("unknown recorded: %+v", got)
	}
	c.set(Critical, "tunnel down")
	r.step(30 * time.Second)
	expectMessages(t, r.notifier.messages(), "🔴 demo/lab tunnel: tunnel down")
	c.set(Unknown, "Cloudflare unavailable")
	r.step(30 * time.Second)
	expectMessages(t, r.notifier.messages(), "🔴 demo/lab tunnel: tunnel down")
	if got := r.stored("tunnel"); got.State != Unknown || got.NotifiedState != Critical {
		t.Fatalf("unknown after a notified failure: %+v", got)
	}
	c.set(OK, "tunnel healthy")
	r.step(30 * time.Second)
	expectMessages(t, r.notifier.messages(), "🔴 demo/lab tunnel: tunnel down", "✅ demo/lab tunnel recovered")
}

func TestReminderCadenceAndDisable(t *testing.T) {
	r := newRig(t, openStore(t))
	c := &scripted{name: "disk:/", interval: 30 * time.Second, failures: 1}
	r.checks = []Check{c}
	r.reminder = time.Hour
	c.set(Critical, "96.0% bytes used")
	r.step(0)
	expectMessages(t, r.notifier.messages(), "🔴 demo/lab disk:/: 96.0% bytes used")
	for i := 0; i < 119; i++ { // 59.5 minutes after the alert
		r.step(30 * time.Second)
	}
	expectMessages(t, r.notifier.messages(), "🔴 demo/lab disk:/: 96.0% bytes used")
	r.step(30 * time.Second) // one hour after the alert
	expectMessages(t, r.notifier.messages(), "🔴 demo/lab disk:/: 96.0% bytes used", "🔁 demo/lab still failing: disk:/: 96.0% bytes used")
	for i := 0; i < 119; i++ {
		r.step(30 * time.Second)
	}
	expectMessages(t, r.notifier.messages(), "🔴 demo/lab disk:/: 96.0% bytes used", "🔁 demo/lab still failing: disk:/: 96.0% bytes used")
	r.step(30 * time.Second) // one hour after the first reminder
	expectMessages(t, r.notifier.messages(), "🔴 demo/lab disk:/: 96.0% bytes used", "🔁 demo/lab still failing: disk:/: 96.0% bytes used", "🔁 demo/lab still failing: disk:/: 96.0% bytes used")

	r.reminder = 0
	before := len(r.notifier.messages())
	for i := 0; i < 600; i++ {
		r.step(30 * time.Second)
	}
	if after := len(r.notifier.messages()); after != before {
		t.Fatalf("reminders sent with reminder 0: %d more", after-before)
	}
}

func TestFailedSendIsRetriedAndStateAdvances(t *testing.T) {
	r := newRig(t, openStore(t))
	c := &scripted{name: "probe:api", interval: time.Second, failures: 1}
	r.checks = []Check{c}
	r.notifier.down = true
	c.set(Critical, "connection refused")
	r.step(0)
	if got := r.stored("probe:api"); got.State != Critical || got.NotifiedState != "" {
		t.Fatalf("state or notified state after a failed send: %+v", got)
	}
	if r.notifier.attempts != 1 {
		t.Fatalf("attempts after the first failure: %d", r.notifier.attempts)
	}
	for i := 0; i < 29; i++ {
		r.step(time.Second)
	}
	if r.notifier.attempts != 1 {
		t.Fatalf("retry before 30 seconds: %d attempts", r.notifier.attempts)
	}
	r.step(time.Second)
	if r.notifier.attempts != 2 {
		t.Fatalf("no retry at 30 seconds: %d attempts", r.notifier.attempts)
	}
	r.notifier.down = false
	for i := 0; i < 29; i++ {
		r.step(time.Second)
	}
	if r.notifier.attempts != 2 {
		t.Fatalf("retry before the next 30 seconds: %d attempts", r.notifier.attempts)
	}
	r.step(time.Second)
	expectMessages(t, r.notifier.messages(), "🔴 demo/lab probe:api: connection refused")
	if got := r.stored("probe:api"); got.NotifiedState != Critical {
		t.Fatalf("delivered alert not recorded: %+v", got)
	}
	r.step(time.Second)
	if r.notifier.attempts != 3 {
		t.Fatalf("a successful alert was retried: %d attempts", r.notifier.attempts)
	}
	if len(r.logs) != 1 || !strings.Contains(r.logs[0], "probe:api") {
		t.Fatalf("log lines: %q", r.logs)
	}
}

func TestRecoveryAfterAnAlertOutage(t *testing.T) {
	for _, name := range []string{
		"undelivered incident", "delivered incident", "failed summary survives restart",
		"two incidents in one outage", "failed recovery before another incident",
		"no channel configured", "no notifier function", "channel removed during backoff",
		"live failure before summary", "severity changes before summary",
	} {
		t.Run(name, func(t *testing.T) {
			dir := filepath.Join(t.TempDir(), "state")
			if err := os.Mkdir(dir, 0700); err != nil {
				t.Fatal(err)
			}
			if err := state.CopyTestDatabase(dir); err != nil {
				t.Fatal(err)
			}
			s := openStoreAt(t, dir)
			synctest.Test(t, func(t *testing.T) {
				r := newRig(t, s)
				c := &scripted{name: "probe:site", interval: time.Second, failures: 1}
				r.checks = []Check{c}
				hook := &recordTransport{status: http.StatusServiceUnavailable}
				telegram := &recordTransport{status: http.StatusServiceUnavailable, reply: `{"ok":true}`}
				notifier := func(context.Context) (Notifier, time.Duration, error) {
					if r.nilNote {
						return nil, 0, nil
					}
					webhook := &Webhook{URL: "https://example.test" + secretURLPath, Client: &http.Client{Transport: hook}}
					if name == "two incidents in one outage" {
						return Notifiers{webhook, &Telegram{Token: testToken, ChatID: "1", HTTP: &http.Client{Transport: telegram}}}, 0, nil
					}
					return webhook, 0, nil
				}
				r.m.Notifier = notifier
				expectWebhook := func(calls int, text string) {
					t.Helper()
					if hook.calls != calls {
						t.Fatalf("webhook attempts = %d, want %d for %q", hook.calls, calls, text)
					}
					body, err := hook.last.GetBody()
					if err != nil {
						t.Fatal(err)
					}
					defer body.Close()
					var alert webhookBody
					if err := json.NewDecoder(body).Decode(&alert); err != nil {
						t.Fatal(err)
					}
					if alert.Text != text {
						t.Fatalf("webhook text = %q, want %q", alert.Text, text)
					}
				}
				c.set(OK, "HTTP 200")
				r.step(0)
				switch name {
				case "undelivered incident":
					c.set(Warning, "HTTP 429")
					r.step(time.Second)
					expectWebhook(1, "🟠 demo/lab probe:site: HTTP 429")
					c.set(Critical, "HTTP 503")
					r.step(time.Second)
					c.set(Warning, "HTTP 429")
					r.step(time.Second)
					c.set(OK, "HTTP 200")
					r.step(time.Second)
					hook.status = http.StatusOK
					r.step(27 * time.Second)
					expectWebhook(2, "✅ demo/lab probe:site was critical from 2026-11-16T10:00:01Z to 2026-11-16T10:00:04Z")
				case "delivered incident":
					hook.status = http.StatusOK
					c.set(Critical, "HTTP 503")
					r.step(time.Second)
					expectWebhook(1, "🔴 demo/lab probe:site: HTTP 503")
					c.set(OK, "HTTP 200")
					r.step(time.Second)
					expectWebhook(2, "✅ demo/lab probe:site recovered")
				case "failed summary survives restart":
					const summary = "✅ demo/lab probe:site was critical from 2026-11-16T10:00:01Z to 2026-11-16T10:00:31Z"
					c.set(Critical, "HTTP 503")
					r.step(time.Second)
					expectWebhook(1, "🔴 demo/lab probe:site: HTTP 503")
					c.set(OK, "HTTP 200")
					r.step(30 * time.Second)
					expectWebhook(2, summary)
					hook.status = http.StatusOK
					r.step(29 * time.Second)
					expectWebhook(2, summary)
					r.attach()
					r.m.Notifier = notifier
					r.step(time.Second)
					expectWebhook(3, summary)
				case "two incidents in one outage":
					c.set(Critical, "HTTP 503")
					r.step(time.Second)
					expectWebhook(1, "🔴 demo/lab probe:site: HTTP 503")
					c.set(OK, "HTTP 200")
					r.step(time.Second)
					c.set(Warning, "HTTP 429")
					r.step(time.Second)
					c.set(OK, "HTTP 200")
					r.step(time.Second)
					hook.status, telegram.status = http.StatusOK, http.StatusOK
					const summary = "✅ demo/lab probe:site had 2 incidents (worst state critical) from 2026-11-16T10:00:01Z to 2026-11-16T10:00:04Z"
					r.attach()
					r.m.Notifier = notifier
					r.step(27 * time.Second)
					expectWebhook(2, summary)
					body, err := telegram.last.GetBody()
					if err != nil {
						t.Fatal(err)
					}
					defer body.Close()
					data, err := io.ReadAll(body)
					if err != nil {
						t.Fatal(err)
					}
					form, err := url.ParseQuery(string(data))
					if err != nil || telegram.calls != 2 || form.Get("text") != summary {
						t.Fatalf("Telegram attempts = %d, text = %q, error = %v, want two attempts and %q", telegram.calls, form.Get("text"), err, summary)
					}
				case "failed recovery before another incident":
					hook.status = http.StatusOK
					c.set(Critical, "HTTP 503")
					r.step(time.Second)
					expectWebhook(1, "🔴 demo/lab probe:site: HTTP 503")
					hook.status = http.StatusServiceUnavailable
					c.set(OK, "HTTP 200")
					r.step(time.Second)
					expectWebhook(2, "✅ demo/lab probe:site recovered")
					c.set(Critical, "HTTP 503")
					r.step(time.Second)
					c.set(OK, "HTTP 200")
					r.step(time.Second)
					hook.status = http.StatusOK
					r.step(28 * time.Second)
					expectWebhook(3, "✅ demo/lab probe:site was critical from 2026-11-16T10:00:03Z to 2026-11-16T10:00:04Z")
				case "no channel configured", "no notifier function":
					r.nilNote = true
					if name == "no notifier function" {
						r.m.Notifier = nil
					}
					for range 2 {
						c.set(Critical, "HTTP 503")
						r.step(time.Second)
						c.set(OK, "HTTP 200")
						r.step(time.Second)
					}
					r.attach()
					r.nilNote = false
					r.m.Notifier = notifier
					hook.status = http.StatusOK
					r.step(time.Second)
					if hook.calls != 0 {
						t.Errorf("webhook attempts after enabling alerts = %d, want 0", hook.calls)
					}
				case "channel removed during backoff":
					c.set(Critical, "HTTP 503")
					r.step(time.Second)
					expectWebhook(1, "🔴 demo/lab probe:site: HTTP 503")
					r.nilNote = true
					c.set(OK, "HTTP 200")
					r.step(time.Second)
					r.nilNote = false
					hook.status = http.StatusOK
					r.step(29 * time.Second)
					if hook.calls != 1 {
						t.Errorf("webhook attempts after re-enabling alerts = %d, want 1", hook.calls)
					}
				case "live failure before summary", "severity changes before summary":
					c.set(Warning, "HTTP 429")
					r.step(time.Second)
					expectWebhook(1, "🟠 demo/lab probe:site: HTTP 429")
					c.set(OK, "HTTP 200")
					r.step(time.Second)
					c.set(Critical, "HTTP 503")
					r.step(time.Second)
					hook.status = http.StatusOK
					r.step(28 * time.Second)
					expectWebhook(2, "🔴 demo/lab probe:site: HTTP 503")
					calls := 2
					if name == "severity changes before summary" {
						c.set(Warning, "HTTP 429")
						r.step(time.Second)
						expectWebhook(3, "🟠 demo/lab probe:site: HTTP 429")
						c.set(Critical, "HTTP 503")
						r.step(time.Second)
						expectWebhook(4, "🔴 demo/lab probe:site: HTTP 503")
						calls = 4
					}
					r.step(time.Second)
					if hook.calls != calls {
						t.Errorf("webhook attempts while still critical = %d, want %d", hook.calls, calls)
					}
					c.set(OK, "HTTP 200")
					r.step(time.Second)
					expectWebhook(calls+2, "✅ demo/lab probe:site recovered")
				}
				calls, telegramCalls := hook.calls, telegram.calls
				r.step(time.Minute)
				if hook.calls != calls || telegram.calls != telegramCalls {
					t.Fatalf("delivered recovery repeated: attempts webhook = %d and Telegram = %d, want %d and %d", hook.calls, telegram.calls, calls, telegramCalls)
				}
			})
		})
	}
}

func TestPendingSummaryAndRecovery(t *testing.T) {
	const (
		critical = "🔴 demo/lab probe:site: HTTP 503"
		summary  = "✅ demo/lab probe:site was warning from 2026-11-16T10:00:01Z to 2026-11-16T10:00:02Z"
		recovery = "✅ demo/lab probe:site recovered"
	)
	for _, scenario := range []string{
		"flap after recovery", "unknown before recovery", "channel removed while unknown",
		"recovery rejected once", "recovery partially delivered",
	} {
		t.Run(scenario, func(t *testing.T) {
			dir := filepath.Join(t.TempDir(), "state")
			if err := os.Mkdir(dir, 0700); err != nil {
				t.Fatal(err)
			}
			if err := state.CopyTestDatabase(dir); err != nil {
				t.Fatal(err)
			}
			r := newRig(t, openStoreAt(t, dir))
			c := &scripted{name: "probe:site", interval: time.Second, failures: 1}
			r.checks = []Check{c}
			var recoveryAttempts int
			r.m.Notifier = func(context.Context) (Notifier, time.Duration, error) {
				if r.nilNote {
					return nil, 0, nil
				}
				return notifierFunc(func(ctx context.Context, a Alert) error {
					if a.Text == recovery {
						recoveryAttempts++
						if scenario == "recovery rejected once" && recoveryAttempts == 1 {
							return ErrWebhookUnavailable
						}
					}
					err := r.notifier.Notify(ctx, a)
					// The recovery's backoff counts from its own failure, not from before this send.
					if a.Text == summary && scenario == "recovery rejected once" {
						r.now = r.now.Add(10 * time.Second)
					}
					if err == nil && a.Text == recovery && scenario == "recovery partially delivered" {
						return &DeliveryError{Err: ErrWebhookUnavailable, Delivered: 1}
					}
					return err
				}), 0, nil
			}
			c.set(OK, "HTTP 200")
			r.step(0)
			r.notifier.down = true
			c.set(Warning, "HTTP 429")
			r.step(time.Second)
			c.set(OK, "HTTP 200")
			r.step(time.Second)
			c.set(Critical, "HTTP 503")
			r.notifier.down = false
			r.step(29 * time.Second)
			expectMessages(t, r.notifier.messages(), critical)
			if scenario == "unknown before recovery" || scenario == "channel removed while unknown" {
				r.nilNote = scenario == "channel removed while unknown"
				c.set(Unknown, "probe helper unavailable")
				r.step(time.Second)
				expectMessages(t, r.notifier.messages(), critical)
				r.nilNote = false
			}
			c.set(OK, "HTTP 200")
			r.step(time.Second)
			switch scenario {
			case "channel removed while unknown":
				expectMessages(t, r.notifier.messages(), critical, recovery)
			case "recovery rejected once":
				expectMessages(t, r.notifier.messages(), critical, summary)
				if got := r.stored(c.Name()); got.Summary.Count != 0 || got.NotifiedState != Critical || recoveryAttempts != 1 {
					t.Fatalf("after rejected recovery: summary count = %d, notified = %s, attempts = %d", got.Summary.Count, got.NotifiedState, recoveryAttempts)
				}
				r.step(29 * time.Second)
				if recoveryAttempts != 1 {
					t.Fatalf("recovery retried before backoff elapsed: %d attempts", recoveryAttempts)
				}
				r.step(time.Second)
				expectMessages(t, r.notifier.messages(), critical, summary, recovery)
				if got := r.stored(c.Name()); got.NotifiedState != OK || recoveryAttempts != 2 {
					t.Fatalf("after recovery retry: notified = %s, attempts = %d, want ok and 2", got.NotifiedState, recoveryAttempts)
				}
			default:
				expectMessages(t, r.notifier.messages(), critical, summary, recovery)
				if scenario == "flap after recovery" {
					c.set(Critical, "HTTP 502")
					r.step(time.Second)
					expectMessages(t, r.notifier.messages(), critical, summary, recovery, "🔴 demo/lab probe:site: HTTP 502")
				}
			}
			accepted, attempts := r.notifier.messages(), recoveryAttempts
			r.step(time.Minute)
			expectMessages(t, r.notifier.messages(), accepted...)
			if recoveryAttempts != attempts {
				t.Errorf("recovery attempts after delivery = %d, want %d", recoveryAttempts, attempts)
			}
		})
	}
}

// A recovery that no channel took goes out before a newer failure of the same check.
func TestRefusedRecoveryBeforeANewerFailure(t *testing.T) {
	const (
		failed    = "🔴 demo/lab probe:site: HTTP 503"
		recovered = "✅ demo/lab probe:site recovered"
		again     = "🔴 demo/lab probe:site: HTTP 502"
	)
	// refused alerts a failure and has its recovery refused. It returns when the check recovered.
	refused := func(t *testing.T) (*rig, *scripted, time.Time) {
		t.Helper()
		r := newRig(t, openStore(t))
		c := &scripted{name: "probe:site", interval: time.Second, failures: 1}
		r.checks = []Check{c}
		c.set(Critical, "HTTP 503")
		r.step(0)
		r.notifier.down = true
		c.set(OK, "HTTP 200")
		r.step(time.Second)
		r.notifier.down = false
		return r, c, r.now
	}
	// expectBoth checks that the refused recovery and then the newer failure were each sent once after the first alert.
	expectBoth := func(t *testing.T, r *rig, detail string, since time.Time) {
		t.Helper()
		expectMessages(t, r.notifier.messages(), failed, recovered, again)
		if got := r.notifier.alerts[1]; got.State != OK || got.Detail != detail || !got.Since.Equal(since) {
			t.Fatalf("recovery = %s %q since %s, want ok %q since %s", got.State, got.Detail, got.Since, detail, since)
		}
		r.step(time.Minute)
		expectMessages(t, r.notifier.messages(), failed, recovered, again)
	}

	t.Run("new failure during the backoff", func(t *testing.T) {
		r, c, recoveredAt := refused(t)
		c.set(Critical, "HTTP 502")
		r.step(time.Second)
		r.step(28 * time.Second)
		expectMessages(t, r.notifier.messages(), failed)
		r.step(time.Second)
		expectBoth(t, r, "HTTP 200", recoveredAt)
	})

	t.Run("restart before the new failure", func(t *testing.T) {
		r, c, recoveredAt := refused(t)
		r.attach()
		c.set(Critical, "HTTP 502")
		r.step(time.Second)
		expectBoth(t, r, "HTTP 200", recoveredAt)
	})

	// The stored failure no longer says when the check recovered: the recovery carries the latest time it can have been.
	t.Run("restart after the new failure", func(t *testing.T) {
		r, c, _ := refused(t)
		c.set(Critical, "HTTP 502")
		r.step(time.Second)
		startedAt := r.now
		r.attach()
		r.step(time.Second)
		expectBoth(t, r, "", startedAt)
	})

	t.Run("unknown before the new failure", func(t *testing.T) {
		r, c, recoveredAt := refused(t)
		c.set(Unknown, "probe helper unavailable")
		r.step(time.Second)
		c.set(Critical, "HTTP 502")
		r.step(time.Second)
		r.step(28 * time.Second)
		expectBoth(t, r, "HTTP 200", recoveredAt)
	})

	t.Run("recovery refused again", func(t *testing.T) {
		r, c, _ := refused(t)
		c.set(Critical, "HTTP 502")
		r.step(time.Second)
		var attempts []string
		r.m.Notifier = func(context.Context) (Notifier, time.Duration, error) {
			return notifierFunc(func(ctx context.Context, a Alert) error {
				attempts = append(attempts, a.Text)
				if len(attempts) == 1 {
					return ErrWebhookUnavailable
				}
				return r.notifier.Notify(ctx, a)
			}), 0, nil
		}
		r.step(29 * time.Second)
		expectMessages(t, attempts, recovered)
		r.step(29 * time.Second)
		expectMessages(t, attempts, recovered)
		r.step(time.Second)
		expectMessages(t, attempts, recovered, recovered, again)
	})

	t.Run("only the refused failure is retried", func(t *testing.T) {
		r, c, _ := refused(t)
		c.set(Critical, "HTTP 502")
		r.step(time.Second)
		var attempts []string
		r.m.Notifier = func(context.Context) (Notifier, time.Duration, error) {
			return notifierFunc(func(ctx context.Context, a Alert) error {
				attempts = append(attempts, a.Text)
				err := r.notifier.Notify(ctx, a)
				if a.Text == recovered {
					r.now = r.now.Add(10 * time.Second)
					r.notifier.down = true
				}
				return err
			}), 0, nil
		}
		r.step(29 * time.Second)
		expectMessages(t, attempts, recovered, again)
		r.notifier.down = false
		r.step(29 * time.Second)
		expectMessages(t, attempts, recovered, again)
		r.step(time.Second)
		expectMessages(t, attempts, recovered, again, again)
		expectMessages(t, r.notifier.messages(), failed, recovered, again)
	})

	// Nobody heard of the newer failure and it is over: the summary of it is the one thing left to tell.
	t.Run("recovered again before anything was sent", func(t *testing.T) {
		const summary = "✅ demo/lab probe:site was critical from 2026-11-16T10:00:02Z to 2026-11-16T10:00:03Z"
		r, c, _ := refused(t)
		c.set(Critical, "HTTP 502")
		r.step(time.Second)
		c.set(OK, "HTTP 200")
		r.step(time.Second)
		r.step(28 * time.Second)
		expectMessages(t, r.notifier.messages(), failed, summary)
		r.step(time.Minute)
		expectMessages(t, r.notifier.messages(), failed, summary)
	})

	// The summary of the incident in between waits, as any summary does, until the check is ok.
	t.Run("pending summary of an incident in between", func(t *testing.T) {
		const summary = "✅ demo/lab probe:site was critical from 2026-11-16T10:00:02Z to 2026-11-16T10:00:03Z"
		r, c, recoveredAt := refused(t)
		c.set(Critical, "HTTP 502")
		r.step(time.Second)
		c.set(OK, "HTTP 200")
		r.step(time.Second)
		c.set(Critical, "HTTP 502")
		r.step(time.Second)
		r.step(27 * time.Second)
		expectBoth(t, r, "HTTP 200", recoveredAt)
		c.set(OK, "HTTP 200")
		r.step(time.Second)
		expectMessages(t, r.notifier.messages(), failed, recovered, again, summary, recovered)
	})

	t.Run("refused escalation", func(t *testing.T) {
		const warned = "🟠 demo/lab probe:site: HTTP 429"
		r := newRig(t, openStore(t))
		c := &scripted{name: "probe:site", interval: time.Second, failures: 1}
		r.checks = []Check{c}
		c.set(Warning, "HTTP 429")
		r.step(0)
		r.notifier.down = true
		c.set(Critical, "HTTP 503")
		r.step(time.Second)
		r.notifier.down = false
		r.step(30 * time.Second)
		expectMessages(t, r.notifier.messages(), warned, failed)
	})
}

func TestAcceptedSummaryStaysClearedAfterShutdown(t *testing.T) {
	dir := filepath.Join(t.TempDir(), "state")
	if err := os.Mkdir(dir, 0700); err != nil {
		t.Fatal(err)
	}
	if err := state.CopyTestDatabase(dir); err != nil {
		t.Fatal(err)
	}
	s := openStoreAt(t, dir)
	ended := time.Date(2026, 11, 16, 10, 0, 0, 0, time.UTC)
	if err := s.PutCheck(t.Context(), state.CheckState{Name: "probe:site", State: OK, Since: ended,
		Summary: state.CheckSummary{State: Critical, Started: ended.Add(-time.Minute), Ended: ended, Count: 1}}); err != nil {
		t.Fatal(err)
	}
	synctest.Test(t, func(t *testing.T) {
		r := newRig(t, s)
		r.checks = []Check{&scripted{name: "probe:site", interval: time.Second, failures: 1, res: Result{State: OK}}}
		accepted := make(chan struct{})
		signalAccepted := sync.OnceFunc(func() { close(accepted) })
		accept := notifierFunc(func(ctx context.Context, a Alert) error {
			err := r.notifier.Notify(ctx, a)
			if err == nil {
				signalAccepted()
			}
			return err
		})
		waitForCancellation := notifierFunc(func(ctx context.Context, _ Alert) error {
			<-ctx.Done()
			return ctx.Err()
		})
		r.m.Notifier = func(context.Context) (Notifier, time.Duration, error) {
			return Notifiers{accept, waitForCancellation}, 0, nil
		}
		ctx, cancel := context.WithCancel(t.Context())
		done := make(chan struct{})
		go func() {
			defer close(done)
			r.m.Run(ctx)
		}()
		defer func() { cancel(); <-done }()
		select {
		case <-accepted:
		case <-time.After(time.Minute):
			t.Fatal("no alert channel accepted the pending summary")
		}
		cancel()
		<-done
		expectMessages(t, r.notifier.messages(), "✅ demo/lab probe:site was critical from 2026-11-16T09:59:00Z to 2026-11-16T10:00:00Z")
	})
	if err := s.Close(); err != nil {
		t.Fatal(err)
	}
	reopened, err := state.Open(dir, filepath.Join(dir, "key"), "lab")
	if err != nil {
		t.Fatal(err)
	}
	defer reopened.Close()
	checks, err := reopened.Checks(t.Context())
	if err != nil || len(checks) != 1 || checks[0].Summary != (state.CheckSummary{}) || checks[0].NotifiedState != OK {
		t.Fatalf("checks after reopening: %+v, error %v, want cleared summary and notified state ok", checks, err)
	}
}

func TestRecoveryAfterV24Upgrade(t *testing.T) {
	dir := filepath.Join(t.TempDir(), "state")
	if err := os.Mkdir(dir, 0700); err != nil {
		t.Fatal(err)
	}
	if err := state.CopyTestDatabase(dir); err != nil {
		t.Fatal(err)
	}
	db, err := sql.Open("sqlite", filepath.Join(dir, "state.db"))
	if err != nil {
		t.Fatal(err)
	}
	start := time.Date(2026, 11, 16, 9, 59, 0, 0, time.UTC)
	_, err = db.ExecContext(t.Context(), `DROP TABLE checks;
		CREATE TABLE checks (environment TEXT NOT NULL, name TEXT NOT NULL, state TEXT NOT NULL, detail TEXT NOT NULL,
			since INTEGER NOT NULL, notified_state TEXT NOT NULL, notified INTEGER NOT NULL, PRIMARY KEY(environment, name));
		PRAGMA user_version=24;
		INSERT INTO checks VALUES
			('lab','probe:site','critical','HTTP 503',?,'ok',0),
			('lab','probe:delivered','critical','HTTP 503',?,'critical',?);`,
		start.UnixMilli(), start.UnixMilli(), start.Add(time.Second).UnixMilli())
	if err := errors.Join(err, db.Close()); err != nil {
		t.Fatal(err)
	}
	s := openStoreAt(t, dir)
	synctest.Test(t, func(t *testing.T) {
		r := newRig(t, s)
		delivered := &scripted{name: "probe:delivered", interval: time.Second, failures: 1, res: Result{State: Critical, Detail: "HTTP 503"}}
		r.checks = []Check{delivered, &scripted{name: "probe:site", interval: time.Second, failures: 1, res: Result{State: OK, Detail: "HTTP 200"}}}
		const summary = "✅ demo/lab probe:site was critical from 2026-11-16T09:59:00Z to 2026-11-16T10:00:00Z"
		r.step(0)
		expectMessages(t, r.notifier.messages(), summary)
		delivered.set(OK, "HTTP 200")
		r.step(time.Second)
		r.step(time.Second)
		expectMessages(t, r.notifier.messages(), summary, "✅ demo/lab probe:delivered recovered")
	})
}

func TestAlertTextNamesProjectAndEnvironment(t *testing.T) {
	r := newRig(t, openStore(t))
	r.reminder = time.Hour
	c := &scripted{name: "probe:site", interval: time.Second, failures: 1}
	r.checks = []Check{c}
	c.set(Warning, "HTTP 429")
	r.step(0)
	c.set(Critical, "HTTP 503")
	r.step(time.Second)
	r.step(time.Hour)
	c.set(OK, "HTTP 200")
	r.step(time.Second)
	expectMessages(t, r.notifier.messages(), "🟠 demo/lab probe:site: HTTP 429", "🔴 demo/lab probe:site: HTTP 503", "🔁 demo/lab still failing: probe:site: HTTP 503", "✅ demo/lab probe:site recovered")
	for _, a := range r.notifier.alerts {
		if a.Project != "demo" || a.Environment != "lab" {
			t.Fatalf("identity: %+v", a)
		}
	}
}

func TestAlertCarriesTheCheckAsFields(t *testing.T) {
	r := newRig(t, openStore(t))
	r.reminder = time.Hour
	c := &scripted{name: "probe:site", interval: 30 * time.Second, failures: 1}
	r.checks = []Check{c}
	c.set(Critical, "HTTP 503")
	r.step(0)
	failedAt := r.now
	r.step(time.Hour)
	c.set(OK, "HTTP 200")
	r.step(30 * time.Second)
	if len(r.notifier.alerts) != 3 {
		t.Fatalf("alerts: %+v", r.notifier.alerts)
	}
	first, reminder, recovered := r.notifier.alerts[0], r.notifier.alerts[1], r.notifier.alerts[2]
	wantFirst := Alert{Project: "demo", Environment: "lab", Kind: "check", Name: "probe:site", State: Critical, Detail: "HTTP 503", Since: failedAt, Text: "🔴 demo/lab probe:site: HTTP 503"}
	if !reflect.DeepEqual(first, wantFirst) {
		t.Fatalf("first alert %+v", first)
	}
	if reminder.State != Critical || reminder.Kind != "check" || reminder.Since != failedAt || reminder.Text != "🔁 demo/lab still failing: probe:site: HTTP 503" {
		t.Fatalf("reminder %+v", reminder)
	}
	if recovered.State != OK || recovered.Detail != "HTTP 200" || recovered.Text != "✅ demo/lab probe:site recovered" {
		t.Fatalf("recovery %+v", recovered)
	}
}

func TestAlertReachingOneChannelIsDeliveredAndTheFailureIsLoggedOnce(t *testing.T) {
	r := newRig(t, openStore(t))
	r.notifier.partial = true
	c := &scripted{name: "probe:api", interval: time.Second, failures: 1}
	r.checks = []Check{c}
	c.set(Critical, "connection refused")
	for i := 0; i < 70; i++ {
		r.step(time.Second)
	}
	if got := r.stored("probe:api"); got.NotifiedState != Critical {
		t.Fatalf("a delivered alert is not recorded: %+v", got)
	}
	if r.notifier.attempts != 1 {
		t.Fatalf("a delivered alert was sent again: %d attempts", r.notifier.attempts)
	}
	if len(r.logs) != 1 || r.logs[0] != "alert for probe:api not delivered to every channel: webhook: webhook unavailable" {
		t.Fatalf("log lines: %q", r.logs)
	}
}

func TestAlertsUnavailableAreLoggedOnce(t *testing.T) {
	r := newRig(t, openStore(t))
	c := &scripted{name: "probe:api", interval: time.Second, failures: 1}
	r.checks = []Check{c}
	r.m.Notifier = func(context.Context) (Notifier, time.Duration, error) {
		return nil, 0, errors.New("telegram bot token secret missing")
	}
	c.set(Critical, "HTTP 500")
	for i := 0; i < 40; i++ {
		r.step(time.Second)
	}
	if got := r.stored("probe:api"); got.State != Critical || got.NotifiedState != "" {
		t.Fatalf("state after unavailable alerts: %+v", got)
	}
	if len(r.logs) != 1 || r.logs[0] != "alert not sent for probe:api: telegram bot token secret missing" {
		t.Fatalf("log lines: %q", r.logs)
	}
}

func TestRestartDoesNotRealertFailingCheck(t *testing.T) {
	store := openStore(t)
	r := newRig(t, store)
	c := &scripted{name: "probe:site", interval: 30 * time.Second, failures: 1}
	r.checks = []Check{c}
	c.set(Critical, "HTTP 503")
	r.step(0)
	expectMessages(t, r.notifier.messages(), "🔴 demo/lab probe:site: HTTP 503")

	// The agent restarts: a new monitor reads the stored state, and the check still fails.
	r.attach()
	r.step(30 * time.Second)
	r.step(30 * time.Second)
	expectMessages(t, r.notifier.messages(), "🔴 demo/lab probe:site: HTTP 503")
	if got := r.stored("probe:site"); got.State != Critical || got.NotifiedState != Critical {
		t.Fatalf("state lost across restart: %+v", got)
	}

	c.set(OK, "HTTP 200")
	r.step(30 * time.Second)
	expectMessages(t, r.notifier.messages(), "🔴 demo/lab probe:site: HTTP 503", "✅ demo/lab probe:site recovered")
}

func TestRemovedCheckIsDeletedWithoutAlert(t *testing.T) {
	r := newRig(t, openStore(t))
	gone := &scripted{name: "probe:old", interval: 30 * time.Second, failures: 1}
	kept := &scripted{name: "probe:new", interval: 30 * time.Second, failures: 1}
	r.checks = []Check{gone, kept}
	gone.set(Critical, "HTTP 500")
	kept.set(OK, "HTTP 200")
	r.step(0)
	expectMessages(t, r.notifier.messages(), "🔴 demo/lab probe:old: HTTP 500")

	r.checks = []Check{kept}
	r.step(time.Minute)
	r.step(30 * time.Second)
	expectMessages(t, r.notifier.messages(), "🔴 demo/lab probe:old: HTTP 500")
	checks, err := r.m.Snapshot(context.Background())
	if err != nil || len(checks) != 1 || checks[0].Name != "probe:new" {
		t.Fatalf("snapshot after removal: %+v %v", checks, err)
	}
}

func TestMissingNotifierRecordsStateWithoutAlerts(t *testing.T) {
	r := newRig(t, openStore(t))
	r.m.Notifier = nil
	c := &scripted{name: "probe:api", interval: time.Second, failures: 1}
	r.checks = []Check{c}
	c.set(Critical, "connection refused")
	r.step(0)
	if got := r.stored("probe:api"); got.State != Critical || got.NotifiedState != "" {
		t.Fatalf("state without a notifier: %+v", got)
	}
}

func TestNoConfiguredNotifierSendsNothing(t *testing.T) {
	r := newRig(t, openStore(t))
	r.nilNote = true
	c := &scripted{name: "probe:api", interval: time.Second, failures: 1}
	r.checks = []Check{c}
	c.set(Critical, "connection refused")
	r.step(0)
	if got := r.stored("probe:api"); got.State != Critical || got.NotifiedState != "" {
		t.Fatalf("unconfigured alerts changed notified state: %+v", got)
	}
	expectMessages(t, r.notifier.messages())
}

func TestCheckRunsOnceAtATime(t *testing.T) {
	r := newRig(t, openStore(t))
	c := &scripted{name: "probe:slow", interval: time.Second, failures: 1}
	r.checks = []Check{c}
	c.set(OK, "HTTP 200")
	r.step(0) // rebuilds the checks and runs the first pass
	var queued []func()
	start := func(run func()) { queued = append(queued, run) }
	r.now = r.now.Add(time.Minute)
	r.m.tick(context.Background(), r.now, start)
	if len(queued) != 1 {
		t.Fatalf("first due run not started: %d", len(queued))
	}
	r.now = r.now.Add(5 * time.Second)
	r.m.tick(context.Background(), r.now, start)
	if len(queued) != 1 {
		t.Fatalf("a running check was started again: %d", len(queued))
	}
	queued[0]()
	r.now = r.now.Add(time.Second)
	r.m.tick(context.Background(), r.now, start)
	if len(queued) != 2 {
		t.Fatalf("check not started after it finished: %d", len(queued))
	}
}

func TestPanickingCheckReportsUnknown(t *testing.T) {
	r := newRig(t, openStore(t))
	c := &scripted{name: "probe:broken", interval: time.Second, failures: 1, panics: true}
	r.checks = []Check{c}
	r.step(0)
	if got := r.stored("probe:broken"); got.State != Unknown || got.Detail != "check failed" {
		t.Fatalf("panic not reported as unknown: %+v", got)
	}
	expectMessages(t, r.notifier.messages())
}

// A runtime.Error leaves execute only when a test asks for it, and an ordinary panic never does. The fault here is an index
// out of range, which the runtime raises without a hardware exception.
func TestRuntimeErrorsInACheck(t *testing.T) {
	fault := NewFunc("probe:fault", time.Second, 1, func(context.Context) Result {
		var none []Result
		return none[0]
	})
	broken := NewFunc("probe:broken", time.Second, 1, func(context.Context) Result { panic("broken check") })
	run := func(c Check) (res Result, escaped any) {
		defer func() { escaped = recover() }()
		return (&Monitor{}).execute(context.Background(), c), nil
	}
	failed := Result{State: Unknown, Detail: "check failed"}
	if res, escaped := run(fault); escaped != nil || !reflect.DeepEqual(res, failed) {
		t.Fatalf("by default: result %+v, escaped %v", res, escaped)
	}

	defer RepanicRuntimeErrorsForTest(RepanicRuntimeErrorsForTest(true))
	if _, escaped := run(fault); !isRuntimeError(escaped) {
		t.Errorf("switched on: escaped %v, want the runtime error", escaped)
	}
	if res, escaped := run(broken); escaped != nil || !reflect.DeepEqual(res, failed) {
		t.Errorf("an ordinary panic: result %+v, escaped %v", res, escaped)
	}
}

func isRuntimeError(v any) bool {
	_, ok := v.(runtime.Error)
	return ok
}

func TestNilChecksKeepTheCurrentSet(t *testing.T) {
	r := newRig(t, openStore(t))
	c := &scripted{name: "probe:api", interval: time.Second, failures: 1}
	r.checks = []Check{c}
	c.set(OK, "HTTP 200")
	r.step(0)
	r.m.Checks = func(context.Context) []Check { return nil }
	r.step(time.Minute)
	if got := r.stored("probe:api"); got.State != OK {
		t.Fatalf("checks removed on a failed read: %+v", got)
	}
}

func TestSnapshotIsSortedByName(t *testing.T) {
	r := newRig(t, openStore(t))
	r.checks = []Check{
		&scripted{name: "tunnel", interval: time.Minute, failures: 1},
		&scripted{name: "disk:/", interval: time.Minute, failures: 1},
		&scripted{name: "memory", interval: time.Minute, failures: 1},
	}
	r.step(0)
	checks, err := r.m.Snapshot(context.Background())
	if err != nil || len(checks) != 3 || checks[0].Name != "disk:/" || checks[1].Name != "memory" || checks[2].Name != "tunnel" {
		t.Fatalf("snapshot: %+v %v", checks, err)
	}
}

func TestMessagesStayWithinTelegramLimits(t *testing.T) {
	long := strings.Repeat("é", 3000)
	text := message(Alert{Project: "demo", Environment: "lab", Name: "probe:" + long, State: Critical, Detail: long}, false)
	if len(text) > maxMessage || !strings.HasSuffix(text, "...") {
		t.Fatalf("message length %d", len(text))
	}
	if !strings.HasPrefix(text, "🔴 demo/lab probe:") {
		t.Fatalf("message prefix: %q", text[:20])
	}
	if got := message(Alert{Project: "demo", Environment: "lab", Name: "disk:/", State: OK}, false); got != "✅ demo/lab disk:/ recovered" {
		t.Fatalf("recovery text: %q", got)
	}
	if got := message(Alert{Project: "demo", Environment: "lab", Name: "disk:/", State: Warning, Detail: "81.0% bytes used"}, false); got != "🟠 demo/lab disk:/: 81.0% bytes used" {
		t.Fatalf("warning text: %q", got)
	}
}

func TestRunStopsWhenContextEnds(t *testing.T) {
	store := openStore(t)
	c := &scripted{name: "probe:api", interval: time.Second, failures: 1}
	c.set(OK, "HTTP 200")
	m := &Monitor{Env: "lab", Store: store, Checks: func(context.Context) []Check { return []Check{c} }}
	ctx, cancel := context.WithTimeout(context.Background(), 200*time.Millisecond)
	defer cancel()
	done := make(chan struct{})
	go func() {
		m.Run(ctx)
		close(done)
	}()
	select {
	case <-done:
	case <-time.After(5 * time.Second):
		t.Fatal("Run did not return after the context ended")
	}
	if checks, err := store.Checks(context.Background()); err != nil || len(checks) != 1 || checks[0].State != OK {
		t.Fatalf("check not recorded while running: %+v %v", checks, err)
	}
}
