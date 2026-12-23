package agent

import (
	"bufio"
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"log/slog"
	"net"
	"net/http"
	"net/http/httptest"
	"slices"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"testing/synctest"
	"time"

	collogspb "go.opentelemetry.io/proto/otlp/collector/logs/v1"
	commonpb "go.opentelemetry.io/proto/otlp/common/v1"
	logspb "go.opentelemetry.io/proto/otlp/logs/v1"
	"google.golang.org/protobuf/proto"

	"kedgr/internal/deploy"
	"kedgr/internal/dialtest"
	"kedgr/internal/logctx"
	"kedgr/internal/manifest"
	"kedgr/internal/reason"
	"kedgr/internal/scope"
	"kedgr/internal/state"
)

const reportsBotToken = "123456789:TEST-bot-token-not-real"

// reportsTelegram is a Telegram Bot API that records the text of every message. status is the HTTP status it answers with.
type reportsTelegram struct {
	srv      *httptest.Server
	status   atomic.Int32
	mu       sync.Mutex
	messages []string
	received chan string
}

func newReportsTelegram(t *testing.T) *reportsTelegram {
	t.Helper()
	f := &reportsTelegram{received: make(chan string, 64)}
	f.status.Store(http.StatusOK)
	f.srv = httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if err := r.ParseForm(); err != nil {
			t.Error(err)
		}
		if code := int(f.status.Load()); code != http.StatusOK {
			w.WriteHeader(code)
			_, _ = w.Write([]byte(`{"ok":false,"description":"Unauthorized"}`))
			return
		}
		f.mu.Lock()
		message := r.PostForm.Get("text")
		f.messages = append(f.messages, message)
		f.mu.Unlock()
		select {
		case f.received <- message:
		default:
		}
		_, _ = w.Write([]byte(`{"ok":true,"result":{}}`))
	}))
	t.Cleanup(f.srv.Close)
	return f
}

func (f *reportsTelegram) texts() []string {
	f.mu.Lock()
	defer f.mu.Unlock()
	return append([]string(nil), f.messages...)
}

// alertStore returns a store whose last applied manifest sends alerts to Telegram, with the given extra members of the alerts
// block, and that holds the bot token.
func alertStore(t *testing.T, deploysMember string) *state.Store {
	t.Helper()
	return alertStoreWithStore(t, openIngressStore(t), deploysMember)
}

func alertStoreWithStore(t *testing.T, s *state.Store, deploysMember string) *state.Store {
	t.Helper()
	if err := s.PutSecret(context.Background(), state.Actor{ID: "admin"}, state.SecretInfo{Name: "TELEGRAM_BOT_TOKEN"}, []byte(reportsBotToken)); err != nil {
		t.Fatal(err)
	}
	recordRelease(t, s, "alerts", monitoredManifest(`,"alerts":{"telegram":{"bot_token_secret":"TELEGRAM_BOT_TOKEN","chat_id":"-1001234567890"}`+deploysMember+`}`))
	return s
}

func failedDeploy() deploy.OperationEvent {
	start := time.Date(2026, 11, 18, 10, 0, 0, 0, time.UTC)
	exit := 1
	return deploy.OperationEvent{
		OperationID: "op123", Environment: "prod", Kind: "deploy", App: "api", Actor: "ci", Version: "v1.4.3",
		State:   "rolled_back",
		Public:  reason.RecordOf(reason.Fixed(reason.RolloutFailedCleanedUp), reason.TaskUnhealthy("web", &exit)),
		Started: start, Ended: start.Add(48 * time.Second),
	}
}

func succeededDeploy() deploy.OperationEvent {
	e := failedDeploy()
	e.State, e.Public, e.Version = "succeeded", reason.Record{}, "v1.4.2"
	return e
}

func TestADeployReportNamesTheProject(t *testing.T) {
	failed := failedDeploy()
	nonLegacy := reason.ManifestVersionTooOld("2.0.0", "1.0.0")
	for name, tc := range map[string]struct {
		mutate func(*deploy.OperationEvent)
		want   string
	}{
		"success": {func(e *deploy.OperationEvent) { *e = succeededDeploy() }, "✅ demo/lab: api v1.4.2 deployed by ci in 48s"},
		"rolled back": {func(*deploy.OperationEvent) {},
			"🔴 demo/lab: api v1.4.3 rolled back: role web: container never became healthy (last check: exit 1)\nby ci in 48s\nkedgr diagnostics op123 -e lab --project demo"},
		"failed": {func(e *deploy.OperationEvent) { e.State = "failed" },
			"🔴 demo/lab: api v1.4.3 failed: role web: container never became healthy (last check: exit 1)\nby ci in 48s\nkedgr diagnostics op123 -e lab --project demo"},
		"interrupted": {func(e *deploy.OperationEvent) { e.State = "interrupted" },
			"🔴 demo/lab: api v1.4.3 interrupted: role web: container never became healthy (last check: exit 1)\nby ci in 48s\nkedgr diagnostics op123 -e lab --project demo"},
		"recovery required": {func(e *deploy.OperationEvent) { e.State = "recovery_required" },
			"🔴 demo/lab: api v1.4.3 needs recovery: role web: container never became healthy (last check: exit 1)\nby ci in 48s\nkedgr diagnostics op123 -e lab --project demo"},
		"no reason falls back to the public category": {func(e *deploy.OperationEvent) {
			e.State = "failed"
			e.Public = reason.RecordOf(reason.Fixed(reason.RolloutFailedCleanedUp), reason.Reason{})
		},
			"🔴 demo/lab: api v1.4.3 failed: rollout failed and was cleaned up\nby ci in 48s\nkedgr diagnostics op123 -e lab --project demo"},
		"private category is not shown": {func(e *deploy.OperationEvent) {
			e.State = "failed"
			e.Public = reason.RecordOf(reason.Fixed(reason.VerificationUnavailable), reason.Reason{})
		},
			"🔴 demo/lab: api v1.4.3 failed: operation failed\nby ci in 48s\nkedgr diagnostics op123 -e lab --project demo"},
		"zero public record has no reason suffix": {func(e *deploy.OperationEvent) {
			e.State = "failed"
			e.Public = reason.Record{}
		},
			"🔴 demo/lab: api v1.4.3 failed\nby ci in 48s\nkedgr diagnostics op123 -e lab --project demo"},
		"typed non-legacy refusal is shown": {func(e *deploy.OperationEvent) {
			e.State = "failed"
			e.Public = reason.RecordOf(nonLegacy, nonLegacy)
		},
			"🔴 demo/lab: api v1.4.3 failed: " + nonLegacy.Text() + "\nby ci in 48s\nkedgr diagnostics op123 -e lab --project demo"},
		"no version": {func(e *deploy.OperationEvent) { e.Version = "" },
			"🔴 demo/lab: api rolled back: role web: container never became healthy (last check: exit 1)\nby ci in 48s\nkedgr diagnostics op123 -e lab --project demo"},
		"short digest": {func(e *deploy.OperationEvent) { *e = succeededDeploy(); e.Version = "sha256:0123456789ab" },
			"✅ demo/lab: api sha256:0123456789ab deployed by ci in 48s"},
		"minutes": {func(e *deploy.OperationEvent) { *e = succeededDeploy(); e.Ended = e.Started.Add(125 * time.Second) },
			"✅ demo/lab: api v1.4.2 deployed by ci in 2m5s"},
		"rollback success": {func(e *deploy.OperationEvent) { *e = succeededDeploy(); e.Kind = "rollback"; e.Version = "v1.0.1" },
			"✅ demo/lab: api rolled back to v1.0.1 by ci in 48s"},
		"rollback failure": {func(e *deploy.OperationEvent) { e.Kind = "rollback"; e.State = "failed"; e.Version = "v1.0.1" },
			"🔴 demo/lab: api rollback to v1.0.1 failed: role web: container never became healthy (last check: exit 1)\nby ci in 48s\nkedgr diagnostics op123 -e lab --project demo"},
		"control characters in the actor": {func(e *deploy.OperationEvent) { *e = succeededDeploy(); e.Actor = "ci\nbot" },
			"✅ demo/lab: api v1.4.2 deployed by ci bot in 48s"},
	} {
		e := failed
		tc.mutate(&e)
		if got := deployAlertText(scope.ID{Project: "demo", Environment: "lab"}, e); got != tc.want {
			t.Errorf("%s:\n got %q\nwant %q", name, got, tc.want)
		}
	}
}

func TestWantsDeployAlert(t *testing.T) {
	states := []string{"succeeded", "failed", "rolled_back", "interrupted", "recovery_required"}
	for _, tc := range []struct {
		deploys string
		want    map[string]bool
	}{
		{"", map[string]bool{"failed": true, "rolled_back": true, "interrupted": true, "recovery_required": true}},
		{"failed", map[string]bool{"failed": true, "rolled_back": true, "interrupted": true, "recovery_required": true}},
		{"all", map[string]bool{"succeeded": true, "failed": true, "rolled_back": true, "interrupted": true, "recovery_required": true}},
		{"none", map[string]bool{}},
	} {
		for _, st := range states {
			for _, kind := range []string{"deploy", "rollback"} {
				e := deploy.OperationEvent{Kind: kind, State: st}
				if got := wantsDeployAlert(tc.deploys, e); got != tc.want[st] {
					t.Errorf("deploys %q, %s %s: %v, want %v", tc.deploys, kind, st, got, tc.want[st])
				}
			}
		}
	}
	for _, kind := range []string{"restart", "scale", "exec", "run", "remove", "destroy", "prune", "ingress", "restore"} {
		if wantsDeployAlert("all", deploy.OperationEvent{Kind: kind, State: "failed"}) {
			t.Errorf("a %s is alerted", kind)
		}
	}
	if wantsDeployAlert("all", deploy.OperationEvent{Kind: "deploy", State: "failed", Resumed: true}) {
		t.Error("the later end of a recovery_required operation is alerted again")
	}
}

func TestDeployReportsSendOneMessageForAFailedDeployUnderTheDefaultPolicy(t *testing.T) {
	tg := newReportsTelegram(t)
	r := NewReports(monitoringConfig(tg.srv.URL), alertStore(t, ""), nil)
	r.OperationEnded(context.Background(), succeededDeploy())
	r.OperationEnded(context.Background(), failedDeploy())
	r.Wait()
	got := tg.texts()
	if len(got) != 1 {
		t.Fatalf("messages %q", got)
	}
	for _, want := range []string{"demo/lab", "api", "v1.4.3", "by ci", "container never became healthy (last check: exit 1)", "kedgr diagnostics op123 -e lab --project demo", "48s"} {
		if !strings.Contains(got[0], want) {
			t.Errorf("message lacks %q: %q", want, got[0])
		}
	}
}

func TestDeployReportsRetryDelivery(t *testing.T) {
	for _, tc := range []struct {
		name           string
		webhook        bool
		firstStatus    int
		retryAfter     string
		shutdown       bool
		wantAttempts   []time.Duration
		wantDeliveries int
		wantLog        string
	}{
		{name: "Telegram Retry-After", firstStatus: 429, retryAfter: "3", wantAttempts: []time.Duration{0, 3 * time.Second}, wantDeliveries: 1},
		{name: "transport failures", wantAttempts: []time.Duration{0, 2 * time.Second, 6 * time.Second}, wantLog: "deploy alert not sent: telegram: telegram unavailable"},
		{name: "first attempt succeeds", firstStatus: 200, wantAttempts: []time.Duration{0}, wantDeliveries: 1},
		{name: "webhook Retry-After is capped", webhook: true, firstStatus: 429, retryAfter: "60", wantAttempts: []time.Duration{0, 30 * time.Second}, wantDeliveries: 1},
		{name: "HTTP-date uses backoff", firstStatus: 429, retryAfter: "Fri, 01 Jan 2100 00:00:00 GMT", wantAttempts: []time.Duration{0, 2 * time.Second}, wantDeliveries: 1},
		{name: "shutdown interrupts Retry-After", firstStatus: 429, retryAfter: "30", shutdown: true, wantAttempts: []time.Duration{0}, wantLog: "deploy alert not sent: telegram: telegram returned HTTP 429"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			s := alertStore(t, "")
			event := failedDeploy()
			if tc.webhook {
				if err := s.PutSecret(t.Context(), state.Actor{ID: "admin"}, state.SecretInfo{Name: "ALERT_WEBHOOK_URL"}, []byte("http://webhook.invalid"+hookPath)); err != nil {
					t.Fatal(err)
				}
				event.Manifest = &manifest.Manifest{Alerts: &manifest.Alerts{Webhook: &manifest.Webhook{URLSecret: "ALERT_WEBHOOK_URL"}}}
			}
			synctest.Test(t, func(t *testing.T) {
				cfg := monitoringConfig("http://telegram.invalid")
				var mu sync.Mutex
				var servers sync.WaitGroup
				var attempts []time.Time
				var delivered int
				cfg.dial = func(ctx context.Context, network, _ string) (net.Conn, error) {
					mu.Lock()
					first := len(attempts) == 0
					attempts = append(attempts, time.Now())
					mu.Unlock()
					if tc.firstStatus == 0 {
						return dialtest.Dial(ctx, network, dialtest.Refused)
					}
					status := http.StatusOK
					if first {
						status = tc.firstStatus
					}
					client, peer := net.Pipe()
					servers.Go(func() {
						defer peer.Close()
						req, err := http.ReadRequest(bufio.NewReader(peer))
						if err != nil {
							t.Error(err)
							return
						}
						defer req.Body.Close()
						if _, err := io.Copy(io.Discard, req.Body); err != nil {
							t.Error(err)
							return
						}
						body := `{"ok":true}`
						if _, err := fmt.Fprintf(peer, "HTTP/1.1 %d %s\r\nContent-Length: %d\r\nRetry-After: %s\r\nConnection: close\r\n\r\n%s",
							status, http.StatusText(status), len(body), tc.retryAfter, body); err != nil {
							t.Error(err)
							return
						}
						if status == http.StatusOK {
							mu.Lock()
							delivered++
							mu.Unlock()
						}
					})
					return client, nil
				}
				var logged []string
				r := NewReports(cfg, s, testMessageLogger(func(line string) { logged = append(logged, line) }))
				r.OperationEnded(t.Context(), event)
				if tc.shutdown {
					synctest.Wait()
					rt := &Runtime{reports: r}
					rt.startContext(t.Context())
					started := time.Now()
					rt.Close()
					if elapsed := time.Since(started); elapsed != 0 {
						t.Errorf("shutdown took %s of virtual time, want 0s", elapsed)
					}
				} else {
					r.Wait()
				}
				servers.Wait()
				var elapsed []time.Duration
				for _, at := range attempts {
					elapsed = append(elapsed, at.Sub(attempts[0]))
				}
				if !slices.Equal(elapsed, tc.wantAttempts) {
					t.Errorf("attempts at %v from first, want %v", elapsed, tc.wantAttempts)
				}
				if delivered != tc.wantDeliveries {
					t.Errorf("delivered %d alerts, want %d", delivered, tc.wantDeliveries)
				}
				var wantLogs []string
				if tc.wantLog != "" {
					wantLogs = []string{tc.wantLog}
				}
				if !slices.Equal(logged, wantLogs) {
					t.Errorf("logged %q, want %q", logged, wantLogs)
				}
			})
		})
	}
}

func TestDeployReportsPolicies(t *testing.T) {
	for _, tc := range []struct {
		member string
		events []deploy.OperationEvent
		want   []string
	}{
		{`,"deploys":"failed"`, []deploy.OperationEvent{succeededDeploy()}, nil},
		{`,"deploys":"all"`, []deploy.OperationEvent{succeededDeploy()}, []string{"✅ demo/lab: api v1.4.2 deployed by ci in 48s"}},
		{`,"deploys":"all"`, []deploy.OperationEvent{failedDeploy()}, []string{deployAlertText(scope.ID{Project: "demo", Environment: "lab"}, failedDeploy())}},
		{`,"deploys":"none"`, []deploy.OperationEvent{succeededDeploy(), failedDeploy()}, nil},
	} {
		tg := newReportsTelegram(t)
		r := NewReports(monitoringConfig(tg.srv.URL), alertStore(t, tc.member), nil)
		for _, e := range tc.events {
			r.OperationEnded(context.Background(), e)
		}
		r.Wait()
		if got := tg.texts(); strings.Join(got, "|") != strings.Join(tc.want, "|") {
			t.Errorf("%s: messages %q, want %q", tc.member, got, tc.want)
		}
	}
}

func TestDeployReportsNeverSendForOtherKindsOrForARecoveryThatWasAlreadyAlerted(t *testing.T) {
	tg := newReportsTelegram(t)
	r := NewReports(monitoringConfig(tg.srv.URL), alertStoreWithStore(t, openIngressStoreWithOpener(t, state.Open), `,"deploys":"all"`), nil)
	restart := failedDeploy()
	restart.Kind = "restart"
	resumed := failedDeploy()
	resumed.Resumed = true
	r.OperationEnded(context.Background(), restart)
	r.OperationEnded(context.Background(), resumed)
	r.OperationStarted(context.Background(), deploy.OperationEvent{Kind: "deploy", State: "running"})
	r.Wait()
	if got := tg.texts(); len(got) != 0 {
		t.Fatalf("messages %q", got)
	}
}

func TestDeployReportsFollowTheManifestOfTheEvent(t *testing.T) {
	// The last applied manifest says none, the request's manifest says failed: the request's decides.
	tg := newReportsTelegram(t)
	r := NewReports(monitoringConfig(tg.srv.URL), alertStore(t, `,"deploys":"none"`), nil)
	e := failedDeploy()
	e.Manifest = &manifest.Manifest{Alerts: &manifest.Alerts{Deploys: "failed", Telegram: &manifest.Telegram{BotTokenSecret: "TELEGRAM_BOT_TOKEN", ChatID: "-1001234567890"}}}
	r.OperationEnded(context.Background(), e)
	r.Wait()
	if got := tg.texts(); len(got) != 1 {
		t.Fatalf("messages %q", got)
	}

	// A first deploy that fails has no release: nothing was applied, and the request's manifest still sends the alert.
	tg = newReportsTelegram(t)
	empty := openIngressStore(t)
	if err := empty.PutSecret(context.Background(), state.Actor{ID: "admin"}, state.SecretInfo{Name: "TELEGRAM_BOT_TOKEN"}, []byte(reportsBotToken)); err != nil {
		t.Fatal(err)
	}
	r = NewReports(monitoringConfig(tg.srv.URL), empty, nil)
	r.OperationEnded(context.Background(), e)
	r.Wait()
	if got := tg.texts(); len(got) != 1 {
		t.Fatalf("first deploy: messages %q", got)
	}

	// Nothing applied and no request manifest: no alerts are configured, so nothing is sent and nothing is logged.
	tg = newReportsTelegram(t)
	var logged []string
	r = NewReports(monitoringConfig(tg.srv.URL), openIngressStore(t), testMessageLogger(func(s string) { logged = append(logged, s) }))
	r.OperationEnded(context.Background(), failedDeploy())
	r.Wait()
	if got := tg.texts(); len(got) != 0 || len(logged) != 0 {
		t.Fatalf("messages %q, logged %q", got, logged)
	}
}

func TestDeployReportsLogATelegramFailureWithoutTheToken(t *testing.T) {
	tg := newReportsTelegram(t)
	tg.status.Store(http.StatusUnauthorized)
	// An idle connection to the fake would keep the retry's fake clock from moving.
	tg.srv.Config.SetKeepAlivesEnabled(false)
	var output bytes.Buffer
	logger := slog.New(slog.NewJSONHandler(&output, nil)).With("project", "demo", "environment", "prod")
	r := NewReports(monitoringConfig(tg.srv.URL), alertStore(t, ""), logger)
	event := failedDeploy()
	ctx, cancel := context.WithCancel(t.Context())
	ctx = logctx.With(ctx, logger.With("operation_id", event.OperationID, "operation_kind", event.Kind, "actor", event.Actor))
	cancel()
	synctest.Test(t, func(*testing.T) {
		r.OperationEnded(ctx, event)
		r.Wait()
	})
	var record map[string]string
	if err := json.Unmarshal(output.Bytes(), &record); err != nil || !strings.Contains(record["msg"], "deploy alert") || !strings.Contains(record["msg"], "telegram returned HTTP 401") {
		t.Fatalf("expected one Telegram delivery failure, got %q: %v", output.String(), err)
	}
	if record["operation_id"] != event.OperationID || record["operation_kind"] != event.Kind || record["actor"] != event.Actor ||
		record["project"] != "demo" || record["environment"] != "prod" {
		t.Errorf("Telegram failure lost operation identity: %s", output.String())
	}
	if strings.Contains(output.String(), "TEST-bot-token") || strings.Contains(output.String(), tg.srv.URL) {
		t.Fatal("the log line leaks the token or the URL")
	}
}

func TestDeployReportsLogAMissingBotTokenSecret(t *testing.T) {
	tg := newReportsTelegram(t)
	s := openIngressStore(t)
	recordRelease(t, s, "alerts", monitoredManifest(`,"alerts":{"telegram":{"bot_token_secret":"TELEGRAM_BOT_TOKEN","chat_id":"-1001234567890"}}`))
	var logged []string
	r := NewReports(monitoringConfig(tg.srv.URL), s, testMessageLogger(func(s string) { logged = append(logged, s) }))
	synctest.Test(t, func(*testing.T) {
		r.OperationEnded(context.Background(), failedDeploy())
		r.Wait()
	})
	if len(tg.texts()) != 0 || len(logged) != 1 || !strings.Contains(logged[0], "deploy alert not sent") {
		t.Fatalf("messages %q, logged %q", tg.texts(), logged)
	}
}

// logsReceiver is an OTLP/HTTP logs endpoint that keeps the records it receives.
type logsReceiver struct {
	srv      *httptest.Server
	mu       sync.Mutex
	got      []*logspb.LogRecord
	res      map[string]string
	received chan struct{}
}

func newLogsReceiver(t *testing.T) *logsReceiver {
	t.Helper()
	rc := &logsReceiver{res: map[string]string{}, received: make(chan struct{}, 1)}
	rc.srv = httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		body, _ := io.ReadAll(r.Body)
		if r.URL.Path != "/v1/logs" || r.Header.Get("Authorization") != "Bearer TEST-ONLY-LOGS" {
			http.Error(w, "unexpected", http.StatusBadRequest)
			return
		}
		var req collogspb.ExportLogsServiceRequest
		if err := proto.Unmarshal(bytes.Clone(body), &req); err != nil {
			http.Error(w, "bad", http.StatusBadRequest)
			return
		}
		rc.mu.Lock()
		defer rc.mu.Unlock()
		for _, rl := range req.GetResourceLogs() {
			for _, kv := range rl.GetResource().GetAttributes() {
				rc.res[kv.GetKey()] = kv.GetValue().GetStringValue()
			}
			for _, sl := range rl.GetScopeLogs() {
				rc.got = append(rc.got, sl.GetLogRecords()...)
			}
		}
		select {
		case rc.received <- struct{}{}:
		default:
		}
	}))
	t.Cleanup(rc.srv.Close)
	return rc
}

func (rc *logsReceiver) records() []*logspb.LogRecord {
	rc.mu.Lock()
	defer rc.mu.Unlock()
	return append([]*logspb.LogRecord(nil), rc.got...)
}

func (rc *logsReceiver) waitRecords(t *testing.T, count int) []*logspb.LogRecord {
	t.Helper()
	watchdog := time.NewTimer(15 * time.Second)
	defer watchdog.Stop()
	for {
		if records := rc.records(); len(records) >= count {
			return records
		}
		select {
		case <-rc.received:
		case <-watchdog.C:
			t.Fatalf("received %d log records, want %d while the worker is running", len(rc.records()), count)
		}
	}
}

func recordAttrs(r *logspb.LogRecord) (map[string]string, map[string]int64) {
	str, num := map[string]string{}, map[string]int64{}
	for _, kv := range r.GetAttributes() {
		switch v := kv.GetValue().GetValue().(type) {
		case *commonpb.AnyValue_IntValue:
			num[kv.GetKey()] = v.IntValue
		case *commonpb.AnyValue_StringValue:
			str[kv.GetKey()] = v.StringValue
		}
	}
	return str, num
}

func telemetryAlertStore(t *testing.T, endpoint string) *state.Store {
	t.Helper()
	return telemetryAlertStoreWithStore(t, openIngressStore(t), endpoint)
}

func telemetryAlertStoreWithStore(t *testing.T, s *state.Store, endpoint string) *state.Store {
	t.Helper()
	if err := s.PutSecret(context.Background(), state.Actor{ID: "admin"}, state.SecretInfo{Name: "OTLP_HEADERS"}, []byte("authorization=Bearer TEST-ONLY-LOGS")); err != nil {
		t.Fatal(err)
	}
	recordRelease(t, s, "telemetry", monitoredManifest(`,"telemetry":{"otlp_endpoint":"`+endpoint+`","headers_secret":"OTLP_HEADERS"}`))
	return s
}

func TestReportsSendOneLogRecordAtTheStartAndOneAtTheEndOfEveryOperation(t *testing.T) {
	rc := newLogsReceiver(t)
	r := NewReports(monitoringConfig(""), telemetryAlertStore(t, rc.srv.URL), nil)
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan struct{})
	go func() { defer close(done); r.Run(ctx) }()
	t.Cleanup(func() { cancel(); <-done })

	start := failedDeploy()
	start.State, start.Ended, start.Public = "running", time.Time{}, reason.Record{}
	end := succeededDeploy()
	end.Digest = "sha256:" + strings.Repeat("a", 64)
	restartStart := start
	restartStart.OperationID, restartStart.Kind, restartStart.Version = "op456", "restart", ""
	restartEnd := end
	restartEnd.OperationID, restartEnd.Kind, restartEnd.Version, restartEnd.Digest, restartEnd.State = "op456", "restart", "", "", "failed"
	r.OperationStarted(ctx, start)
	r.OperationEnded(ctx, end)
	r.OperationStarted(ctx, restartStart)
	r.OperationEnded(ctx, restartEnd)
	r.Wait()

	rc.waitRecords(t, 4)
	cancel()
	<-done
	recs := rc.records()
	if len(recs) != 4 {
		t.Fatalf("%d records", len(recs))
	}
	byBody := map[string]*logspb.LogRecord{}
	for _, rec := range recs {
		attrs, _ := recordAttrs(rec)
		if attrs["kedgr.project"] != "demo" || attrs["kedgr.environment"] != "lab" {
			t.Errorf("record identity %v", attrs)
		}
		byBody[rec.GetBody().GetStringValue()+"/"+attrStr(rec, "kedgr.operation.id")] = rec
	}
	started := byBody["deploy started/op123"]
	ended := byBody["deploy succeeded/op123"]
	if started == nil || ended == nil || byBody["restart started/op456"] == nil || byBody["restart failed/op456"] == nil {
		t.Fatalf("records %v", byBody)
	}
	str, num := recordAttrs(started)
	for k, want := range map[string]string{"kedgr.environment": "lab", "kedgr.app": "api", "kedgr.operation.id": "op123", "kedgr.operation.kind": "deploy", "kedgr.version": "v1.4.3", "kedgr.operation.state": "running", "kedgr.actor": "ci"} {
		if str[k] != want {
			t.Errorf("start %s = %q, want %q", k, str[k], want)
		}
	}
	if _, has := num["kedgr.operation.duration_ms"]; has {
		t.Error("a start has a duration")
	}
	if started.GetSeverityNumber() != logspb.SeverityNumber_SEVERITY_NUMBER_INFO {
		t.Errorf("start severity %v", started.GetSeverityNumber())
	}
	str, num = recordAttrs(ended)
	if str["kedgr.operation.state"] != "succeeded" || str["kedgr.image.digest"] != "sha256:"+strings.Repeat("a", 64) || str["kedgr.version"] != "v1.4.2" || num["kedgr.operation.duration_ms"] != 48000 {
		t.Errorf("end attributes %v %v", str, num)
	}
	failedRestart := byBody["restart failed/op456"]
	if failedRestart.GetSeverityNumber() != logspb.SeverityNumber_SEVERITY_NUMBER_WARN {
		t.Errorf("failed severity %v", failedRestart.GetSeverityNumber())
	}
	if s, _ := recordAttrs(failedRestart); s["kedgr.version"] != "" || s["kedgr.image.digest"] != "" {
		t.Errorf("unknown version and digest are not left out: %v", s)
	}
	rc.mu.Lock()
	defer rc.mu.Unlock()
	if rc.res["kedgr.project"] != "demo" || rc.res["deployment.environment.name"] != "lab" || rc.res["service.name"] != "kedgr-agent" {
		t.Errorf("resource %v", rc.res)
	}
}

func attrStr(r *logspb.LogRecord, key string) string {
	s, _ := recordAttrs(r)
	return s[key]
}

func TestReportsSendNoTelemetryWithoutAConfiguration(t *testing.T) {
	rc := newLogsReceiver(t)
	r := NewReports(monitoringConfig(""), alertStore(t, ""), nil)
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan struct{})
	go func() { defer close(done); r.Run(ctx) }()
	r.OperationStarted(ctx, failedDeploy())
	r.OperationEnded(ctx, succeededDeploy())
	r.Wait()
	cancel()
	<-done
	if n := len(rc.records()); n != 0 {
		t.Fatalf("%d records", n)
	}
}

func TestReportsTellTelemetryOfAResumedEndButNotTelegram(t *testing.T) {
	rc := newLogsReceiver(t)
	tg := newReportsTelegram(t)
	s := telemetryAlertStoreWithStore(t, openIngressStoreWithOpener(t, state.Open), rc.srv.URL)
	r := NewReports(monitoringConfig(tg.srv.URL), s, nil)
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan struct{})
	go func() { defer close(done); r.Run(ctx) }()
	t.Cleanup(func() { cancel(); <-done })
	e := failedDeploy()
	e.State, e.Resumed = "failed", true
	r.OperationEnded(ctx, e)
	r.Wait()
	rc.waitRecords(t, 1)
	cancel()
	<-done
	recs := rc.records()
	if len(recs) != 1 || recs[0].GetBody().GetStringValue() != "deploy failed" {
		t.Fatalf("records: %v", recs)
	}
	if got := tg.texts(); len(got) != 0 {
		t.Fatalf("messages %q", got)
	}
}

// A handoff start changes an app's containers as a rollback does, so its end wakes the app checks: monitoring resumes from
// what the move started, at once (plan-39 A8-13). Like any operation, it records its end; it sends no deploy alert.
func TestHandoffStartEndWakesTheAppChecks(t *testing.T) {
	tg := newReportsTelegram(t)
	r := NewReports(monitoringConfig(tg.srv.URL), alertStore(t, ""), nil)
	woken := 0
	r.wakeAppChecks = func() { woken++ }
	e := failedDeploy()
	e.Kind = "handoff_start"
	r.OperationEnded(context.Background(), e)
	r.Wait()
	if woken != 1 {
		t.Fatalf("woken %d times, want once", woken)
	}
	if got := tg.texts(); len(got) != 0 {
		t.Fatalf("messages %q, want none", got)
	}
}
