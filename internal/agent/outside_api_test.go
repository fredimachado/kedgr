package agent

import (
	"context"
	"errors"
	"syscall"
	"testing"
	"testing/synctest"

	"kedgr/internal/cloudflare"
	"kedgr/internal/dialtest"
	"kedgr/internal/monitor"
)

func TestOutsideAPIDefaultsAreRefused(t *testing.T) {
	want := "https://" + dialtest.Refused
	for name, base := range map[string]string{
		"cloudflare": cloudflare.DefaultBaseURL,
		"telegram":   monitor.DefaultTelegramURL,
	} {
		t.Run(name, func(t *testing.T) {
			if base != want {
				t.Fatalf("test API default = %q, want %q", base, want)
			}
			if err := ValidateAPIURL(name, base); err != nil {
				t.Fatalf("test API default is not valid: %v", err)
			}
		})
	}
	if t.Failed() {
		return
	}
	// Empty configs must reach the refused dialer through the clients' own fallbacks, even in a fake-clock test.
	synctest.Test(t, func(t *testing.T) {
		cfg := Config{}
		rt := routeRuntime{c: cfg}
		cf, err := rt.cloudflareClient("test-token")
		if err != nil {
			t.Fatal(err)
		}
		if err := cf.VerifyToken(context.Background(), "acct"); !errors.Is(err, syscall.ECONNREFUSED) {
			t.Fatalf("default Cloudflare request = %v, want connection refused", err)
		}
		tg := monitor.Telegram{Token: "test-token", ChatID: "1", HTTP: cfg.outboundHTTP()}
		if err := tg.Notify(context.Background(), monitor.Alert{Text: "test"}); !errors.Is(err, monitor.ErrTelegramUnavailable) {
			t.Fatalf("default Telegram request = %v, want unavailable", err)
		}
	})
}
