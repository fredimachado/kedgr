package deploy

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"net/url"
	"strings"
	"sync"
	"time"

	"kedgr/internal/api"
	"kedgr/internal/manifest"
	"kedgr/internal/state"
)

// Reacher makes checks of a role from inside the shared network. An error that wraps ErrReachUnavailable means the check could
// not run, including when ctx ended while the helper was starting.
type Reacher interface {
	// Reach opens a TCP connection to host:port. nil: the port answers. Any other error: the port did not answer.
	Reach(ctx context.Context, network, host string, port int) error
	// Get asks GET path of host:port and wants status. nil: it answered status. A *WrongStatus: it answered another status.
	// Any other error: nothing answered.
	Get(ctx context.Context, network, host string, port int, path string, status int) error
	// Running reports whether the next check on network would use a helper that runs already, so Docker attaches no new
	// container. It is also true when Docker cannot tell. It changes nothing.
	Running(ctx context.Context, network string) bool
}

// WrongStatus is a Get whose role answered with another status than the one it wants.
type WrongStatus struct{ Got int }

func (e *WrongStatus) Error() string { return fmt.Sprintf("HTTP %d", e.Got) }

// ErrReachUnavailable marks the error of a Reacher that could not make the check, as opposed to one whose check failed.
var ErrReachUnavailable = errors.New("check unavailable")

// The outside check asks each hostname up to outsideTries times, outsidePauseDefault apart, so DNS and the route have about
// twenty seconds to settle. One try waits at most outsideTimeout. A hostname answers when it returns a status below 500.
const (
	outsideTries        = 4
	outsidePauseDefault = 5 * time.Second
	outsideTimeout      = 5 * time.Second
	// maxVerifyDetail bounds the reason of a check that could not run, as the event shows it.
	maxVerifyDetail = 200
)

// verifyDeploy checks, once a deploy of app has succeeded, that each role with a port answers on the network and that each
// hostname a published role has answers from outside. The checks warn and never change the outcome: the new version is
// already serving. Each result is one event of the operation. The app's deploy.verify: false turns the checks off.
func (c *Controller) verifyDeploy(ctx context.Context, opID, network string, app manifest.App, work []roleWork, published bool) {
	if !app.Deploy.Verifies() {
		return
	}
	failed := map[string]bool{}
	for _, w := range work {
		role := w.intent.Role
		port := app.Roles[role].Port
		// A role scaled to zero has no task to answer.
		if c.Reacher != nil && port > 0 && w.replicas > 0 {
			if !c.verifyNetwork(ctx, opID, network, role, w.intent.Name, port, w.last && !failed[role]) {
				failed[role] = true
			}
		}
	}
	if !published {
		return
	}
	seenOutside := map[string]bool{}
	for _, w := range work {
		role := w.intent.Role
		if w.replicas > 0 && !seenOutside[role] {
			seenOutside[role] = true
			c.verifyOutside(ctx, opID, role, app.Roles[role].Hostnames)
		}
	}
}

// verifyNetwork records whether the Swarm service of a role answers on its port from the shared network.
func (c *Controller) verifyNetwork(ctx context.Context, opID, network, role, service string, port int, emitOK bool) bool {
	err := c.Reacher.Reach(ctx, network, service, port)
	switch {
	case err == nil:
		if emitOK {
			c.verifyEvent(ctx, opID, role, "network", "ok", fmt.Sprintf("role %s: port %d answers on the network", role, port))
		}
		return true
	case errors.Is(err, ErrReachUnavailable):
		c.verifyEvent(ctx, opID, role, "network", "unknown", fmt.Sprintf("role %s: port %d could not be checked on the network (%s)", role, port, detailOf(err)))
	default:
		c.verifyEvent(ctx, opID, role, "network", "warn", fmt.Sprintf("role %s: healthy, but port %d does not answer on the network; is the app listening on 127.0.0.1?", role, port))
	}
	return false
}

// detailOf is the reason inside an unavailable check's error: the text after "check unavailable: ", cut to a line.
func detailOf(err error) string {
	text := err.Error()
	if prefix := ErrReachUnavailable.Error() + ": "; len(text) > len(prefix) && text[:len(prefix)] == prefix {
		text = text[len(prefix):]
	}
	out := make([]rune, 0, len(text))
	for _, r := range text {
		if r >= 0x20 && r < 0x7f {
			out = append(out, r)
		}
		if len(out) == maxVerifyDetail {
			break
		}
	}
	return string(out)
}

// verifyOutside asks each hostname of a role from outside, together, and records one event for each in the order of the
// manifest.
func (c *Controller) verifyOutside(ctx context.Context, opID, role string, hostnames []string) {
	lines := make([]verifyResult, len(hostnames))
	var wg sync.WaitGroup
	for i, host := range hostnames {
		wg.Add(1)
		go func() {
			defer wg.Done()
			lines[i] = c.askOutside(ctx, role, host)
		}()
	}
	wg.Wait()
	for _, l := range lines {
		c.verifyEvent(ctx, opID, role, "outside", l.status, l.text)
	}
}

type verifyResult struct{ status, text string }

// askOutside makes up to outsideTries GET requests to https://host/ and stops at the first status below 500. It does not
// follow redirects: a redirect is an answer, and one to the Cloudflare Access login of the team that the hostname's recorded
// application requires says the hostname is protected. Where a redirect leads is never shown.
func (c *Controller) askOutside(ctx context.Context, role, host string) verifyResult {
	client := http.Client{Timeout: outsideTimeout}
	if c.Outside != nil {
		client = *c.Outside
	}
	client.CheckRedirect = func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }
	team := c.accessTeam(ctx, host)
	pause := c.outsidePause
	if pause <= 0 {
		pause = outsidePauseDefault
	}
	url := "https://" + host
	status := 0
	for try := 0; try < outsideTries && ctx.Err() == nil; try++ {
		if try > 0 {
			select {
			case <-ctx.Done():
			case <-time.After(pause):
			}
		}
		rctx, cancel := context.WithTimeout(ctx, outsideTimeout)
		req, err := http.NewRequestWithContext(rctx, http.MethodGet, url+"/", nil)
		if err != nil {
			cancel()
			break
		}
		resp, err := client.Do(req)
		cancel()
		if err != nil {
			status = 0
			continue
		}
		resp.Body.Close() //nolint:errcheck // The HTTP status already determines the outside check.
		status = resp.StatusCode
		if accessRedirect(resp, team) {
			return verifyResult{"ok", fmt.Sprintf("role %s: %s is protected by Cloudflare Access: it redirects to the login from outside", role, url)}
		}
		if status < 500 {
			return verifyResult{"ok", fmt.Sprintf("role %s: %s answers with status %d from outside", role, url, status)}
		}
	}
	if status == 0 {
		return verifyResult{"warn", fmt.Sprintf("role %s: nothing answers at %s from outside; DNS or the route may still be settling", role, url)}
	}
	return verifyResult{"warn", fmt.Sprintf("role %s: %s answers with status %d from outside; the route or the app is not ready", role, url, status)}
}

// verifyEvent records the result of one check. status is ok, warn or unknown, and text is the line people read.
func (c *Controller) verifyEvent(ctx context.Context, opID, role, check, status, text string) {
	data, err := json.Marshal(api.VerifyEvent{Role: role, Check: check, Status: status, Step: text})
	if err != nil {
		return
	}
	_ = c.Store.AppendEvent(ctx, opID, state.Event{Kind: "verify", Data: data}) //nolint:errcheck // The completed probe determines its result; this event only reports it.
}

// accessTeam is the Cloudflare Access team that the recorded application of host requires, or "" when host has none.
func (c *Controller) accessTeam(ctx context.Context, host string) string {
	apps, err := c.Store.AccessApplications(ctx, "")
	if err != nil {
		return ""
	}
	for _, a := range apps {
		if a.Hostname == host {
			return a.TeamName
		}
	}
	return ""
}

// accessRedirect reports whether resp redirects to the Cloudflare Access login of team: HTTPS to exactly
// <team>.cloudflareaccess.com, in any case, without userinfo or a port. An empty team matches no redirect.
func accessRedirect(resp *http.Response, team string) bool {
	switch resp.StatusCode {
	case http.StatusMovedPermanently, http.StatusFound, http.StatusSeeOther, http.StatusTemporaryRedirect, http.StatusPermanentRedirect:
	default:
		return false
	}
	if team == "" {
		return false
	}
	u, err := url.Parse(resp.Header.Get("Location"))
	return err == nil && u.Scheme == "https" && u.User == nil && u.Port() == "" && strings.EqualFold(u.Host, team+".cloudflareaccess.com")
}
