package cli

import (
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"slices"
	"time"

	"kedgr/internal/cfoauth"
)

type cloudflareLogoutResult struct {
	LocalRemoved    bool `json:"local_removed"`
	RevokeRequested bool `json:"revoke_requested"`
	Revoked         bool `json:"revoked"`
}

var cloudflareSessionProvider = cloudflareSession

func cloudflareNamespace(rt cloudflareRuntime) string {
	if rt.Namespace != "" {
		return rt.Namespace
	}
	return cfoauth.ServiceName("dev", cloudflareClientID(rt))
}

func cloudflareSession() (*cfoauth.Manager, error) {
	rt, err := cloudflareRuntimeProvider()
	if err != nil {
		return nil, err
	}
	clientID := cloudflareClientID(rt)
	client, err := cfoauth.New(clientID, cfoauth.Endpoints{
		AuthorizeURL: rt.AuthorizeURL,
		TokenURL:     rt.TokenURL,
		RevokeURL:    rt.RevokeURL,
		CallbackURL:  rt.CallbackURL,
	})
	if err != nil {
		return nil, err
	}
	store, err := rt.SessionStore(cloudflareNamespace(rt))
	if err != nil {
		return nil, err
	}
	return cfoauth.NewManager(client, store, rt.StateDir)
}

func runCloudflareStatus(args []string, out, errout io.Writer) (code int) {
	var opts cloudflareFlags
	fset := cloudflareFlagSet("status", &opts, errout)
	usageLine := "usage: " + cloudflareStatusSyntax
	if flagSetHasDashDash(fset, args) {
		fmt.Fprintln(errout, usageLine)
		return 2
	}
	if helpCode, ok := flagSetHelp(fset, args, out, usageLine); ok {
		return helpCode
	}
	if fset.Parse(args) != nil {
		return 2
	}
	if fset.NArg() != 0 {
		fmt.Fprintln(errout, usageLine)
		return 2
	}

	mgr, err := cloudflareSessionProvider()
	if err != nil {
		fmt.Fprintln(errout, err)
		return 1
	}

	ctx, stop := cloudflareCommandContext()
	defer finishInterrupt(ctx, stop, &code)

	info, err := mgr.Inspect(ctx)
	if err != nil {
		if isInterrupt(ctx) {
			fmt.Fprintln(errout, "interrupted")
			return 130
		}
		if errors.Is(err, cfoauth.ErrCorruptSession) {
			fmt.Fprintln(errout, "saved Cloudflare session is unreadable; run kedgr cloudflare logout to clear it")
			return 1
		}
		fmt.Fprintf(errout, "Cloudflare session status is unavailable: %v\n", err)
		return 1
	}

	var expiresPtr *time.Time
	if !info.ExpiresAt.IsZero() {
		exp := info.ExpiresAt.UTC()
		expiresPtr = &exp
	}
	granted := slices.Clone(info.Scopes)
	if granted == nil {
		granted = []string{}
	}
	res := cloudflareLoginResult{
		State:      info.State,
		Storage:    info.Storage,
		Persistent: info.Persistent,
		Granted:    granted,
		ExpiresAt:  expiresPtr,
	}
	if opts.asJSON {
		b, err := json.MarshalIndent(res, "", "  ")
		if err != nil {
			fmt.Fprintln(errout, err)
			return 1
		}
		fmt.Fprintln(out, string(b))
		return 0
	}

	fmt.Fprintln(out, cloudflareStateHeading(info.State))
	if info.Storage != "" {
		fmt.Fprintf(out, "Storage       %s\n", info.Storage)
	}
	if !info.ExpiresAt.IsZero() {
		fmt.Fprintf(out, "Access token  %s\n", formatCloudflareExpiry(info.ExpiresAt))
	}
	if len(info.Scopes) > 0 {
		fmt.Fprintf(out, "Granted       %s\n", formatCloudflareScopes(info.Scopes))
	}
	return 0
}

func runCloudflareLogout(args []string, out, errout io.Writer) (code int) {
	var opts cloudflareFlags
	fset := cloudflareFlagSet("logout", &opts, errout)
	usageLine := "usage: " + cloudflareLogoutSyntax
	if flagSetHasDashDash(fset, args) {
		fmt.Fprintln(errout, usageLine)
		return 2
	}
	if helpCode, ok := flagSetHelp(fset, args, out, usageLine); ok {
		return helpCode
	}
	if fset.Parse(args) != nil {
		return 2
	}
	if fset.NArg() != 0 {
		fmt.Fprintln(errout, usageLine)
		return 2
	}

	mgr, err := cloudflareSessionProvider()
	if err != nil {
		fmt.Fprintln(errout, err)
		return 1
	}

	ctx, stop := cloudflareCommandContext()
	defer finishInterrupt(ctx, stop, &code)

	err = mgr.Logout(ctx, opts.revoke)
	if err != nil && isInterrupt(ctx) {
		fmt.Fprintln(errout, "interrupted")
		return 130
	}

	localFailed := errors.Is(err, cfoauth.ErrStoreUnavailable)
	revokeFailed := errors.Is(err, cfoauth.ErrRevocationFailed)
	if err != nil && !localFailed && !revokeFailed {
		localFailed = true
	}

	res := cloudflareLogoutResult{
		LocalRemoved:    !localFailed,
		RevokeRequested: opts.revoke,
		Revoked:         opts.revoke && !revokeFailed,
	}
	if opts.asJSON {
		b, encErr := json.MarshalIndent(res, "", "  ")
		if encErr != nil {
			fmt.Fprintln(errout, encErr)
			return 1
		}
		fmt.Fprintln(out, string(b))
		if err != nil {
			return 1
		}
		return 0
	}

	if res.LocalRemoved {
		fmt.Fprintln(out, "Local Cloudflare session removed.")
	} else {
		fmt.Fprintln(errout, "Could not remove the local Cloudflare session from the credential store.")
	}
	if opts.revoke {
		if res.Revoked {
			fmt.Fprintln(out, "Cloudflare provider refresh grant revoked.")
		} else {
			fmt.Fprintln(errout, "Cloudflare provider revocation failed.")
		}
	}
	fmt.Fprintln(out, "Environment credentials were not changed.")
	if err != nil {
		return 1
	}
	return 0
}

func cloudflareStateHeading(state string) string {
	switch state {
	case cfoauth.StateSignedIn:
		return "Signed in"
	case cfoauth.StateExpired:
		return "Expired"
	case cfoauth.StateSessionOnly:
		return "Session only"
	default:
		return "Signed out"
	}
}

func formatCloudflareExpiry(expiresAt time.Time) string {
	remaining := time.Until(expiresAt)
	if remaining <= 0 {
		return "Expired"
	}
	if remaining < time.Minute {
		return "Valid for less than 1 minute"
	}
	mins := int(remaining.Round(time.Minute) / time.Minute)
	if mins == 1 {
		return "Valid for 1 minute"
	}
	return fmt.Sprintf("Valid for %d minutes", mins)
}
