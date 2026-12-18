package cli

import (
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"strings"
	"time"

	"kedgr/internal/agentclient"
	"kedgr/internal/cfoauth"
)

type cloudflareLogoutResult struct {
	LocalRemoved    bool   `json:"local_removed"`
	LocalOutcome    string `json:"local_outcome"`
	RevokeRequested bool   `json:"revoke_requested"`
	Revoked         bool   `json:"revoked"`
	Revocation      string `json:"revocation"`
}

var cloudflareSessionProvider = cloudflareSession

func cloudflareSession() (*cfoauth.Manager, error) {
	rt, err := cloudflareRuntimeProvider()
	if err != nil {
		return nil, err
	}
	if rt.ClientID == "" || rt.Namespace == "" {
		return nil, errors.New("Cloudflare runtime client identity is unavailable") //nolint:staticcheck // Cloudflare is a proper name.
	}
	client, err := cfoauth.New(rt.ClientID, cfoauth.Endpoints{
		AuthorizeURL: rt.AuthorizeURL,
		TokenURL:     rt.TokenURL,
		RevokeURL:    rt.RevokeURL,
		CallbackURL:  rt.CallbackURL,
	})
	if err != nil {
		return nil, err
	}
	store, err := rt.SessionStore(rt.Namespace)
	if err != nil {
		return nil, cfoauth.ErrStoreUnavailable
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
	recordSelectionVisits(fset, &opts.selection)
	if fset.NArg() != 0 {
		fmt.Fprintln(errout, usageLine)
		return 2
	}

	if len(opts.selection.contexts) != 0 || opts.selection.envGiven || opts.selection.projectGiven {
		return runCloudflareRemoteStatus(opts, usageLine, out, errout)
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
		if errors.Is(err, cfoauth.ErrStoreUnavailable) {
			fmt.Fprintln(errout, "Cloudflare session status is unavailable: credential store is unavailable.")
			return 1
		}
		fmt.Fprintln(errout, "Cloudflare session status is unavailable.")
		return 1
	}

	var expiresPtr *time.Time
	if !info.ExpiresAt.IsZero() {
		exp := info.ExpiresAt.UTC()
		expiresPtr = &exp
	}
	granted := cfoauth.KnownScopes(info.Scopes)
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
		fmt.Fprintf(out, "Access token  %s\n", formatCloudflareExpiry(info.State, info.ExpiresAt))
	}
	if len(granted) > 0 {
		fmt.Fprintf(out, "Granted       %s\n", formatCloudflareScopes(granted))
	}
	return 0
}

func runCloudflareRemoteStatus(opts cloudflareFlags, usageLine string, out, errout io.Writer) (code int) {
	ctx, stop := cloudflareCommandContext()
	defer finishInterrupt(ctx, stop, &code)

	target, err := resolveCloudflareTarget(ctx, "cloudflare status", opts)
	if err != nil {
		if isInterrupt(ctx) {
			fmt.Fprintln(errout, "interrupted")
			return 130
		}
		fmt.Fprintln(errout, terminalSafe(err.Error()))
		var usage agentclient.UsageError
		if errors.As(err, &usage) {
			fmt.Fprintln(errout, usageLine)
			return 2
		}
		return 1
	}

	st := target.status
	if opts.asJSON {
		b, err := json.MarshalIndent(st, "", "  ")
		if err != nil {
			fmt.Fprintln(errout, err)
			return 1
		}
		fmt.Fprintln(out, string(b))
		return 0
	}

	fmt.Fprintf(out, "Environment   %s/%s\n", st.Project, st.Environment)
	fmt.Fprintf(out, "Agent         %s\n", target.agent.Base.String())
	fmt.Fprintf(out, "Mode          %s\n", st.Mode)
	if st.SecretName != "" {
		fmt.Fprintf(out, "Secret        %s\n", st.SecretName)
	}
	fmt.Fprintf(out, "Revision      %d\n", st.Revision)
	if st.Current != nil {
		fmt.Fprintf(out, "Current       %s (%s, account %s)\n", st.Current.ID, st.Current.Name, st.Current.AccountID)
	}
	if st.Previous != nil {
		fmt.Fprintf(out, "Previous      %s (%s, account %s)\n", st.Previous.ID, st.Previous.Name, st.Previous.AccountID)
	}
	if len(st.Dependencies) > 0 {
		fmt.Fprintf(out, "Dependencies  %s\n", strings.Join(st.Dependencies, ", "))
	}
	if len(st.RequiredZoneIDs) > 0 {
		fmt.Fprintf(out, "Cleanup zones %s\n", strings.Join(st.RequiredZoneIDs, ", "))
	}
	if len(st.Checks) > 0 {
		parts := make([]string, 0, len(st.Checks))
		for _, ch := range st.Checks {
			parts = append(parts, ch.Kind+":"+ch.State)
		}
		fmt.Fprintf(out, "Checks        %s\n", strings.Join(parts, ", "))
	}
	if st.ActionRequired != "" {
		fmt.Fprintf(out, "Action        %s\n", st.ActionRequired)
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
	recordSelectionVisits(fset, &opts.selection)
	if fset.NArg() != 0 {
		fmt.Fprintln(errout, usageLine)
		return 2
	}

	if len(opts.selection.contexts) != 0 || opts.selection.envGiven || opts.selection.projectGiven {
		return runCloudflareRemoteStatus(opts, usageLine, out, errout)
	}

	mgr, err := cloudflareSessionProvider()
	if err != nil {
		fmt.Fprintln(errout, err)
		return 1
	}

	ctx, stop := cloudflareCommandContext()
	defer finishInterrupt(ctx, stop, &code)

	outcome, err := mgr.Logout(ctx, opts.revoke)
	if err != nil && isInterrupt(ctx) {
		fmt.Fprintln(errout, "interrupted")
		return 130
	}

	res := cloudflareLogoutResult{
		LocalRemoved:    outcome.Local == cfoauth.LogoutLocalRemoved,
		LocalOutcome:    outcome.Local,
		RevokeRequested: opts.revoke,
		Revoked:         outcome.Revocation == cfoauth.LogoutRevokeRevoked,
		Revocation:      outcome.Revocation,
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

	switch outcome.Local {
	case cfoauth.LogoutLocalRemoved:
		fmt.Fprintln(out, "Local Cloudflare session removed.")
	case cfoauth.LogoutLocalNone:
		fmt.Fprintln(out, "No saved Cloudflare session to remove.")
	case cfoauth.LogoutLocalDisabled:
		fmt.Fprintln(out, "Credential storage is disabled; no saved Cloudflare session to remove.")
	default:
		fmt.Fprintln(errout, "Could not remove the local Cloudflare session from the credential store.")
	}
	if opts.revoke {
		switch outcome.Revocation {
		case cfoauth.LogoutRevokeRevoked:
			fmt.Fprintln(out, "Cloudflare provider refresh grant revoked.")
		case cfoauth.LogoutRevokeNoSession:
			fmt.Fprintln(out, "Provider revocation skipped: no saved Cloudflare session was found.")
		case cfoauth.LogoutRevokeNoToken:
			fmt.Fprintln(out, "Provider revocation skipped: saved session has no refresh token.")
		case cfoauth.LogoutRevokeUnreadable:
			fmt.Fprintln(errout, "Provider revocation skipped: saved Cloudflare session is unreadable.")
		case cfoauth.LogoutRevokeLookupFailed:
			fmt.Fprintln(errout, "Provider revocation failed: could not read saved Cloudflare session.")
		default:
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

func formatCloudflareExpiry(state string, expiresAt time.Time) string {
	remaining := time.Until(expiresAt)
	if remaining <= 0 {
		if state == cfoauth.StateSignedIn {
			return "Expired (renews on next use)"
		}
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
