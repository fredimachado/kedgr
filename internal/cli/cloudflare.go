package cli

import (
	"context"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"maps"
	"net/url"
	"os"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/charmbracelet/x/term"

	"kedgr/internal/cfoauth"
)

const (
	cloudflareLoginSyntax    = "kedgr cloudflare login [--permissions discovery|tunnel|dns] [--no-browser] [--json]"
	cloudflareStatusSyntax   = "kedgr cloudflare status [--json]\n       kedgr cloudflare status --context PROJECT/ENV [--config FILE] [--json]\n       kedgr cloudflare status -e ENV [--project PROJECT] [--config FILE] [--json]"
	cloudflareLogoutSyntax   = "kedgr cloudflare logout [--revoke] [--json]"
	cloudflareAccountsSyntax = "kedgr cloudflare accounts [--json]"
	cloudflareZonesSyntax    = "kedgr cloudflare zones [--account-id ID] [--json]"
	cloudflareUsage          = "usage: " + cloudflareLoginSyntax + "\n       " + cloudflareStatusSyntax + "\n       " + cloudflareLogoutSyntax + "\n       " + cloudflareAccountsSyntax + "\n       " + cloudflareZonesSyntax + "\n       " + cloudflareConnectSyntax + "\n       " + cloudflareRotateSyntax + "\n       " + cloudflareDisconnectSyntax + "\n       " + cloudflareManualSyntax
)

type cloudflareFlags struct {
	session                           *cfoauth.Manager
	selection                         selectionInput
	permissions, accountID            string
	confirm, markRetired              string
	noBrowser, revoke, dryRun, resume bool
	asJSON                            bool
}

func (f cloudflareFlags) sessionManager() (*cfoauth.Manager, error) {
	if f.session != nil {
		return f.session, nil
	}
	return cloudflareSessionProvider()
}

type cloudflareLoginResult struct {
	State        string     `json:"state"`
	Storage      string     `json:"storage"`
	Persistent   bool       `json:"persistent"`
	Granted      []string   `json:"granted"`
	Missing      []string   `json:"missing,omitempty"`
	ExpiresAt    *time.Time `json:"expires_at,omitempty"`
	AccountCount *int       `json:"account_count,omitempty"`
}

var (
	cloudflareRuntimeProvider           = cloudflareRuntimeForCLI
	cloudflareBrowserOpener             = openCloudflareBrowser
	cloudflareLoginTimeout              = 5 * time.Minute
	cloudflareCommandContext            = commandContext
	cloudflareStdin           io.Reader = os.Stdin
	cloudflareIsTTY                     = isCloudflareTTY
)

var cloudflareCommands = map[string]func([]string, io.Writer, io.Writer) int{
	"login":      runCloudflareLogin,
	"status":     runCloudflareStatus,
	"logout":     runCloudflareLogout,
	"accounts":   runCloudflareAccounts,
	"zones":      runCloudflareZones,
	"connect":    runCloudflareConnect,
	"rotate":     runCloudflareRotate,
	"disconnect": runCloudflareDisconnect,
	"use-manual": runCloudflareManual,
}

func runCloudflare(args []string, out, errout io.Writer) int {
	if len(args) > 0 {
		if command := cloudflareCommands[args[0]]; command != nil {
			return command(args[1:], out, errout)
		}
		if len(args) == 1 && isHelpFlag(args[0]) {
			fmt.Fprintln(out, "usage: kedgr cloudflare <subcommand> [flags]")
			for _, name := range slices.Sorted(maps.Keys(cloudflareCommands)) {
				if code := cloudflareCommands[name](args, out, errout); code != 0 {
					return code
				}
			}
			fmt.Fprintln(out, "Local commands: no project checkout or agent configuration is required.\nSessions stay in the OS credential store (KEDGR_TOKEN_STORE=none keeps login session-only).")
			return 0
		}
	}
	fmt.Fprintln(errout, cloudflareUsage)
	return 2
}

func cloudflareFlagSet(subcommand string, f *cloudflareFlags, errout io.Writer) *flag.FlagSet {
	fset := flag.NewFlagSet("cloudflare "+subcommand, flag.ContinueOnError)
	fset.SetOutput(errout)
	fset.Usage = func() { fmt.Fprintln(errout, cloudflareUsage) }
	switch subcommand {
	case "login":
		fset.StringVar(&f.permissions, "permissions", "dns", "")
		fset.BoolVar(&f.noBrowser, "no-browser", false, "")
		fset.BoolVar(&f.asJSON, "json", false, "")
	case "status":
		bindSelectionFlags(fset, &f.selection, false)
		fset.BoolVar(&f.asJSON, "json", false, "")
	case "accounts":
		fset.BoolVar(&f.asJSON, "json", false, "")
	case "zones":
		fset.BoolVar(&f.asJSON, "json", false, "")
		fset.StringVar(&f.accountID, "account-id", "", "")
	case "logout":
		fset.BoolVar(&f.revoke, "revoke", false, "")
		fset.BoolVar(&f.asJSON, "json", false, "")
	case "connect":
		bindSelectionFlags(fset, &f.selection, true)
		fset.StringVar(&f.accountID, "account-id", "", "")
		fset.BoolVar(&f.dryRun, "dry-run", false, "")
		fset.StringVar(&f.confirm, "confirm", "", "")
		fset.BoolVar(&f.resume, "resume", false, "")
		fset.BoolVar(&f.asJSON, "json", false, "")
	case "rotate", "disconnect":
		bindSelectionFlags(fset, &f.selection, false)
		fset.StringVar(&f.confirm, "confirm", "", "")
		fset.BoolVar(&f.resume, "resume", false, "")
		fset.StringVar(&f.markRetired, "mark-retired", "", "")
		fset.BoolVar(&f.asJSON, "json", false, "")
	case "use-manual":
		bindSelectionFlags(fset, &f.selection, false)
		fset.StringVar(&f.confirm, "confirm", "", "")
		fset.BoolVar(&f.asJSON, "json", false, "")
	}
	return fset
}

// cloudflareLoginErrorMessage is the text for a failed sign-in of the command that runs under ctx, or "" for a failure
// without one of its own.
func cloudflareLoginErrorMessage(ctx context.Context, err error) string {
	switch {
	case isInterrupt(ctx):
		return "interrupted"
	case errors.Is(err, cfoauth.ErrCorruptSession):
		return "saved Cloudflare session is unreadable; run kedgr cloudflare logout before signing in again"
	case errors.Is(err, cfoauth.ErrSessionChanged):
		return "the saved Cloudflare session changed while signing in; run the command again"
	case errors.Is(err, context.DeadlineExceeded):
		return "Cloudflare login timed out"
	case errors.Is(err, cfoauth.ErrAccessDenied):
		return "Cloudflare authorization was denied"
	case errors.Is(err, cfoauth.ErrCallbackPortUnavailable):
		return "Cloudflare login callback port is already in use"
	default:
		return ""
	}
}

func runCloudflareLogin(args []string, out, errout io.Writer) (code int) {
	var opts cloudflareFlags
	fset := cloudflareFlagSet("login", &opts, errout)
	usageLine := "usage: " + cloudflareLoginSyntax
	if flagSetHasDashDash(fset, args) {
		fmt.Fprintln(errout, usageLine)
		return 2
	}
	if helpCode, ok := flagSetHelp(fset, args, out, usageLine); ok {
		return helpCode
	}
	if parseFlagSet(fset, args) != nil {
		return 2
	}
	if fset.NArg() != 0 {
		fmt.Fprintln(errout, usageLine)
		return 2
	}
	scopes, err := cfoauth.ProfileScopes(opts.permissions)
	if err != nil {
		return refuseUsage(errout, err.Error(), usageLine, false)
	}
	if !opts.noBrowser {
		if opts.asJSON {
			fmt.Fprintln(errout, "browser launch is disabled with --json; rerun with --no-browser")
			return 1
		}
		if isCIEnv() {
			fmt.Fprintln(errout, "interactive browser login is disabled in CI; rerun with --no-browser")
			return 1
		}
		if !cloudflareIsTTY(cloudflareStdin) || !cloudflareIsTTY(out) || !cloudflareIsTTY(errout) {
			fmt.Fprintln(errout, "interactive browser login requires a terminal; rerun with --no-browser")
			return 1
		}
	}

	mgr, err := cloudflareSessionProvider()
	if err != nil {
		fmt.Fprintln(errout, err)
		return 1
	}

	ctx, stop := cloudflareCommandContext()
	defer finishInterrupt(ctx, stop, &code)
	loginCtx, cancel := context.WithTimeout(ctx, cloudflareLoginTimeout)
	defer cancel()

	info, err := mgr.Login(loginCtx, cfoauth.Authorization{
		Scopes: scopes,
		Start: func(startURL string) error {
			if opts.noBrowser {
				if !opts.asJSON {
					fmt.Fprintf(errout, "Requested permissions: %s\n", formatCloudflareScopes(scopes))
				}
				fmt.Fprintf(errout, "Open this link to authorize Kedgr with Cloudflare:\n%s\n", startURL)
				return nil
			}
			fmt.Fprintf(out, "Requested permissions: %s\n", formatCloudflareScopes(scopes))
			fmt.Fprintln(out, "Opening your browser to authorize Kedgr.")
			if launchErr := cloudflareBrowserOpener(loginCtx, startURL); launchErr != nil {
				fmt.Fprintf(errout, "Could not open your browser automatically. Open this link to continue:\n%s\n", startURL)
			}
			return nil
		},
	})
	var persistWarning string
	if err != nil {
		if isInterrupt(ctx) {
			fmt.Fprintln(errout, cloudflareLoginErrorMessage(ctx, err))
			return 130
		}
		switch {
		case errors.Is(err, cfoauth.ErrSessionTooLarge) && info.State == cfoauth.StateSessionOnly:
			persistWarning = "Session exceeds portable credential store size limit; keeping session-only authentication."
		case errors.Is(err, cfoauth.ErrStoreUnavailable) && info.State == cfoauth.StateSessionOnly:
			persistWarning = "Credential store is unavailable; keeping session-only authentication."
		default:
			message := cloudflareLoginErrorMessage(ctx, err)
			if message == "" {
				message = err.Error()
			}
			fmt.Fprintln(errout, message)
			return 1
		}
	}

	missing := cfoauth.MissingScopes(info.Scopes, scopes)
	expiresAt := info.ExpiresAt.UTC()
	granted := cfoauth.KnownScopes(info.Scopes)
	res := cloudflareLoginResult{
		State:      info.State,
		Storage:    info.Storage,
		Persistent: info.Persistent,
		Granted:    granted,
		Missing:    missing,
		ExpiresAt:  &expiresAt,
	}
	// The login is already saved; discovery failure cannot change its outcome.
	rt, discoveryErr := cloudflareRuntimeProvider()
	if discoveryErr == nil {
		grant, accessErr := mgr.Access(loginCtx)
		discoveryErr = accessErr
		if discoveryErr == nil {
			accounts, listErr := cloudflareAPIClient(rt, grant.AccessToken).Accounts(loginCtx)
			discoveryErr = listErr
			if discoveryErr == nil {
				count := len(accounts)
				res.AccountCount = &count
			}
		}
	}
	if discoveryErr != nil {
		fmt.Fprintln(errout, "Cloudflare account discovery is unavailable; your login remains authenticated.")
	}
	if opts.asJSON {
		if persistWarning != "" {
			fmt.Fprintln(errout, persistWarning)
		}
		b, err := json.MarshalIndent(res, "", "  ")
		if err != nil {
			fmt.Fprintln(errout, err)
			return 1
		}
		fmt.Fprintln(out, string(b))
		return 0
	}

	fmt.Fprintln(out, "Authenticated with Cloudflare.")
	if res.AccountCount != nil {
		fmt.Fprintf(out, "%d accessible accounts.\n", *res.AccountCount)
	}
	if info.Persistent {
		fmt.Fprintf(out, "Session saved in %s.\n", info.Storage)
	} else if persistWarning != "" {
		fmt.Fprintln(errout, persistWarning)
		fmt.Fprintln(out, "Session-only authentication: session was not saved to a credential store.")
	} else {
		fmt.Fprintln(out, "Session-only authentication: credential storage is disabled, so the session was not saved.")
	}
	fmt.Fprintf(out, "Granted       %s\n", formatCloudflareScopes(res.Granted))
	if len(res.Missing) > 0 {
		fmt.Fprintf(out, "Missing       %s\n", formatCloudflareScopes(res.Missing))
	}
	return 0
}

// flagSetHasDashDash detects a bare "--" token in flag position while respecting value flags.
func flagSetHasDashDash(fs *flag.FlagSet, args []string) bool {
	for i := 0; i < len(args); i++ {
		arg := args[i]
		if arg == "--" {
			return true
		}
		if arg == "-" || !strings.HasPrefix(arg, "-") {
			return false
		}
		if takesNextWord(fs, arg) && i+1 < len(args) {
			i++
		}
	}
	return false
}

func isCloudflareTTY(stream any) bool {
	f, ok := stream.(*os.File)
	return ok && f != nil && term.IsTerminal(f.Fd())
}

func isCIEnv() bool {
	v := strings.TrimSpace(os.Getenv("CI"))
	return v != "" && v != "0" && !strings.EqualFold(v, "false")
}

func formatCloudflareScopes(scopes []string) string {
	labels := make([]string, 0, len(scopes))
	for _, s := range scopes {
		switch s {
		case cfoauth.ScopeAccountSettingsRead:
			labels = append(labels, "Account discovery")
		case cfoauth.ScopeZoneRead:
			labels = append(labels, "zone discovery")
		case cfoauth.ScopeAccountAPITokensWrite:
			labels = append(labels, "token provisioning")
		case cfoauth.ScopeArgoTunnelWrite:
			labels = append(labels, "Cloudflare Tunnel")
		case cfoauth.ScopeDNSWrite:
			labels = append(labels, "DNS")
		case cfoauth.ScopeAccessWrite:
			labels = append(labels, "Access apps and policies")
		case cfoauth.ScopeAccessAcctWrite:
			labels = append(labels, "Access organizations and groups")
		case cfoauth.ScopeOfflineAccess:
			labels = append(labels, "offline access")
		}
	}
	return strings.Join(labels, ", ")
}

func validateCloudflareStartURL(raw string) error {
	u, err := url.Parse(raw)
	if err != nil || u.Scheme != "http" || u.Hostname() != "127.0.0.1" || u.User != nil || u.RawQuery != "" || u.ForceQuery || u.Fragment != "" || u.Opaque != "" || u.RawPath != "" {
		return errors.New("invalid Cloudflare login start URL")
	}
	port, err := strconv.Atoi(u.Port())
	if err != nil || port < 1 || port > 65535 {
		return errors.New("invalid Cloudflare login start URL")
	}
	nonce, ok := strings.CutPrefix(u.Path, "/oauth/start/")
	if !ok || len(nonce) < 32 || len(nonce) > 128 {
		return errors.New("invalid Cloudflare login start URL")
	}
	for i := 0; i < len(nonce); i++ {
		if !isBase64URLByte(nonce[i]) {
			return errors.New("invalid Cloudflare login start URL")
		}
	}
	return nil
}

func isBase64URLByte(ch byte) bool {
	return (ch >= 'a' && ch <= 'z') || (ch >= 'A' && ch <= 'Z') || (ch >= '0' && ch <= '9') || ch == '-' || ch == '_'
}

func sanitizedBrowserEnv(env []string, allow []string) []string {
	out := make([]string, 0, len(allow))
	for _, entry := range env {
		key, _, ok := strings.Cut(entry, "=")
		if !ok {
			continue
		}
		allowed := slices.Contains(allow, key) || (strings.HasPrefix(key, "LC_") && slices.Contains(allow, "LC_*"))
		if allowed {
			out = append(out, entry)
		}
	}
	return out
}
