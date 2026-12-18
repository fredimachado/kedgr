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
	// Interim development public client ID until A5 wires release-stamped build identity.
	cloudflareDevClientID = "4d57d89324b4ae9ba33877926986badf"

	cloudflareLoginSyntax = "kedgr cloudflare login [--permissions discovery|tunnel|dns] [--no-browser] [--json]"
	cloudflareUsage       = "usage: " + cloudflareLoginSyntax
)

type cloudflareFlags struct {
	permissions, accountID    string
	noBrowser, revoke, asJSON bool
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
	"login": runCloudflareLogin,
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
	}
	return fset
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
	if fset.Parse(args) != nil {
		return 2
	}
	if fset.NArg() != 0 {
		fmt.Fprintln(errout, usageLine)
		return 2
	}
	scopes, err := cfoauth.ProfileScopes(opts.permissions)
	if err != nil {
		fmt.Fprintln(errout, err)
		fmt.Fprintln(errout, usageLine)
		return 2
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

	rt, err := cloudflareRuntimeProvider()
	if err != nil {
		fmt.Fprintln(errout, err)
		return 1
	}
	client, err := cfoauth.New(cloudflareClientID(rt), cfoauth.Endpoints{
		AuthorizeURL: rt.AuthorizeURL,
		TokenURL:     rt.TokenURL,
		RevokeURL:    rt.RevokeURL,
		CallbackURL:  rt.CallbackURL,
	})
	if err != nil {
		fmt.Fprintln(errout, err)
		return 1
	}

	ctx, stop := cloudflareCommandContext()
	defer finishInterrupt(ctx, stop, &code)
	loginCtx, cancel := context.WithTimeout(ctx, cloudflareLoginTimeout)
	defer cancel()

	grant, err := client.Authorize(loginCtx, cfoauth.Authorization{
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
	if err != nil {
		if isInterrupt(ctx) {
			fmt.Fprintln(errout, "interrupted")
			return 130
		}
		if errors.Is(err, context.DeadlineExceeded) {
			fmt.Fprintln(errout, "Cloudflare login timed out")
			return 1
		}
		if errors.Is(err, cfoauth.ErrAccessDenied) {
			fmt.Fprintln(errout, "Cloudflare authorization was denied")
			return 1
		}
		if errors.Is(err, cfoauth.ErrCallbackPortUnavailable) {
			fmt.Fprintln(errout, "Cloudflare login callback port is already in use")
			return 1
		}
		fmt.Fprintln(errout, err)
		return 1
	}

	missing := cfoauth.MissingScopes(grant.Scopes, scopes)
	expiresAt := grant.ExpiresAt.UTC()
	granted := slices.Clone(grant.Scopes)
	if granted == nil {
		granted = []string{}
	}
	res := cloudflareLoginResult{
		State:      "session_only",
		Storage:    "session only",
		Persistent: false,
		Granted:    granted,
		Missing:    missing,
		ExpiresAt:  &expiresAt,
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

	fmt.Fprintln(out, "Authenticated with Cloudflare.")
	fmt.Fprintln(out, "Session-only authentication: session was not saved to a credential store.")
	fmt.Fprintf(out, "Granted       %s\n", formatCloudflareScopes(res.Granted))
	if len(res.Missing) > 0 {
		fmt.Fprintf(out, "Missing       %s\n", formatCloudflareScopes(res.Missing))
	}
	return 0
}

func cloudflareClientID(rt cloudflareRuntime) string {
	if rt.ClientID != "" {
		return rt.ClientID
	}
	return cloudflareDevClientID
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
		name, _, inline := strings.Cut(strings.TrimPrefix(strings.TrimPrefix(arg, "-"), "-"), "=")
		if f := fs.Lookup(name); f != nil && !inline && flagTakesValue(f) && i+1 < len(args) {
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
		default:
			labels = append(labels, s)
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
		ch := nonce[i]
		if !((ch >= 'a' && ch <= 'z') || (ch >= 'A' && ch <= 'Z') || (ch >= '0' && ch <= '9') || ch == '-' || ch == '_') {
			return errors.New("invalid Cloudflare login start URL")
		}
	}
	return nil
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
