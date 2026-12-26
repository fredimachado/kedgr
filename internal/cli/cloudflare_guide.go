package cli

import (
	"context"
	"errors"
	"fmt"
	"io"
	"os"
	"slices"
	"strings"
	"unicode"

	"kedgr/internal/agentclient"
	"kedgr/internal/cfoauth"
	"kedgr/internal/cloudflare"
	"kedgr/internal/manifest"
)

type cloudflareChoice int

const (
	cloudflareSignIn cloudflareChoice = iota
	cloudflareManual
	cloudflareLater
)

type cloudflareGuideInput struct {
	Target      *agentclient.Target
	Loaded      *manifest.Loaded
	Dir, Env    string
	Out, Errout io.Writer
}

// The capture keeps the secret guide on its selected configuration and source snapshot.
type cloudflareGuideContextKey struct{}
type cloudflareGuideContext struct {
	loaded   *manifest.Loaded
	location agentclient.ChoiceValue
	outcome  *cloudflareOutcome
}

var cloudflareGuideReadChoice = readTerminalConfirmation

// guideNamedCloudflareCredential leaves ordinary named writes on secretValue's path.
func guideNamedCloudflareCredential(ctx context.Context, f commandFlags, target *agentclient.Target, stored func() ([]storedSecret, bool), out, errout io.Writer) (bool, int) {
	if f.json || f.dry || slices.Contains(f.given, "--registry") || !cloudflareGuideInteractive(out, errout) {
		return false, 0
	}
	loaded, err := manifest.LoadDetailed(f.dir, f.env)
	if err != nil {
		return false, 0
	}
	m := loaded.Manifest
	name := f.pos[1]
	if m.Project != target.Project || m.Ingress == nil || m.Ingress.Cloudflare == nil || m.Ingress.Cloudflare.APITokenSecret != name {
		return false, 0
	}
	for _, need := range unmetSecrets(m, nil) {
		if need.Name == name && (need.Kind != unmetMissing || need.Registry != "") {
			return false, 0
		}
	}
	held, ok := stored()
	if !ok {
		return true, 1
	}
	if findStoredSecret(held, name) != nil {
		return false, 0
	}
	in := cloudflareGuideInput{Target: target, Loaded: loaded, Dir: f.dir, Env: f.env, Out: out, Errout: errout}
	choice, err := chooseCloudflareCredential(ctx, in)
	if err != nil {
		fmt.Fprintln(errout, "Cloudflare credential choice was not completed")
		return true, 1
	}
	if choice == cloudflareManual {
		return false, 0
	}
	if choice == cloudflareLater {
		fmt.Fprintf(out, "skipped %s\n", name)
		return true, 1
	}
	location, err := agentclient.ConfigLocation(f.config, slices.Contains(f.given, "--config"))
	if err != nil {
		fmt.Fprintln(errout, "CLI configuration location is unavailable")
		return true, 1
	}
	ctx = context.WithValue(ctx, cloudflareGuideContextKey{}, cloudflareGuideContext{loaded: loaded, location: location})
	result, err := configureCloudflareCredential(ctx, in)
	if err != nil {
		fmt.Fprintln(errout, safeSecretText(err.Error(), target.Token))
	}
	if result == guideHeld {
		return true, exitHeld
	}
	if result != guideDone {
		return true, 1
	}
	return true, 0
}

// cloudflareCanAsk reports whether a person can answer a question written to out.
func cloudflareCanAsk(out io.Writer) bool {
	return !isCIEnv() && cloudflareIsTTY(os.Stdin) && cloudflareIsTTY(out)
}

// cloudflareGuideInteractive wants errout at a terminal too: the guide writes its menu and the link to open there.
func cloudflareGuideInteractive(out, errout io.Writer) bool {
	return cloudflareCanAsk(out) && cloudflareIsTTY(errout)
}

// cloudflareSelectors is what a printed kedgr cloudflare command needs to act on this target. It is never the value of
// --confirm or of a confirmation prompt, which stays PROJECT/ENV.
func cloudflareSelectors(target cloudflareTarget) string {
	return " --context " + target.agent.Project + "/" + target.agent.Env + givenConfig(target.selection.location)
}

// cloudflareProjectSelectors is cloudflareSelectors for the commands that have no --context, such as kedgr secret set.
func cloudflareProjectSelectors(target cloudflareTarget) string {
	return " --project " + target.agent.Project + " -e " + target.agent.Env + givenConfig(target.selection.location)
}

// cloudflareRetireStep is the next step for a previous credential tokenID that awaits retirement by command, which is
// rotate or disconnect. disconnect takes --mark-retired only with --resume, and rotate takes it either way.
func cloudflareRetireStep(command string, target cloudflareTarget, tokenID string) string {
	step := "run kedgr cloudflare " + command + cloudflareSelectors(target) + " --resume"
	if !cloudflare.ValidResourceID(tokenID) {
		return step
	}
	verb := "or"
	if command == "disconnect" {
		verb = "add"
	}
	return step + " (" + verb + " --mark-retired " + tokenID + " if already deleted)"
}

// givenConfig is what a printed command needs to select the configuration the operator gave with --config. The operator
// can paste the command into any shell, so a path that some shell would change is not printed.
func givenConfig(location agentclient.ChoiceValue) string {
	if location.From != "--config" {
		return ""
	}
	if !literalInDoubleQuotes(location.Value) {
		return ` --config "<the file you gave with --config>"`
	}
	return ` --config "` + location.Value + `"`
}

// literalInDoubleQuotes reports whether cmd.exe, PowerShell and a POSIX shell all read s in double quotes as s. A POSIX
// shell turns two backslashes into one, and lets one at the end escape the closing quote.
func literalInDoubleQuotes(s string) bool {
	return !strings.Contains(s, `\\`) && !strings.HasSuffix(s, `\`) && !strings.ContainsFunc(s, func(r rune) bool {
		return !unicode.IsLetter(r) && (r < '0' || r > '9') && !strings.ContainsRune(` _./~:-'(),+=@\`, r)
	})
}

func chooseCloudflareCredential(ctx context.Context, in cloudflareGuideInput) (cloudflareChoice, error) {
	if !cloudflareGuideInteractive(in.Out, in.Errout) {
		return cloudflareLater, errors.New("choosing a Cloudflare credential requires terminal input and output")
	}
	writeCloudflareCredentialMenu(in.Errout, styleFor(in.Errout, true))
	for {
		answer, err := cloudflareGuideReadChoice(ctx, os.Stdin, in.Errout, styleCloudflarePrompt(styleFor(in.Errout, true), "Choose [1-3]: "))
		if err != nil {
			return cloudflareLater, err
		}
		switch strings.TrimSpace(answer) {
		case "1":
			return cloudflareSignIn, nil
		case "2":
			return cloudflareManual, nil
		case "3", "":
			return cloudflareLater, nil
		default:
			fmt.Fprintln(in.Errout, "Choose 1, 2 or 3.")
		}
	}
}

func configureCloudflareCredential(ctx context.Context, in cloudflareGuideInput) (guideResult, error) {
	if !cloudflareGuideInteractive(in.Out, in.Errout) {
		return guideFailed, errors.New("signing in with Cloudflare requires terminal input and output")
	}
	if in.Target == nil || in.Loaded == nil || in.Loaded.Manifest == nil || in.Loaded.Manifest.Project != in.Target.Project || in.Env != in.Target.Env || in.Loaded.Manifest.Ingress == nil || in.Loaded.Manifest.Ingress.Cloudflare == nil {
		return guideFailed, errors.New("selected Cloudflare target does not match its manifest")
	}
	capture, ok := ctx.Value(cloudflareGuideContextKey{}).(cloudflareGuideContext)
	if !ok {
		return guideFailed, errors.New("selected Cloudflare guide configuration is unavailable")
	}
	m := in.Loaded.Manifest
	cf := m.Ingress.Cloudflare
	target, err := checkCloudflareConnectionTarget(ctx, commandSelection{location: capture.location}, in.Target, in.Loaded, cf.APITokenSecret, "")
	if err != nil {
		return guideFailed, err
	}
	if target.status.Mode != "missing" || target.status.Current != nil || target.status.Previous != nil {
		return guideFailed, fmt.Errorf("a Cloudflare credential is already stored; use kedgr cloudflare connect%s to review it", cloudflareSelectors(target))
	}
	mgr, err := cloudflareSessionProvider()
	if err != nil {
		return guideFailed, errors.New(cloudflareIncompleteSessionMessage(err))
	}
	flags := cloudflareFlags{session: mgr, dryRun: true}
	plan, err := planCloudflareConnection(ctx, target, flags)
	if err != nil {
		return guideFailed, err
	}
	if plan.incomplete {
		if plan.additionalConsent || (plan.sessionErr == nil && len(plan.missingScopes) > 0) {
			plan, _, err = authorizeAndResolveCloudflarePlan(ctx, target, plan, cloudflareFlags{session: mgr}, in.Out, in.Errout)
			if err != nil {
				return guideFailed, err
			}
		} else {
			canLogin := errors.Is(plan.sessionErr, cfoauth.ErrNotSignedIn) || errors.Is(plan.sessionErr, cfoauth.ErrInvalidGrant) || errors.Is(plan.sessionErr, cfoauth.ErrStoreUnavailable)
			if errors.Is(plan.sessionErr, cfoauth.ErrPersistenceFailed) || !canLogin {
				return guideFailed, errors.New(plan.incompleteReason)
			}
			scopes := append(slices.Clone(plan.sessionScopes), plan.missingScopes...)
			scopes = append(scopes, "offline_access")
			slices.Sort(scopes)
			scopes = slices.Compact(scopes)
			fmt.Fprintf(in.Out, "Requested permissions: %s\n", formatCloudflareScopes(scopes))
			loginCtx, cancel := context.WithTimeout(ctx, cloudflareLoginTimeout)
			defer cancel()
			info, loginErr := mgr.Login(loginCtx, cfoauth.Authorization{Scopes: scopes, Start: func(link string) error {
				fmt.Fprintln(in.Out, "Opening your browser to authorize Kedgr.")
				if err := cloudflareBrowserOpener(loginCtx, link); err != nil {
					fmt.Fprintf(in.Errout, "Could not open your browser automatically. Open this link to continue:\n%s\n", link)
				}
				return nil
			}})
			if loginErr != nil {
				if info.State != cfoauth.StateSessionOnly || (!errors.Is(loginErr, cfoauth.ErrStoreUnavailable) && !errors.Is(loginErr, cfoauth.ErrSessionTooLarge)) {
					message := cloudflareLoginErrorMessage(ctx, loginErr)
					if message == "" {
						message = "Cloudflare login failed; try again or run kedgr cloudflare login."
					}
					return guideFailed, errors.New(message)
				}
			}
			if info.State == cfoauth.StateSessionOnly {
				fmt.Fprintln(in.Errout, "Cloudflare login is session-only; it will be used for this connection and discarded when this command exits.")
			}
			plan, err = planCloudflareConnection(ctx, target, cloudflareFlags{session: mgr})
			if err != nil {
				return guideFailed, err
			}
			if plan.incomplete {
				return guideFailed, errors.New(plan.incompleteReason)
			}
		}
	}
	flags.dryRun = false
	if plan.Action != "create" {
		return guideFailed, fmt.Errorf("the Cloudflare credential state changed; use kedgr cloudflare connect%s to review it", cloudflareSelectors(target))
	}
	outcome, err := connectCloudflare(ctx, target, plan, flags, in.Out, in.Errout)
	if capture.outcome != nil {
		*capture.outcome = outcome
	}
	writeCloudflareConnectOutcomeText(in.Out, plan, outcome)
	if outcome.State == "held" {
		return guideHeld, err
	}
	if err != nil || !outcome.Confirmed {
		return guideFailed, err
	}
	return guideDone, nil
}

func writeCloudflareCredentialMenu(out io.Writer, s cliStyle) {
	fmt.Fprintf(out, "%s\nThis environment uses managed Cloudflare ingress.\n\n  %s Sign in with Cloudflare\n  %s Enter an existing API token\n  %s Configure later\n", s.paint(toneBold, "Cloudflare"), s.paint(toneInfo, "1."), s.paint(toneInfo, "2."), s.paint(toneInfo, "3."))
}

func styleCloudflarePrompt(s cliStyle, prompt string) string {
	safe := terminalSafe(prompt)
	for _, hint := range []string{"[y/N]", "[1-3]"} {
		safe = strings.ReplaceAll(safe, hint, s.paint(toneInfo, hint))
	}
	return safe
}
