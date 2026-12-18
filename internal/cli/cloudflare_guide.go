package cli

import (
	"context"
	"errors"
	"fmt"
	"io"
	"os"
	"slices"
	"strings"

	"kedgr/internal/agentclient"
	"kedgr/internal/cfoauth"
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

// The capture keeps the nameless guide on its selected configuration and source snapshot.
type cloudflareGuideContextKey struct{}
type cloudflareGuideContext struct {
	loaded   *manifest.Loaded
	location agentclient.ChoiceValue
}

var cloudflareGuideReadChoice = readTerminalConfirmation

func cloudflareGuideInteractive(out io.Writer) bool {
	return !isCIEnv() && cloudflareIsTTY(os.Stdin) && cloudflareIsTTY(out)
}

func chooseCloudflareCredential(ctx context.Context, in cloudflareGuideInput) (cloudflareChoice, error) {
	if !cloudflareGuideInteractive(in.Out) {
		return cloudflareLater, errors.New("choosing a Cloudflare credential requires terminal input and output")
	}
	fmt.Fprintln(in.Errout, "Cloudflare\nThis environment uses managed Cloudflare ingress.\n\n  1. Sign in with Cloudflare\n  2. Enter an existing API token\n  3. Configure later")
	for {
		answer, err := cloudflareGuideReadChoice(ctx, os.Stdin, in.Errout, "Choose [1-3]: ")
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
	if !cloudflareGuideInteractive(in.Out) {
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
	target, err := checkCloudflareConnectionTarget(ctx, commandSelection{location: capture.location}, in.Target, in.Loaded, nil, cf.APITokenSecret, "")
	if err != nil {
		return guideFailed, err
	}
	if target.status.Mode != "missing" || target.status.Current != nil || target.status.Previous != nil {
		return guideFailed, errors.New("a Cloudflare credential is already stored; use kedgr cloudflare connect to review it")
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
		if plan.sessionErr != nil && !errors.Is(plan.sessionErr, cfoauth.ErrNotSignedIn) && !errors.Is(plan.sessionErr, cfoauth.ErrInvalidGrant) {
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
				return guideFailed, errors.New(cloudflareIncompleteSessionMessage(loginErr))
			}
		}
		if info.State == cfoauth.StateSessionOnly {
			fmt.Fprintln(in.Errout, "Cloudflare login is session-only; it will be used for this connection and discarded when this command exits.")
		}
		plan, err = planCloudflareConnection(ctx, target, cloudflareFlags{session: mgr})
		if err != nil {
			return guideFailed, err
		}
	}
	flags.dryRun = false
	if plan.Action != "create" {
		return guideFailed, errors.New("the Cloudflare credential state changed; use kedgr cloudflare connect to review it")
	}
	outcome, err := connectCloudflare(ctx, target, plan, flags, in.Out, in.Errout)
	writeCloudflareConnectOutcomeText(in.Out, plan, outcome)
	if outcome.State == "held" {
		return guideHeld, err
	}
	if err != nil || !outcome.Confirmed {
		return guideFailed, err
	}
	return guideDone, nil
}
