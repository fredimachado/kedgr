package cli

import (
	"cmp"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"net/http"
	"slices"
	"strings"
	"time"

	"kedgr/internal/cfoauth"
	"kedgr/internal/cloudflare"
)

func cloudflareAPIClient(rt cloudflareRuntime, token string) *cloudflare.Client {
	return &cloudflare.Client{BaseURL: rt.APIBase, Token: token, HTTP: &http.Client{
		Timeout:       30 * time.Second,
		CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse },
	}}
}

type cloudflareDiscoveryAccount struct {
	ID   string `json:"id"`
	Name string `json:"name"`
}

type cloudflareDiscoveryZone struct {
	AccountID string `json:"account_id"`
	ID        string `json:"id"`
	Name      string `json:"name"`
	Status    string `json:"status"`
}

type cloudflareAccountsResult struct {
	Accounts []cloudflareDiscoveryAccount `json:"accounts"`
}
type cloudflareZonesResult struct {
	Accounts []cloudflareDiscoveryAccount `json:"accounts"`
	Zones    []cloudflareDiscoveryZone    `json:"zones"`
}

func runCloudflareAccounts(args []string, out, errout io.Writer) int {
	return runCloudflareDiscovery("accounts", args, out, errout)
}

func runCloudflareZones(args []string, out, errout io.Writer) int {
	return runCloudflareDiscovery("zones", args, out, errout)
}

func runCloudflareDiscovery(command string, args []string, out, errout io.Writer) (code int) {
	var opts cloudflareFlags
	fs := cloudflareFlagSet(command, &opts, errout)
	syntax := cloudflareAccountsSyntax
	if command == "zones" {
		syntax = cloudflareZonesSyntax
	}
	usageLine := "usage: " + syntax
	if flagSetHasDashDash(fs, args) {
		fmt.Fprintln(errout, usageLine)
		return 2
	}
	if helpCode, ok := flagSetHelp(fs, args, out, usageLine); ok {
		return helpCode
	}
	if parseFlagSet(fs, args) != nil {
		return 2
	}
	invalidAccount := false
	fs.Visit(func(f *flag.Flag) {
		if f.Name == "account-id" && !cloudflare.ValidResourceID(opts.accountID) {
			invalidAccount = true
		}
	})
	if fs.NArg() != 0 || invalidAccount {
		fmt.Fprintln(errout, usageLine)
		return 2
	}

	rt, err := cloudflareRuntimeProvider()
	if err != nil {
		fmt.Fprintln(errout, "Cloudflare discovery runtime is unavailable.")
		return 1
	}
	mgr, err := cloudflareSessionProvider()
	if err != nil {
		fmt.Fprintln(errout, "Cloudflare session is unavailable; run kedgr cloudflare login.")
		return 1
	}
	ctx, stop := cloudflareCommandContext()
	defer finishInterrupt(ctx, stop, &code)
	grant, err := mgr.Access(ctx)
	if err != nil {
		if isInterrupt(ctx) {
			fmt.Fprintln(errout, "interrupted")
			return 130
		}
		switch {
		case errors.Is(err, cfoauth.ErrNotSignedIn):
			fmt.Fprintln(errout, "Not signed in to Cloudflare; run kedgr cloudflare login.")
		case errors.Is(err, cfoauth.ErrInvalidGrant), errors.Is(err, cfoauth.ErrAuthorizationFailed), errors.Is(err, cfoauth.ErrMissingRequiredScope):
			fmt.Fprintln(errout, "Cloudflare authorization expired or was refused; run kedgr cloudflare login.")
		case errors.Is(err, cfoauth.ErrCorruptSession):
			fmt.Fprintln(errout, "Saved Cloudflare session is unreadable; run kedgr cloudflare logout before signing in again.")
		case errors.Is(err, cfoauth.ErrPersistenceFailed):
			fmt.Fprintln(errout, "Cloudflare renewed the session but could not save it; run kedgr cloudflare login.")
		default:
			fmt.Fprintln(errout, "Cloudflare session renewal is unavailable; try again later.")
		}
		return 1
	}
	c := cloudflareAPIClient(rt, grant.AccessToken)
	accounts, err := c.Accounts(ctx)
	if err != nil {
		fmt.Fprintln(errout, "Cloudflare account discovery is unavailable; try again later.")
		return 1
	}
	if opts.accountID != "" {
		index := slices.IndexFunc(accounts, func(a cloudflare.Account) bool { return a.ID == opts.accountID })
		if index < 0 {
			fmt.Fprintln(errout, "Cloudflare account is not accessible to this login.")
			return 1
		}
		accounts = accounts[index : index+1]
	}
	slices.SortFunc(accounts, func(a, b cloudflare.Account) int { return cmp.Compare(a.ID, b.ID) })
	accountRows := make([]cloudflareDiscoveryAccount, 0, len(accounts))
	for _, a := range accounts {
		accountRows = append(accountRows, cloudflareDiscoveryAccount{ID: a.ID, Name: a.Name})
	}
	zones := make([]cloudflareDiscoveryZone, 0)
	if command == "zones" {
		found, err := c.ZonesOfAccounts(ctx, accounts)
		if err != nil {
			fmt.Fprintln(errout, "Cloudflare zone discovery is unavailable; try again later.")
			return 1
		}
		for _, z := range found {
			zones = append(zones, cloudflareDiscoveryZone{AccountID: z.AccountID, ID: z.Zone.ID, Name: z.Zone.Name, Status: z.Zone.Status})
		}
	}
	slices.SortFunc(zones, func(a, b cloudflareDiscoveryZone) int {
		if n := cmp.Compare(a.AccountID, b.AccountID); n != 0 {
			return n
		}
		if n := cmp.Compare(a.Name, b.Name); n != 0 {
			return n
		}
		return cmp.Compare(a.ID, b.ID)
	})
	// Cloudflare could echo a session token in any string it returns, and a zone name is lower-cased before it gets
	// here. JSON keeps the rest of a value for a script to read; the text output below also filters control characters.
	hide := func(s string) string {
		return hideCloudflareSecrets(s, grant.AccessToken, grant.RefreshToken,
			strings.ToLower(grant.AccessToken), strings.ToLower(grant.RefreshToken))
	}
	for i := range accountRows {
		a := &accountRows[i]
		a.ID, a.Name = hide(a.ID), hide(a.Name)
	}
	for i := range zones {
		z := &zones[i]
		z.AccountID, z.ID, z.Name, z.Status = hide(z.AccountID), hide(z.ID), hide(z.Name), hide(z.Status)
	}
	if opts.asJSON {
		var result any = cloudflareAccountsResult{Accounts: accountRows}
		if command == "zones" {
			result = cloudflareZonesResult{Accounts: accountRows, Zones: zones}
		}
		b, err := json.MarshalIndent(result, "", "  ")
		if err != nil {
			fmt.Fprintln(errout, "Could not encode Cloudflare discovery results.")
			return 1
		}
		fmt.Fprintln(out, string(b))
		return 0
	}
	if len(accounts) == 0 {
		fmt.Fprintln(out, "No accessible Cloudflare accounts.")
	}
	for _, a := range accountRows {
		fmt.Fprintf(out, "Account  %s  %s\n", a.ID, terminalSafe(a.Name))
		if command == "zones" {
			count := 0
			for _, z := range zones {
				if z.AccountID == a.ID {
					fmt.Fprintf(out, "  Zone   %s  %s  %s\n", z.ID, terminalSafe(z.Name), terminalSafe(z.Status))
					count++
				}
			}
			if count == 0 {
				fmt.Fprintln(out, "  No accessible zones.")
			}
		}
	}
	return 0
}
