package cli

import (
	"errors"
	"flag"
	"fmt"
	"io"
	"os"
	"path/filepath"

	"kedgr/internal/agentclient"
	"kedgr/internal/manifest"
	"kedgr/internal/scope"
)

const contextLinkSyntax = "kedgr context link [--manifest-dir DIR] [--replace] [--config FILE]"
const contextUnlinkSyntax = "kedgr context unlink --project PROJECT [--config FILE]"

func runContextLink(args []string, out, errout io.Writer) int {
	var opts contextCLIFlags
	fset := contextFlagSet("link", &opts, errout)
	fset.Usage = func() { fmt.Fprintln(errout, "usage: "+contextLinkSyntax) }
	if code, ok := flagSetHelp(fset, args, out, "usage: "+contextLinkSyntax); ok {
		return code
	}
	if err := parseFlagSet(fset, args); err != nil {
		return 2
	}
	if fset.NArg() != 0 || opts.dir == "" {
		fset.Usage()
		return 2
	}
	var configGiven bool
	fset.Visit(func(f *flag.Flag) {
		if f.Name == "config" {
			configGiven = true
		}
	})
	if configGiven {
		if _, err := agentclient.ConfigLocation(opts.config, true); err != nil {
			return refuseUsage(errout, err.Error(), "usage: "+contextLinkSyntax, false)
		}
	}
	source, err := manifest.DiscoverLink(opts.dir)
	if err != nil {
		fmt.Fprintln(errout, terminalSafe(err.Error()))
		return 1
	}
	path, err := agentclient.ConfigPath(opts.config, configGiven)
	if err != nil {
		fmt.Fprintln(errout, terminalSafe(err.Error()))
		return 1
	}
	links, err := agentclient.ReadProjectLinks(path)
	if err != nil {
		fmt.Fprintln(errout, terminalSafe(err.Error()))
		return 1
	}
	if old, ok := links[source.Project]; ok {
		if sameLinkDirectory(old, source.Dir) {
			fmt.Fprintf(out, "%s is already linked to %s\n", source.Project, terminalSafe(old))
			return 0
		}
		if !opts.replace {
			fmt.Fprintf(errout, "%s is linked to %s; proposed directory: %s\nUse --replace to replace the project's linked directory.\n", source.Project, terminalSafe(old), terminalSafe(source.Dir))
			return 1
		}
	}
	links[source.Project] = source.Dir
	if err := agentclient.WriteProjectLinks(path, links); err != nil {
		fmt.Fprintln(errout, terminalSafe(err.Error()))
		return 1
	}
	fmt.Fprintf(out, "linked %s to %s\n", source.Project, terminalSafe(source.Dir))
	return 0
}

func runContextUnlink(args []string, out, errout io.Writer) int {
	var opts contextCLIFlags
	fset := contextFlagSet("unlink", &opts, errout)
	fset.Usage = func() { fmt.Fprintln(errout, "usage: "+contextUnlinkSyntax) }
	if code, ok := flagSetHelp(fset, args, out, "usage: "+contextUnlinkSyntax); ok {
		return code
	}
	if err := parseFlagSet(fset, args); err != nil {
		return 2
	}
	if fset.NArg() != 0 || !scope.ValidProject(opts.project) {
		fset.Usage()
		return 2
	}
	var configGiven bool
	fset.Visit(func(f *flag.Flag) {
		if f.Name == "config" {
			configGiven = true
		}
	})
	path, err := agentclient.ConfigPath(opts.config, configGiven)
	if err != nil {
		var usageErr agentclient.UsageError
		if errors.As(err, &usageErr) {
			return refuseUsage(errout, err.Error(), "usage: "+contextUnlinkSyntax, false)
		}
		fmt.Fprintln(errout, terminalSafe(err.Error()))
		return 1
	}
	links, err := agentclient.ReadProjectLinks(path)
	if err != nil {
		fmt.Fprintln(errout, terminalSafe(err.Error()))
		return 1
	}
	if _, ok := links[opts.project]; !ok {
		fmt.Fprintf(out, "%s is already unlinked\n", opts.project)
		return 0
	}
	delete(links, opts.project)
	if err := agentclient.WriteProjectLinks(path, links); err != nil {
		fmt.Fprintln(errout, terminalSafe(err.Error()))
		return 1
	}
	fmt.Fprintf(out, "unlinked %s\n", opts.project)
	return 0
}

func sameLinkDirectory(a, b string) bool {
	a, err := filepath.Abs(a)
	if err != nil {
		return false
	}
	b, err = filepath.Abs(b)
	if err != nil {
		return false
	}
	if a == b {
		return true
	}
	ai, ae := os.Stat(a)
	bi, be := os.Stat(b)
	return ae == nil && be == nil && ai.IsDir() && bi.IsDir() && os.SameFile(ai, bi)
}
