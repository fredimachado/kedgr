package cli

import (
	"errors"
	"flag"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strings"

	"kedgr/internal/fsretry"
	"kedgr/internal/version"
	kedgrskill "kedgr/skills/kedgr"
)

const (
	skillUsage        = "usage: kedgr skill <print|install> [flags]"
	skillPrintUsage   = "usage: kedgr skill print"
	skillInstallUsage = "usage: kedgr skill install [--dir DIR | --user]"
	skillFrontmatter  = "\n---\n"
	skillStampPrefix  = "<!-- kedgr skill, written by kedgr "
	skillStampSuffix  = "; kedgr skill install replaces this file -->"
)

func runSkill(args []string, out, errout io.Writer) int {
	if len(args) == 1 && isHelpFlag(args[0]) {
		fmt.Fprintln(out, skillUsage)
		fmt.Fprintln(out, skillPrintUsage)
		fmt.Fprintln(out, skillInstallUsage)
		printHelpFlags(out, "skill", nil, nil)
		return 0
	}
	if len(args) != 0 {
		switch args[0] {
		case "print":
			return runSkillPrint(args[1:], out, errout)
		case "install":
			return runSkillInstall(args[1:], out, errout)
		}
	}
	fmt.Fprintln(errout, skillUsage)
	return 2
}

func stampedSkill() string {
	// A Windows checkout may have CRLF even though the source in Git uses LF.
	text := strings.ReplaceAll(kedgrskill.Text, "\r\n", "\n")
	return strings.Replace(text, skillFrontmatter, skillFrontmatter+skillStampPrefix+version.String()+skillStampSuffix+"\n", 1)
}

func runSkillPrint(args []string, out, errout io.Writer) int {
	if len(args) == 1 && isHelpFlag(args[0]) {
		printCommandHelp(out, "skill print", "skill print", nil, nil)
		return 0
	}
	if len(args) != 0 {
		fmt.Fprintln(errout, skillPrintUsage)
		return 2
	}
	if _, err := io.WriteString(out, stampedSkill()); err != nil {
		fmt.Fprintln(errout, err)
		return 1
	}
	return 0
}

func runSkillInstall(args []string, out, errout io.Writer) int {
	dir := filepath.Join(".agents", "skills")
	dirGiven := false
	fs := flag.NewFlagSet("skill install", flag.ContinueOnError)
	fs.SetOutput(errout)
	fs.Usage = func() { fmt.Fprintln(errout, skillInstallUsage) }
	fs.Func("dir", "", func(value string) error {
		dir, dirGiven = value, true
		return nil
	})
	user := fs.Bool("user", false, "")
	helpArgs := flagSetHelpArgs(fs, args)
	parse := parseFlagSet
	if helpArgs != nil {
		args, parse = helpArgs, (*flag.FlagSet).Parse // Help wins, as in flagSetHelp.
	}
	if err := parse(fs, args); err != nil {
		return 2
	}
	if fs.NArg() != 0 || (*user && dirGiven) || dir == "" {
		fs.Usage()
		return 2
	}
	if helpArgs != nil {
		printFlagSetHelp(fs, out, skillInstallUsage)
		return 0
	}
	if *user {
		home, err := KeyHome()
		if err != nil || !filepath.IsAbs(home) {
			fmt.Fprintln(errout, "cannot find the user's home folder")
			return 1
		}
		dir = filepath.Join(home, dir)
	}

	path := filepath.Join(dir, "kedgr", "SKILL.md")
	existing, err := os.ReadFile(path)
	switch {
	case err == nil:
		if !hasSkillStamp(string(existing)) {
			fmt.Fprintf(errout, "refusing to replace %s because it was not written by kedgr skill install\n", path)
			return 1
		}
	case !errors.Is(err, os.ErrNotExist):
		fmt.Fprintln(errout, err)
		return 1
	}
	if err := writeSkill(path, stampedSkill()); err != nil {
		fmt.Fprintln(errout, err)
		return 1
	}
	fmt.Fprintf(out, "Installed Kedgr skill at %s\n", path)
	fmt.Fprintln(out, "For Claude Code, use --dir .claude/skills.")
	return 0
}

func hasSkillStamp(text string) bool {
	frontmatter, body, found := strings.Cut(strings.ReplaceAll(text, "\r\n", "\n"), skillFrontmatter)
	line, _, _ := strings.Cut(body, "\n")
	return found && strings.HasPrefix(frontmatter, "---\n") &&
		strings.HasPrefix(line, skillStampPrefix) && strings.HasSuffix(line, skillStampSuffix) &&
		len(line) > len(skillStampPrefix)+len(skillStampSuffix)
}

func writeSkill(path, text string) error {
	dir := filepath.Dir(path)
	if err := os.MkdirAll(dir, 0755); err != nil {
		return err
	}
	tmp, err := os.CreateTemp(dir, ".SKILL.md.*")
	if err != nil {
		return err
	}
	name := tmp.Name()
	defer func() {
		_ = os.Remove(name) //nolint:errcheck // The write or rename decides the result; remove any temporary file left behind.
	}()
	_, writeErr := tmp.WriteString(text)
	chmodErr := tmp.Chmod(0644)
	closeErr := tmp.Close()
	if err := errors.Join(writeErr, chmodErr, closeErr); err != nil {
		return err
	}
	return fsretry.Rename(name, path)
}
