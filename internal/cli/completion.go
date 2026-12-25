package cli

import (
	"fmt"
	"io"
	"maps"
	"slices"
	"strings"
	"unicode"
)

// completionForm is one command form: what completion offers after it.
type completionForm struct {
	words []string        // literal words; a capitalised one (APP, NAME, FILE) stands for any argument
	flags map[string]bool // spelling as typed -> takes a value
}

func isFormArgument(word string) bool { return unicode.IsUpper([]rune(word)[0]) }

func allFormArguments(words []string) bool {
	return !slices.ContainsFunc(words, func(word string) bool { return !isFormArgument(word) })
}

// matches reports whether the positional words typed so far can be the start of the form.
func (f completionForm) matches(positional []string) bool {
	if len(positional) > len(f.words) {
		return false
	}
	for i, word := range positional {
		if f.words[i] != word && !isFormArgument(f.words[i]) {
			return false
		}
	}
	return true
}

// completionCandidates are the words that can stand where partial is typed, after the finished words that follow kedgr. It
// returns only words of the forms and of this file, never a typed one.
func completionCandidates(forms []completionForm, partial string, words []string) []string {
	var positional []string
	used := make(map[string]bool)
	value := false
	for _, word := range words {
		switch {
		case value:
			value = false
		case word == "--":
			return nil
		case strings.HasPrefix(word, "-"):
			used[completionFlag(word)] = true
			// --diff is a switch of deploy and takes a value elsewhere, so only the forms of this command say.
			value = slices.ContainsFunc(forms, func(f completionForm) bool { return f.matches(positional) && f.flags[word] })
		default:
			positional = append(positional, word)
		}
	}
	if value {
		return nil
	}
	var candidates []string
	switch {
	case strings.HasPrefix(partial, "-"):
		for _, form := range forms {
			// A flag may stand before the arguments, not before a subcommand.
			if !form.matches(positional) || !allFormArguments(form.words[len(positional):]) {
				continue
			}
			// Every command takes the help flags, so no form lists them.
			for _, flag := range append(slices.Collect(maps.Keys(form.flags)), "--help", "-h") {
				if !used[completionFlag(flag)] || flagRepeats(positional, flag) {
					candidates = append(candidates, flag)
				}
			}
		}
	case len(positional) > 0 && positional[0] == "help":
		candidates = helpCandidates(forms, positional[1:])
	case len(positional) == 1 && positional[0] == "completion":
		candidates = slices.Collect(maps.Keys(completionScripts))
	default:
		candidates = nextWords(forms, positional)
	}
	candidates = slices.DeleteFunc(candidates, func(c string) bool { return !strings.HasPrefix(c, partial) })
	slices.Sort(candidates)
	return slices.Compact(candidates)
}

// nextWords are the literal words that follow the positional words in a form.
func nextWords(forms []completionForm, positional []string) []string {
	var words []string
	for _, form := range forms {
		if n := len(positional); len(form.words) > n && form.matches(positional) && !isFormArgument(form.words[n]) {
			words = append(words, form.words[n])
		}
	}
	return words
}

// helpCandidates are what kedgr help takes after the words given to it.
func helpCandidates(forms []completionForm, given []string) []string {
	switch len(given) {
	case 0:
		return slices.Clone(publicCommands)
	case 1:
		return slices.DeleteFunc(nextWords(forms, given), func(sub string) bool { return !hasHelpSubcommand(given[0], sub) })
	}
	return nil
}

// completionFlag is one name for the spellings of a flag.
func completionFlag(flag string) string {
	switch flag {
	case "-f":
		return "--follow"
	case "-h":
		return "--help"
	}
	return canonicalFlag(flag)
}

// flagRepeats reports whether the command reads every one of several flag.
func flagRepeats(positional []string, flag string) bool {
	command := strings.Join(positional, " ")
	return command == "deploy" && flag == "--version" || command == "setup" && flag == "--binary"
}

// runComplete answers the scripts of kedgr completion, one candidate per line. The word being typed follows a colon, so it
// is never an empty argument, which Windows PowerShell 5.1 would drop. It reads nothing and reports nothing: it runs on Tab.
func runComplete(args []string, out io.Writer) int {
	if len(args) == 0 {
		return 0
	}
	partial, ok := strings.CutPrefix(args[0], ":")
	if !ok {
		return 0
	}
	for _, candidate := range completionCandidates(completionForms, partial, args[1:]) {
		fmt.Fprintln(out, candidate)
	}
	return 0
}

const completionUsage = "usage: kedgr completion SHELL"

// runCompletion prints the script that completes kedgr in a shell. It is local, like docs, and needs nothing.
func runCompletion(args []string, out, errout io.Writer) int {
	if code, ok := manualHelp(args, out, errout, "completion", " SHELL", nil, nil); ok {
		if code == 0 {
			fmt.Fprintln(out, "SHELL is bash, zsh, fish or powershell.")
		}
		return code
	}
	for _, arg := range args {
		if strings.HasPrefix(arg, "-") {
			return refuseUsage(errout, "unknown flag "+shownFlagName(arg), completionUsage, false)
		}
	}
	if len(args) != 1 || completionScripts[args[0]] == "" {
		return refuseUsage(errout, "completion takes one shell: bash, zsh, fish or powershell", completionUsage, false)
	}
	if _, err := io.WriteString(out, completionScripts[args[0]]); err != nil {
		fmt.Fprintln(errout, "cannot write the completion script")
		return 1
	}
	return 0
}
