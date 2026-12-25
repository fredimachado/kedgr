package cli

import (
	"errors"
	"fmt"
	"io"
	"io/fs"
	"strings"
	"syscall"

	"kedgr/internal/state"
)

const (
	keyIDSubcommand = "id"
	keyIDUsage      = "usage: kedgr key id FILE"
)

// runKeyID prints the ID of the key FILE holds. It is local: it reads that one file and needs no agent, manifest,
// configuration or credential store, so it takes no -e and no --context.
func runKeyID(args []string, out, errout io.Writer) int {
	if code, ok := manualHelp(args, out, errout, "key id", " FILE", nil, nil); ok {
		return code
	}
	for _, arg := range args {
		if strings.HasPrefix(arg, "-") {
			return refuseUsage(errout, fmt.Sprintf("%s is not a flag of key id", shownFlagName(arg)), keyIDUsage, false)
		}
	}
	if len(args) != 1 {
		return refuseUsage(errout, "key id takes one FILE", keyIDUsage, false)
	}
	id, err := state.KeyIDOfFile(args[0])
	if err != nil {
		fmt.Fprintln(errout, keyFileRefusal(args[0], err))
		return 1
	}
	if _, err := fmt.Fprintln(out, id); err != nil {
		fmt.Fprintln(errout, "cannot write the key ID")
		return 1
	}
	return 0
}

// keyFileRefusal says why the file at path gave no key ID: it is missing, cannot be read, or is not a usable key file.
// The errors of state.KeyIDOfFile describe the file and never quote what is in it.
func keyFileRefusal(path string, err error) string {
	path = terminalSafe(path)
	var errno syscall.Errno
	switch {
	case errors.Is(err, fs.ErrNotExist):
		return "key file " + path + " does not exist"
	case errors.As(err, &errno):
		return "cannot read key file " + path + ": " + errno.Error()
	default:
		return path + " is not a usable key file: " + err.Error()
	}
}
