package cli

import (
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strings"

	"kedgr/internal/keycopy"
	"kedgr/internal/state"
)

const (
	keySaveSubcommand = "save"
	keySaveUsage      = "usage: kedgr key save FILE [--json]"
)

// localKeyCommand returns the `key` subcommand that works on a file of this machine, or nil. Such a command needs no agent,
// takes no -e, and no alias may stand for it, because a line from a manifest may not read or write the person's files.
func localKeyCommand(sub string) func([]string, io.Writer, io.Writer) int {
	switch sub {
	case keyIDSubcommand:
		return runKeyID
	case keySaveSubcommand:
		return runKeySave
	default:
		return nil
	}
}

// runKeySave keeps FILE, a downloaded key copy, in this machine's key folder, as setup keeps the copy it makes. The name of
// FILE says which environment and key it is.
func runKeySave(args []string, out, errout io.Writer) int {
	if code, ok := manualHelp(args, out, errout, "key save", " FILE [--json]", []string{"--json"}, nil); ok {
		return code
	}
	var files []string
	jsonOutput := false
	for _, arg := range args {
		switch {
		case arg == "--json":
			jsonOutput = true
		case strings.HasPrefix(arg, "-"):
			return refuseUsage(errout, fmt.Sprintf("%s is not a flag of key save", shownFlagName(arg)), keySaveUsage, false)
		default:
			files = append(files, arg)
		}
	}
	if len(files) != 1 {
		return refuseUsage(errout, "key save takes one FILE", keySaveUsage, false)
	}
	saved, created, err := saveKeyCopy(files[0])
	if err != nil {
		// A refusal stays on stderr with --json too.
		fmt.Fprintln(errout, terminalSafe(err.Error()))
		return 1
	}
	if jsonOutput {
		status := "already_saved"
		if created {
			status = "saved"
		}
		b, err := json.MarshalIndent(struct {
			Status string `json:"status"`
			Path   string `json:"path"`
		}{status, saved}, "", "  ")
		if err != nil {
			fmt.Fprintln(errout, err)
			return 1
		}
		fmt.Fprintln(out, string(b))
		return 0
	}
	if !created {
		fmt.Fprintln(out, "already saved "+terminalSafe(saved))
		return 0
	}
	fmt.Fprintf(out, "saved %s\n%s is still there and can be deleted\n", terminalSafe(saved), terminalSafe(files[0]))
	return 0
}

// saveKeyCopy checks that file holds the key its name says and hands it to keycopy. Its errors never quote the content.
func saveKeyCopy(file string) (path string, created bool, err error) {
	id, keyID, ok := keycopy.ParseFileName(filepath.Base(file))
	if !ok {
		return "", false, fmt.Errorf("%s is not named kedgr.<project>.<environment>.<key ID>.key", file)
	}
	key, err := readDownloadedKey(file)
	if err != nil {
		return "", false, errors.New(keyFileRefusal(file, err))
	}
	defer clear(key)
	holds, err := state.KeyIDOfBytes(key)
	if err != nil {
		return "", false, err
	}
	if holds != keyID {
		return "", false, fmt.Errorf("%s holds key %s, not key %s of its name", file, holds, keyID)
	}
	home, err := KeyHome()
	if err != nil || !filepath.IsAbs(home) {
		return "", false, errors.New("cannot save the key: this machine has no home folder")
	}
	return keycopy.Save(home, id, key)
}

// readDownloadedKey reads a 32-byte regular file. Unlike state.KeyIDOfFile it takes any owner and mode, because a browser
// saves a download open to others.
func readDownloadedKey(path string) ([]byte, error) {
	info, err := os.Lstat(path)
	if err != nil {
		return nil, err
	}
	if !info.Mode().IsRegular() {
		return nil, errors.New("key must be a regular file")
	}
	f, err := os.Open(path)
	if err != nil {
		return nil, err
	}
	defer f.Close()
	opened, err := f.Stat()
	if err != nil {
		return nil, err
	}
	if !os.SameFile(info, opened) {
		return nil, errors.New("key file changed while it was read")
	}
	b, err := io.ReadAll(io.LimitReader(f, 33))
	if err != nil {
		return nil, err
	}
	if len(b) != 32 {
		return nil, errors.New("key must contain exactly 32 bytes")
	}
	return b, nil
}
