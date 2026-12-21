package testtime

import (
	"bytes"
	"cmp"
	"errors"
	"flag"
	"fmt"
	"go/token"
	"io"
	"io/fs"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"unicode/utf8"

	"kedgr/internal/fsretry"
)

type waitInventory map[waitKey][]int // physical lines for diagnostics

type waitDelta struct {
	added []waitSite
	stale []waitKey
}

var updateWaits = flag.Bool("update", false, "remove obsolete real-time waits")

var waitExemptions = map[waitKey]string{
	{
		path:  "internal/cli/command_signal_unix_test.go",
		owner: "waitForSignalChild",
		api:   "time.NewTimer",
	}: "Bounds child.Wait while a real subprocess handles an OS signal.",
}

const (
	waitBaselineFile = "real_waits.golden"
	waitUpdateCmd    = "go test -count=1 -run '^TestRealTimeWaits$' ./internal/testtime -args -update"
)

func compareWaitKey(a, b waitKey) int {
	if c := cmp.Compare(a.path, b.path); c != 0 {
		return c
	}
	if c := cmp.Compare(a.owner, b.owner); c != 0 {
		return c
	}
	return cmp.Compare(a.api, b.api)
}

func isKnownWaitAPI(api string) bool {
	if directWaitAPIs[api] || deadlineSetterNames[api] {
		return true
	}
	if base, ok := strings.CutSuffix(api, " (loop)"); ok {
		return clockReadAPIs[base]
	}
	return false
}

func isValidWaitOwner(owner string) bool {
	if owner == "" {
		return false
	}
	parts := strings.Split(owner, ".")
	if len(parts) != 1 && len(parts) != 2 {
		return false
	}
	for _, part := range parts {
		if !token.IsIdentifier(part) {
			return false
		}
	}
	return true
}

func validateWaitKey(key waitKey) error {
	if key.path == "" || key.path == "." || !fs.ValidPath(key.path) ||
		strings.ContainsAny(key.path, "\\:") || !strings.HasSuffix(key.path, "_test.go") {
		return errors.New("invalid wait path")
	}
	for _, r := range key.path {
		if r <= 0x20 || r == 0x7f {
			return errors.New("invalid wait path")
		}
	}
	if !isValidWaitOwner(key.owner) {
		return errors.New("invalid wait owner")
	}
	if !isKnownWaitAPI(key.api) {
		return errors.New("unknown wait API")
	}
	return nil
}

func waitInventoryFor(sites []waitSite, exemptions map[waitKey]string) (waitInventory, error) {
	inv := make(waitInventory)
	for _, site := range sites {
		inv[site.key] = append(inv[site.key], site.line)
	}
	for key := range inv {
		slices.Sort(inv[key])
	}

	keys := sortedExemptionKeys(exemptions)
	for _, key := range keys {
		if err := validateWaitKey(key); err != nil {
			return nil, fmt.Errorf("invalid exemption key %s (%s, %s): %w", key.path, key.owner, key.api, err)
		}
		if strings.TrimSpace(exemptions[key]) == "" {
			return nil, fmt.Errorf("blank exemption reason for %s (%s, %s)", key.path, key.owner, key.api)
		}
		count := len(inv[key])
		if count == 0 {
			return nil, fmt.Errorf("stale exemption for %s (%s, %s): 0 matching occurrences, want 1", key.path, key.owner, key.api)
		}
		if count > 1 {
			return nil, fmt.Errorf("ambiguous exemption for %s (%s, %s): %d matching occurrences, want 1", key.path, key.owner, key.api, count)
		}
		delete(inv, key)
	}
	return inv, nil
}

func sortedExemptionKeys(exemptions map[waitKey]string) []waitKey {
	keys := make([]waitKey, 0, len(exemptions))
	for key := range exemptions {
		keys = append(keys, key)
	}
	slices.SortFunc(keys, compareWaitKey)
	return keys
}

func parseWaitBaseline(data []byte) (map[waitKey]int, error) {
	if len(data) == 0 {
		return map[waitKey]int{}, nil
	}
	if !utf8.Valid(data) {
		return nil, errors.New("baseline is not valid UTF-8")
	}
	if bytes.HasPrefix(data, []byte{0xEF, 0xBB, 0xBF}) {
		return nil, errors.New("baseline must not start with a UTF-8 BOM")
	}
	if bytes.ContainsRune(data, '\r') {
		return nil, errors.New("baseline must use LF line endings")
	}
	if data[len(data)-1] != '\n' {
		return nil, errors.New("baseline must end with a newline")
	}

	counts := make(map[waitKey]int)
	lines := strings.Split(string(data[:len(data)-1]), "\n")
	var prev waitKey
	for i, line := range lines {
		fields := strings.Split(line, "\t")
		if len(fields) != 3 {
			return nil, fmt.Errorf("baseline line %d: got %d fields, want 3", i+1, len(fields))
		}
		key := waitKey{path: fields[0], owner: fields[1], api: fields[2]}
		if err := validateWaitKey(key); err != nil {
			return nil, fmt.Errorf("baseline line %d: %w", i+1, err)
		}
		if i > 0 && compareWaitKey(key, prev) < 0 {
			return nil, fmt.Errorf("baseline line %d: rows out of lexical order", i+1)
		}
		prev = key
		counts[key]++
	}
	if !bytes.Equal(data, formatWaitCounts(counts)) {
		return nil, errors.New("baseline is not canonically serialized")
	}
	return counts, nil
}

func formatWaitBaseline(current waitInventory) []byte {
	counts := make(map[waitKey]int, len(current))
	for key, lines := range current {
		if len(lines) > 0 {
			counts[key] = len(lines)
		}
	}
	return formatWaitCounts(counts)
}

func formatWaitCounts(counts map[waitKey]int) []byte {
	if len(counts) == 0 {
		return nil
	}
	keys := make([]waitKey, 0, len(counts))
	for key, count := range counts {
		if count > 0 {
			keys = append(keys, key)
		}
	}
	if len(keys) == 0 {
		return nil
	}
	slices.SortFunc(keys, compareWaitKey)

	var buf bytes.Buffer
	for _, key := range keys {
		for range counts[key] {
			buf.WriteString(key.path)
			buf.WriteByte('\t')
			buf.WriteString(key.owner)
			buf.WriteByte('\t')
			buf.WriteString(key.api)
			buf.WriteByte('\n')
		}
	}
	return buf.Bytes()
}

func compareWaits(current waitInventory, listed map[waitKey]int) waitDelta {
	var delta waitDelta
	for key, lines := range current {
		allowed := listed[key]
		if len(lines) > allowed {
			sorted := slices.Clone(lines)
			slices.Sort(sorted)
			for _, line := range sorted[allowed:] {
				delta.added = append(delta.added, waitSite{key: key, line: line})
			}
		}
	}
	for key, allowed := range listed {
		for count := len(current[key]); count < allowed; count++ {
			delta.stale = append(delta.stale, key)
		}
	}
	slices.SortFunc(delta.added, func(a, b waitSite) int {
		if c := compareWaitKey(a.key, b.key); c != 0 {
			return c
		}
		return cmp.Compare(a.line, b.line)
	})
	slices.SortFunc(delta.stale, compareWaitKey)
	return delta
}

func writeWaitBaseline(path string, data []byte) (retErr error) {
	if path == "" {
		return errors.New("baseline path is empty")
	}
	mode := fs.FileMode(0o644)
	if st, err := os.Stat(path); err == nil {
		mode = st.Mode().Perm()
	}
	dir := filepath.Dir(path)
	tmp, err := os.CreateTemp(dir, "."+filepath.Base(path)+".*")
	if err != nil {
		return fmt.Errorf("create temp baseline: %w", err)
	}
	name := tmp.Name()
	closed := false
	renamed := false
	defer func() {
		if !closed {
			if err := tmp.Close(); err != nil {
				retErr = errors.Join(retErr, fmt.Errorf("close temp baseline: %w", err))
			}
		}
		if !renamed {
			if err := os.Remove(name); err != nil && !errors.Is(err, fs.ErrNotExist) {
				retErr = errors.Join(retErr, fmt.Errorf("remove temp baseline: %w", err))
			}
		}
	}()
	if n, err := tmp.Write(data); err != nil {
		return fmt.Errorf("write temp baseline: %w", err)
	} else if n != len(data) {
		return io.ErrShortWrite
	}
	if err := tmp.Chmod(mode); err != nil {
		return fmt.Errorf("chmod temp baseline: %w", err)
	}
	closed = true
	if err := tmp.Close(); err != nil {
		return fmt.Errorf("close temp baseline: %w", err)
	}
	if err := fsretry.Rename(name, path); err != nil {
		return fmt.Errorf("rename baseline: %w", err)
	}
	renamed = true
	return nil
}

func reconcileWaitBaseline(root fs.FS, goldenPath string, exemptions map[waitKey]string, update bool) error {
	sites, err := scanWaits(root)
	if err != nil {
		return err
	}
	current, err := waitInventoryFor(sites, exemptions)
	if err != nil {
		return err
	}

	existing, readErr := os.ReadFile(goldenPath)
	if readErr != nil {
		if errors.Is(readErr, fs.ErrNotExist) {
			if !update {
				return fmt.Errorf("%s: baseline file missing; generate it with: %s", goldenPath, waitUpdateCmd)
			}
			return writeWaitBaseline(goldenPath, formatWaitBaseline(current))
		}
		return fmt.Errorf("read baseline %s: %w", goldenPath, readErr)
	}

	listed, err := parseWaitBaseline(existing)
	if err != nil {
		return fmt.Errorf("parse baseline %s: %w", goldenPath, err)
	}
	for _, key := range sortedExemptionKeys(exemptions) {
		if listed[key] > 0 {
			return fmt.Errorf("%s: baseline overlaps exemption for %s (%s, %s)", goldenPath, key.path, key.owner, key.api)
		}
	}

	delta := compareWaits(current, listed)
	if len(delta.added) > 0 {
		return formatWaitDeltaError(delta, update)
	}
	if len(delta.stale) > 0 {
		if !update {
			return formatWaitDeltaError(delta, false)
		}
		want := formatWaitBaseline(current)
		if bytes.Equal(existing, want) {
			return nil
		}
		return writeWaitBaseline(goldenPath, want)
	}
	return nil
}

func formatWaitDeltaError(delta waitDelta, update bool) error {
	var b strings.Builder
	if len(delta.added) > 0 {
		if update {
			b.WriteString("cannot update baseline while new real-time waits exist (baseline may only shrink):\n")
		} else {
			b.WriteString("unexpected real-time waits outside testing/synctest bubbles:\n")
		}
		for _, site := range delta.added {
			fmt.Fprintf(&b, "  + %s:%d: %s (%s) — move into testing/synctest.Test or wait on an event\n",
				site.key.path, site.line, site.key.owner, site.key.api)
		}
	}
	if len(delta.stale) > 0 {
		b.WriteString("stale baseline entries (removed or moved into a bubble):\n")
		for _, key := range delta.stale {
			fmt.Fprintf(&b, "  - %s: %s (%s)\n", key.path, key.owner, key.api)
		}
		if len(delta.added) == 0 {
			fmt.Fprintf(&b, "remove stale entries with: %s\n", waitUpdateCmd)
		}
	}
	return errors.New(strings.TrimRight(b.String(), "\n"))
}

func TestRealTimeWaits(t *testing.T) {
	root := os.DirFS(filepath.Join("..", ".."))
	if err := reconcileWaitBaseline(root, waitBaselineFile, waitExemptions, *updateWaits); err != nil {
		t.Fatal(err)
	}
}
