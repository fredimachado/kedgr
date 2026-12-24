package setup

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"reflect"
	"strings"
	"time"

	"kedgr/internal/manifest"
	"kedgr/internal/scope"
	"kedgr/internal/strictjson"
)

const removalTime = "20060102T150405Z"

func removalRecordPath(id scope.ID) string { return agentConfigDir + "/remove-" + id.Slug() + ".json" }

func configDigest(raw []byte) string { return fmt.Sprintf("%x", sha256.Sum256(raw)) }

func validHexID(s string) bool {
	_, err := hex.DecodeString(s)
	return len(s) == 64 && err == nil && strings.ToLower(s) == s
}

// The runner keeps the tail of stdout. Refuse files it could truncate.
func removalReadLimit(file string) string {
	return fmt.Sprintf("[ \"$(stat -c %%s -- %s)\" -lt %d ]\n", file, maxCaptured)
}

// Read only a private regular file with an expected owner and one link. Exit 3 is reserved for verified absence.
func readRemovalFile(ctx context.Context, r Runner, name, file, owner string) ([]byte, error) {
	script := "# read " + name + "\nset -eu\n" + removalStat
	script += "file=" + shellQuote(file) + "\nstat_entry \"$file\"\n"
	script += "[ \"$entry\" != absent ] || exit 3\nowner=" + owner + "\n"
	script += "case \"$entry\" in *\" $owner 600 1 regular file\") ;; *) exit 1;; esac\n"
	script += removalReadLimit(`"$file"`) + "cat -- \"$file\"\n"
	res, err := r.Run(ctx, script, nil)
	var transport *SSHTransportError
	if errors.As(err, &transport) {
		return nil, err
	}
	if err == nil && len(res.Stderr) == 0 {
		if res.Code == 3 && len(res.Stdout) == 0 {
			return nil, nil
		}
		if res.Code == 0 && len(res.Stdout) != 0 && len(res.Stdout) < maxCaptured {
			return res.Stdout, nil
		}
	}
	return nil, fmt.Errorf("could not read %s", name)
}

func readRemovalRecord(ctx context.Context, r Runner, id scope.ID) (*removal, error) {
	raw, err := readRemovalFile(ctx, r, "removal record", removalRecordPath(id), "0")
	if err != nil || raw == nil {
		return nil, err
	}
	var rec removal
	if err := decodeRemovalRecord(raw, &rec); err != nil || rec.ID != id {
		return nil, errors.New("invalid removal record")
	}
	return &rec, nil
}

// cleanupFields are the keys a removal record of kedgr migrate --cleanup adds to an ordinary one, all required there.
type cleanupFields struct {
	Kind    *string
	Attempt *string
	Listen  *string
	Kept    *[]string
}

// decodeRemovalRecord parses a removal record once, into its kind: an ordinary removal's record has exactly the 13 fields
// of removal; a cleanup's has those, its copy's kind (a CopyKind), and the cleanup's attempt, listen address and kept
// volumes, all required. Any other Kind, or a missing or null cleanup key, is refused.
func decodeRemovalRecord(raw []byte, rec *removal) error {
	invalid := errors.New("invalid removal record")
	var fields map[string]json.RawMessage
	if err := strictjson.Unmarshal(raw, &fields); err != nil {
		return invalid
	}
	var extra cleanupFields
	if err := json.Unmarshal(raw, &extra); err != nil {
		return invalid
	}
	var origin removalOrigin = ordinaryRemoval{}
	if extra.Kind != nil {
		if extra.Attempt == nil || extra.Listen == nil || extra.Kept == nil {
			return invalid
		}
		moved := MovedCopy{Kind: CopyKind(*extra.Kind), Attempt: *extra.Attempt, Listen: *extra.Listen, Kept: *extra.Kept}
		if !moved.valid() || moved.Kind == HostedCopy {
			return invalid
		}
		t := reflect.TypeOf(extra)
		for i := range t.NumField() {
			delete(fields, t.Field(i).Name)
		}
		origin = cleanupRemoval{moved: moved}
	}
	rest, err := json.Marshal(fields)
	if err != nil || strictjson.Unmarshal(rest, rec) != nil || len(fields) != 13 {
		return invalid
	}
	rec.Origin = origin
	for name, value := range fields {
		if bytes.Equal(value, []byte("null")) && name != "NextIdentity" && name != "PrevIdentity" {
			return invalid
		}
	}
	for _, name := range []string{"StateIdentity", "KeyIdentity", "NextIdentity", "PrevIdentity"} {
		if bytes.Equal(fields[name], []byte("null")) {
			continue
		}
		var identity struct{ Device, Inode *uint64 }
		if err := json.Unmarshal(fields[name], &identity); err != nil || identity.Device == nil || identity.Inode == nil || *identity.Inode == 0 {
			return invalid
		}
	}
	if !removalPathOK(rec.StateDir) || !removalPathOK(rec.KeyFile) ||
		!validHexID(rec.OriginalSHA) || !validHexID(rec.CandidateSHA) || rec.OriginalSHA == rec.CandidateSHA ||
		(rec.Network != "" && !manifest.ValidNetwork(rec.Network)) ||
		(rec.NetworkID != "" && (rec.Network == "" || !swarmNetworkID.MatchString(rec.NetworkID))) {
		return invalid
	}
	if _, cleanup := origin.(cleanupRemoval); cleanup && rec.Archive != "" {
		return invalid
	}
	if rec.Archive != "" {
		timestamp, ok := strings.CutPrefix(rec.Archive, rec.StateDir+".removed-")
		if _, err := time.Parse(removalTime, timestamp); !ok || err != nil {
			return invalid
		}
	}
	return nil
}

// encodeRemovalRecord is rec as decodeRemovalRecord reads it.
func encodeRemovalRecord(rec removal) ([]byte, error) {
	raw, err := json.Marshal(rec)
	if err != nil {
		return nil, err
	}
	switch o := rec.Origin.(type) {
	case ordinaryRemoval:
		return raw, nil
	case cleanupRemoval:
		if o.moved.Kind == HostedCopy {
			break
		}
		kind := string(o.moved.Kind)
		added, err := json.Marshal(cleanupFields{Kind: &kind, Attempt: &o.moved.Attempt, Listen: &o.moved.Listen, Kept: &o.moved.Kept})
		if err != nil {
			return nil, err
		}
		var fields, extra map[string]json.RawMessage
		if err := json.Unmarshal(raw, &fields); err != nil {
			return nil, err
		}
		if err := json.Unmarshal(added, &extra); err != nil {
			return nil, err
		}
		for name, value := range extra {
			fields[name] = value
		}
		return json.Marshal(fields)
	}
	return nil, errors.New("a removal record needs the origin of a removal")
}

func writeRemovalRecord(ctx context.Context, r Runner, rec removal) error {
	raw, err := encodeRemovalRecord(rec)
	if err != nil {
		return errors.New("could not encode the removal record")
	}
	file := removalRecordPath(rec.ID)
	script := "# write removal record\nset -eu\numask 077\n" +
		"tmp=$(mktemp " + shellQuote(file+".XXXXXX") + ")\n" +
		"trap 'rm -f -- \"$tmp\"' EXIT\ncat > \"$tmp\"\n" +
		fmt.Sprintf("[ \"$(wc -c < \"$tmp\")\" -eq %d ]\n", len(raw)) +
		"sync -- \"$tmp\"\nmv -fT -- \"$tmp\" " + shellQuote(file) + "\n" +
		"sync -- " + shellQuote(agentConfigDir) + "\n"
	res, err := r.Run(ctx, script, bytes.NewReader(raw))
	var transport *SSHTransportError
	if errors.As(err, &transport) {
		return err
	}
	if err != nil || res.Code != 0 {
		return errors.New("could not write the removal record")
	}
	return nil
}
