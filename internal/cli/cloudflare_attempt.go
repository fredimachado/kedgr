package cli

import (
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
	"runtime"
	"slices"
	"strings"
	"time"

	"kedgr/internal/cloudflare"
	"kedgr/internal/fsretry"
	"kedgr/internal/strictjson"
)

const (
	cloudflareAttemptVersion             = 1
	maxCloudflareTokenNameBytes          = 120
	cloudflareAttemptPhaseInit           = "creating"
	cloudflareAttemptPhaseUncertain      = "create_uncertain"
	cloudflareAttemptPhaseCreated        = "created"
	cloudflareAttemptPhaseHeld           = "held"
	cloudflareAttemptPhaseInstall        = "installing"
	cloudflareAttemptPhaseInstallRefused = "install_refused"
	cloudflareAttemptPhaseInstalled      = "installed"
	cloudflareAttemptPhaseDetaching      = "detaching"
	cloudflareAttemptPhaseDetachHeld     = "detach_held"
	cloudflareAttemptPhaseDetached       = "detached"
	cloudflareAttemptPhaseRetired        = "provider_deleted"
	cloudflareAttemptPhaseRetireHeld     = "retire_held"
)

var cloudflareSyncDir = syncAttemptDir

func syncAttemptDir(dir string) error {
	d, err := os.Open(dir)
	if err != nil {
		return err
	}
	defer d.Close()
	if err = d.Sync(); err != nil && runtime.GOOS != "windows" {
		return err
	}
	return nil
}

func ensureAttemptDir(dir string) error {
	clean := filepath.Clean(dir)
	var missing []string
	cur := clean
	for {
		if _, err := os.Stat(cur); err == nil {
			break
		} else if !errors.Is(err, fs.ErrNotExist) {
			return fmt.Errorf("stat Cloudflare attempt directory: %w", err)
		}
		missing = append(missing, cur)
		parent := filepath.Dir(cur)
		if parent == cur {
			break
		}
		cur = parent
	}
	if len(missing) == 0 {
		return nil
	}
	if err := os.MkdirAll(clean, 0700); err != nil {
		return fmt.Errorf("create Cloudflare attempt directory: %w", err)
	}
	// Sync each parent directory that gained a new directory entry.
	for i := len(missing) - 1; i >= 0; i-- {
		parent := filepath.Dir(missing[i])
		if err := cloudflareSyncDir(parent); err != nil {
			return fmt.Errorf("sync Cloudflare attempt parent directory: %w", err)
		}
	}
	return nil
}

type cloudflareAttempt struct {
	Version              int
	ID, Action, Phase    string
	ClientID, TargetKey  string
	Project, Environment string
	SecretName, Name     string
	AccountID, TokenID   string
	ExpectedRevision     int64
	AccessPermissions    bool
	Policy               cloudflare.CredentialPolicy
	StartedAt            time.Time
	ExpiresAt            *time.Time
	ApprovalID           string
	PreviousTokenID      string
	DeletedTokenID       string
	RetireApprovalID     string
}

type cloudflareOutcome struct {
	State, Action, Recovery string
	Installed, Confirmed    bool
	RetirementPending       bool
	ApprovalID              string
}

func newCloudflareAttemptID() (string, error) {
	var raw [16]byte
	if _, err := rand.Read(raw[:]); err != nil {
		return "", fmt.Errorf("generate Cloudflare attempt ID: %w", err)
	}
	return hex.EncodeToString(raw[:]), nil
}

func validCloudflareAttemptID(id string) bool {
	if len(id) < 16 || len(id) > 64 {
		return false
	}
	for i := 0; i < len(id); i++ {
		c := id[i]
		if (c >= '0' && c <= '9') || (c >= 'a' && c <= 'f') || (c >= 'A' && c <= 'F') || c == '-' || c == '_' {
			continue
		}
		return false
	}
	return true
}

// cloudflareAttemptTargetKey derives a collision-resistant key from the client
// namespace, normalized config location, agent base URL and environment prefix.
// It never incorporates any credential or agent token.
func cloudflareAttemptTargetKey(namespace, configPath, agentBase, envPrefix string) string {
	normConfig := configPath
	if normConfig != "" {
		if abs, err := filepath.Abs(normConfig); err == nil {
			normConfig = abs
		}
		normConfig = filepath.Clean(normConfig)
	}
	h := sha256.New()
	for _, part := range []string{namespace, normConfig, agentBase, envPrefix} {
		fmt.Fprintf(h, "%d:%s\n", len(part), part)
	}
	return hex.EncodeToString(h.Sum(nil))
}

func cloudflareAttemptDir(stateDir, targetKey string) string {
	return filepath.Join(stateDir, "attempts", targetKey)
}

// cloudflareTokenName derives a safe, bounded token name within Cloudflare's
// 120-character limit while preserving the entire random suffix.
func cloudflareTokenName(project, env, suffix string) string {
	const prefix = "kedgr-"
	clean := func(s string) string {
		var b strings.Builder
		lastDash := false
		for i := 0; i < len(s); i++ {
			c := s[i]
			if c >= 'A' && c <= 'Z' {
				c += 'a' - 'A'
			}
			if (c >= 'a' && c <= 'z') || (c >= '0' && c <= '9') {
				b.WriteByte(c)
				lastDash = false
			} else if !lastDash && b.Len() > 0 {
				b.WriteByte('-')
				lastDash = true
			}
		}
		return strings.Trim(b.String(), "-")
	}
	p := clean(project)
	e := clean(env)
	desc := p
	if e != "" {
		if desc != "" {
			desc += "-" + e
		} else {
			desc = e
		}
	}
	if desc == "" {
		desc = "env"
	}
	// Reserve room for prefix + "-" + suffix so the full random suffix is never truncated.
	maxDesc := maxCloudflareTokenNameBytes - len(prefix) - 1 - len(suffix)
	if maxDesc < 1 {
		if len(suffix) > maxCloudflareTokenNameBytes-len(prefix) {
			return prefix + suffix[len(suffix)-(maxCloudflareTokenNameBytes-len(prefix)):]
		}
		return prefix + suffix
	}
	if len(desc) > maxDesc {
		desc = strings.TrimRight(desc[:maxDesc], "-")
		if desc == "" {
			desc = "e"
		}
	}
	return prefix + desc + "-" + suffix
}

func writeCloudflareAttempt(dir string, attempt cloudflareAttempt) error {
	if dir == "" {
		return errors.New("cloudflare attempt directory is required")
	}
	if attempt.Version == 0 {
		attempt.Version = cloudflareAttemptVersion
	}
	if attempt.Version != cloudflareAttemptVersion {
		return fmt.Errorf("unsupported Cloudflare attempt version %d", attempt.Version)
	}
	if !validCloudflareAttemptID(attempt.ID) {
		return errors.New("invalid Cloudflare attempt ID")
	}
	if attempt.TargetKey == "" || attempt.Project == "" || attempt.Environment == "" {
		return errors.New("cloudflare attempt requires target identity")
	}
	if err := ensureAttemptDir(dir); err != nil {
		return err
	}
	data, err := json.MarshalIndent(attempt, "", "  ")
	if err != nil {
		return fmt.Errorf("encode Cloudflare attempt: %w", err)
	}
	data = append(data, '\n')

	tmp, err := os.CreateTemp(dir, attempt.ID+".*.tmp")
	if err != nil {
		return fmt.Errorf("create Cloudflare attempt temp file: %w", err)
	}
	tmpName := tmp.Name()
	cleanupTmp := true
	defer func() {
		if cleanupTmp {
			os.Remove(tmpName) //nolint:errcheck // The chmod, write, sync, close or rename error determines the result.
		}
	}()
	if err := tmp.Chmod(0600); err != nil {
		tmp.Close() //nolint:errcheck // The chmod error determines the result.
		return fmt.Errorf("protect Cloudflare attempt temp file: %w", err)
	}
	if _, err := tmp.Write(data); err != nil {
		tmp.Close() //nolint:errcheck // The write error determines the result.
		return fmt.Errorf("write Cloudflare attempt: %w", err)
	}
	if err := tmp.Sync(); err != nil {
		tmp.Close() //nolint:errcheck // The sync error determines the result.
		return fmt.Errorf("sync Cloudflare attempt: %w", err)
	}
	if err := tmp.Close(); err != nil {
		return fmt.Errorf("close Cloudflare attempt: %w", err)
	}
	finalPath := filepath.Join(dir, attempt.ID+".json")
	if err := fsretry.Rename(tmpName, finalPath); err != nil {
		return fmt.Errorf("save Cloudflare attempt: %w", err)
	}
	cleanupTmp = false
	if err := cloudflareSyncDir(dir); err != nil {
		return fmt.Errorf("sync Cloudflare attempt directory: %w", err)
	}
	return nil
}

func readCloudflareAttempts(dir, targetKey string) ([]cloudflareAttempt, error) {
	if dir == "" {
		return nil, nil
	}
	entries, err := os.ReadDir(dir)
	if err != nil {
		if errors.Is(err, fs.ErrNotExist) {
			return nil, nil
		}
		return nil, fmt.Errorf("read Cloudflare attempts directory: %w", err)
	}
	var out []cloudflareAttempt
	for _, entry := range entries {
		if entry.IsDir() || !strings.HasSuffix(entry.Name(), ".json") {
			continue
		}
		path := filepath.Join(dir, entry.Name())
		raw, err := os.ReadFile(path)
		if err != nil {
			return nil, fmt.Errorf("read Cloudflare attempt %s: %w", entry.Name(), err)
		}
		var attempt cloudflareAttempt
		if err := strictjson.Unmarshal(raw, &attempt); err != nil {
			return nil, fmt.Errorf("decode Cloudflare attempt %s: %w", entry.Name(), err)
		}
		if attempt.Version != cloudflareAttemptVersion || !validCloudflareAttemptID(attempt.ID) || entry.Name() != attempt.ID+".json" {
			return nil, fmt.Errorf("invalid Cloudflare attempt record %s", entry.Name())
		}
		if targetKey != "" && attempt.TargetKey != targetKey {
			continue
		}
		out = append(out, attempt)
	}
	slices.SortFunc(out, func(a, b cloudflareAttempt) int {
		if !a.StartedAt.Equal(b.StartedAt) {
			if a.StartedAt.Before(b.StartedAt) {
				return -1
			}
			return 1
		}
		return strings.Compare(a.ID, b.ID)
	})
	return out, nil
}

func removeCloudflareAttempt(dir, attemptID string) error {
	if dir == "" || !validCloudflareAttemptID(attemptID) {
		return nil
	}
	err := os.Remove(filepath.Join(dir, attemptID+".json"))
	if errors.Is(err, fs.ErrNotExist) {
		return nil
	}
	return err
}
