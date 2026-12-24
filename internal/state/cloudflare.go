package state

import (
	"context"
	"crypto/subtle"
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"slices"
	"strings"
	"time"
	"unicode/utf8"

	"kedgr/internal/cloudflare"
	"kedgr/internal/manifest"
	"kedgr/internal/strictjson"
)

const (
	cloudflareMetadataVersion  = 1
	maxCloudflareMetadataBytes = 64 * 1024
	maxCloudflareTextBytes     = 256
)

// ErrCloudflareAccessPermissionsMissing reports that a managed Cloudflare
// credential installation cannot proceed because the candidate lacks the Access
// permissions required by outstanding Cloudflare Access state.
var ErrCloudflareAccessPermissionsMissing = errors.New("candidate lacks the Cloudflare Access permissions required by outstanding Access state; run kedgr cloudflare connect at an interactive terminal")

// CloudflareToken describes one Kedgr-managed Cloudflare account API token
// without its secret value.
type CloudflareToken struct {
	ID, Name, AccountID, ClientID string
	CreatedByKedgr                bool
	ZoneIDs                       []string
	AccessPermissions             bool
	Policy                        cloudflare.CredentialPolicy
	PolicyHash                    string
	ExpiresAt                     *time.Time
	CreatedAt                     time.Time
}

// CloudflareCredential is the authoritative per-environment managed Cloudflare
// credential state. Revision is 0 when no managed credential has ever been
// installed.
type CloudflareCredential struct {
	SecretName string
	Revision   int64
	AttemptID  string
	Current    *CloudflareToken
	Previous   *CloudflareToken
}

// CloudflareChange describes one revision-checked managed credential
// installation attempt.
type CloudflareChange struct {
	SecretName       string
	ExpectedRevision int64
	AttemptID        string
	Candidate        CloudflareToken
}

// CloudflareManualChange describes one revision-checked replacement of the
// managed credential with a token the operator supplied. Reads is what the
// supplied token was verified to read.
type CloudflareManualChange struct {
	SecretName       string
	ExpectedRevision int64
	AttemptID        string
	Reads            cloudflare.CredentialReads
}

// CloudflareSecretError says that a secret name is managed as an environment
// Cloudflare credential and cannot be read or modified through ordinary secret
// paths.
type CloudflareSecretError struct{ Name string }

func (e CloudflareSecretError) Error() string { return e.Name + " is a managed Cloudflare credential" }

type storedCloudflareToken struct {
	Version           int                         `json:"version"`
	ID                string                      `json:"id"`
	Name              string                      `json:"name"`
	AccountID         string                      `json:"account_id"`
	ClientID          string                      `json:"client_id"`
	CreatedByKedgr    bool                        `json:"created_by_kedgr"`
	ZoneIDs           []string                    `json:"zone_ids,omitempty"`
	AccessPermissions bool                        `json:"access_permissions,omitempty"`
	Policy            cloudflare.CredentialPolicy `json:"policy"`
	PolicyHash        string                      `json:"policy_hash"`
	ExpiresAt         *time.Time                  `json:"expires_at,omitempty"`
	CreatedAt         time.Time                   `json:"created_at"`
}

func validCloudflareText(s string, maxLen int) bool {
	if s == "" || len(s) > maxLen || !utf8.ValidString(s) {
		return false
	}
	for i := 0; i < len(s); i++ {
		if s[i] < 0x20 || s[i] == 0x7f {
			return false
		}
	}
	return true
}

func normalizeCloudflareToken(tok CloudflareToken, requireManaged bool) (CloudflareToken, error) {
	if !validCloudflareText(tok.ID, maxCloudflareTextBytes) ||
		!validCloudflareText(tok.Name, maxCloudflareTextBytes) ||
		!validCloudflareText(tok.AccountID, maxCloudflareTextBytes) ||
		!validCloudflareText(tok.ClientID, maxCloudflareTextBytes) ||
		!validCloudflareText(tok.PolicyHash, maxCloudflareTextBytes) {
		return CloudflareToken{}, errors.New("invalid cloudflare credential metadata")
	}
	if requireManaged && !tok.CreatedByKedgr {
		return CloudflareToken{}, errors.New("cloudflare credential metadata is not managed by Kedgr")
	}
	if tok.CreatedAt.IsZero() {
		return CloudflareToken{}, errors.New("cloudflare credential created_at required")
	}
	var expiresAt *time.Time
	if tok.ExpiresAt != nil {
		if tok.ExpiresAt.IsZero() {
			return CloudflareToken{}, errors.New("cloudflare credential expires_at must not be zero")
		}
		t := tok.ExpiresAt.UTC().Round(0)
		expiresAt = &t
	}

	var zoneIDs []string
	if len(tok.ZoneIDs) > 0 {
		seenZones := make(map[string]bool, len(tok.ZoneIDs))
		zoneIDs = make([]string, 0, len(tok.ZoneIDs))
		for _, z := range tok.ZoneIDs {
			if !validCloudflareText(z, maxCloudflareTextBytes) || seenZones[z] {
				return CloudflareToken{}, errors.New("invalid cloudflare credential zone_ids")
			}
			seenZones[z] = true
			zoneIDs = append(zoneIDs, z)
		}
		slices.Sort(zoneIDs)
	}

	if tok.Policy.AccountID != tok.AccountID || len(tok.Policy.Policies) == 0 {
		return CloudflareToken{}, errors.New("invalid cloudflare credential policy")
	}
	seenResources := make(map[string]bool, len(tok.Policy.Policies))
	policies := make([]cloudflare.Policy, 0, len(tok.Policy.Policies))
	for _, p := range tok.Policy.Policies {
		if !validCloudflareText(p.Resource, maxCloudflareTextBytes) || seenResources[p.Resource] || len(p.GroupIDs) == 0 {
			return CloudflareToken{}, errors.New("invalid cloudflare credential policy entry")
		}
		seenResources[p.Resource] = true
		seenGroups := make(map[string]bool, len(p.GroupIDs))
		groups := make([]string, 0, len(p.GroupIDs))
		for _, g := range p.GroupIDs {
			if !validCloudflareText(g, maxCloudflareTextBytes) || seenGroups[g] {
				return CloudflareToken{}, errors.New("invalid cloudflare credential permission group")
			}
			seenGroups[g] = true
			groups = append(groups, g)
		}
		slices.Sort(groups)
		policies = append(policies, cloudflare.Policy{Resource: p.Resource, GroupIDs: groups})
	}
	slices.SortFunc(policies, func(a, b cloudflare.Policy) int {
		return strings.Compare(a.Resource, b.Resource)
	})
	policy := cloudflare.CredentialPolicy{
		AccountID: tok.Policy.AccountID,
		Policies:  policies,
	}
	policyZoneIDs, err := policy.Zones()
	if err != nil {
		return CloudflareToken{}, err
	}
	if !slices.Equal(zoneIDs, policyZoneIDs) {
		return CloudflareToken{}, errors.New("cloudflare credential zone_ids do not match policy resources")
	}
	if tok.PolicyHash != policy.Hash() {
		return CloudflareToken{}, errors.New("cloudflare credential policy_hash does not match policy")
	}

	return CloudflareToken{
		ID:                tok.ID,
		Name:              tok.Name,
		AccountID:         tok.AccountID,
		ClientID:          tok.ClientID,
		CreatedByKedgr:    true,
		ZoneIDs:           policyZoneIDs,
		AccessPermissions: tok.AccessPermissions,
		Policy:            policy,
		PolicyHash:        tok.PolicyHash,
		ExpiresAt:         expiresAt,
		CreatedAt:         tok.CreatedAt.UTC().Round(0),
	}, nil
}

func encodeCloudflareToken(tok CloudflareToken) ([]byte, error) {
	norm, err := normalizeCloudflareToken(tok, true)
	if err != nil {
		return nil, err
	}
	raw, err := json.Marshal(storedCloudflareToken{
		Version:           cloudflareMetadataVersion,
		ID:                norm.ID,
		Name:              norm.Name,
		AccountID:         norm.AccountID,
		ClientID:          norm.ClientID,
		CreatedByKedgr:    norm.CreatedByKedgr,
		ZoneIDs:           norm.ZoneIDs,
		AccessPermissions: norm.AccessPermissions,
		Policy:            norm.Policy,
		PolicyHash:        norm.PolicyHash,
		ExpiresAt:         norm.ExpiresAt,
		CreatedAt:         norm.CreatedAt,
	})
	if err != nil {
		return nil, err
	}
	if len(raw) > maxCloudflareMetadataBytes {
		return nil, errors.New("cloudflare credential metadata exceeds size limit")
	}
	return raw, nil
}

func decodeCloudflareToken(raw []byte) (*CloudflareToken, error) {
	if len(raw) == 0 || len(raw) > maxCloudflareMetadataBytes {
		return nil, errors.New("invalid stored cloudflare credential metadata size")
	}
	var stored storedCloudflareToken
	if err := strictjson.Unmarshal(raw, &stored); err != nil {
		return nil, errors.New("invalid stored cloudflare credential metadata")
	}
	if stored.Version != cloudflareMetadataVersion {
		return nil, fmt.Errorf("unsupported cloudflare credential metadata version %d", stored.Version)
	}
	norm, err := normalizeCloudflareToken(CloudflareToken{
		ID:                stored.ID,
		Name:              stored.Name,
		AccountID:         stored.AccountID,
		ClientID:          stored.ClientID,
		CreatedByKedgr:    stored.CreatedByKedgr,
		ZoneIDs:           stored.ZoneIDs,
		AccessPermissions: stored.AccessPermissions,
		Policy:            stored.Policy,
		PolicyHash:        stored.PolicyHash,
		ExpiresAt:         stored.ExpiresAt,
		CreatedAt:         stored.CreatedAt,
	}, true)
	if err != nil {
		return nil, err
	}
	return &norm, nil
}

func cloudflareTokensEqual(a, b CloudflareToken) bool {
	if a.ID != b.ID || a.Name != b.Name || a.AccountID != b.AccountID || a.ClientID != b.ClientID ||
		a.CreatedByKedgr != b.CreatedByKedgr || a.AccessPermissions != b.AccessPermissions || a.PolicyHash != b.PolicyHash ||
		!a.CreatedAt.Equal(b.CreatedAt) || !slices.Equal(a.ZoneIDs, b.ZoneIDs) ||
		a.Policy.AccountID != b.Policy.AccountID || len(a.Policy.Policies) != len(b.Policy.Policies) {
		return false
	}
	if (a.ExpiresAt == nil) != (b.ExpiresAt == nil) {
		return false
	}
	if a.ExpiresAt != nil && !a.ExpiresAt.Equal(*b.ExpiresAt) {
		return false
	}
	for i := range a.Policy.Policies {
		if a.Policy.Policies[i].Resource != b.Policy.Policies[i].Resource ||
			!slices.Equal(a.Policy.Policies[i].GroupIDs, b.Policy.Policies[i].GroupIDs) {
			return false
		}
	}
	return true
}

func (s *Store) cloudflareCredentialRow(ctx context.Context, q rowQuerier) (CloudflareCredential, bool, error) {
	var cred CloudflareCredential
	var hasCur, hasPrev bool
	var curRaw, prevRaw []byte
	err := q.QueryRowContext(ctx, `SELECT secret_name, revision, attempt_id,
		current_metadata IS NOT NULL, current_metadata,
		previous_metadata IS NOT NULL, previous_metadata
		FROM cloudflare_credentials WHERE env=?`, s.env).
		Scan(&cred.SecretName, &cred.Revision, &cred.AttemptID, &hasCur, &curRaw, &hasPrev, &prevRaw)
	if errors.Is(err, sql.ErrNoRows) {
		return CloudflareCredential{}, false, nil
	}
	if err != nil {
		return CloudflareCredential{}, false, err
	}
	if cred.Revision <= 0 {
		return CloudflareCredential{}, false, errors.New("invalid stored cloudflare credential revision")
	}
	if hasCur {
		cred.Current, err = decodeCloudflareToken(curRaw)
		if err != nil {
			return CloudflareCredential{}, false, err
		}
	}
	if hasPrev {
		cred.Previous, err = decodeCloudflareToken(prevRaw)
		if err != nil {
			return CloudflareCredential{}, false, err
		}
	}
	if cred.Current != nil && cred.Previous != nil && cred.Current.ID == cred.Previous.ID {
		return CloudflareCredential{}, false, errors.New("cloudflare credential current and previous token IDs match")
	}
	if (cred.Current != nil || cred.Previous != nil) && cred.SecretName == "" {
		return CloudflareCredential{}, false, errors.New("cloudflare credential missing secret name")
	}
	return cred, true, nil
}

// CloudflareCredential returns the environment's managed Cloudflare credential
// state. When no managed credential has ever been installed, it returns a zero
// CloudflareCredential (Revision 0, Current and Previous nil) and a nil error.
func (s *Store) CloudflareCredential(ctx context.Context) (CloudflareCredential, error) {
	db, err := s.handle()
	if err != nil {
		return CloudflareCredential{}, err
	}
	cred, _, err := s.cloudflareCredentialRow(ctx, db)
	return cred, s.closed(err)
}

// checkNotCloudflareManaged refuses the name of the active managed credential.
// A previous token that still waits for retirement does not reserve the name:
// the secret then holds an ordinary value, or none.
func (s *Store) checkNotCloudflareManaged(ctx context.Context, q rowQuerier, name string) error {
	var managed bool
	err := q.QueryRowContext(ctx, `SELECT EXISTS(
		SELECT 1 FROM cloudflare_credentials
		WHERE env=? AND secret_name=? AND current_metadata IS NOT NULL
	)`, s.env, name).Scan(&managed)
	if err != nil {
		return err
	}
	if managed {
		return CloudflareSecretError{Name: name}
	}
	return nil
}

// InstallCloudflareCredential atomically writes a managed Cloudflare credential
// value through putSecretTx and commits its revision-checked metadata in one
// transaction. Replaying the exact committed winning attempt is idempotent.
func (s *Store) InstallCloudflareCredential(ctx context.Context, actor Actor, change CloudflareChange, value []byte) error {
	if actor.ID == "" {
		return errors.New("actor required")
	}
	if !validCloudflareText(change.SecretName, maxCloudflareTextBytes) {
		return errors.New("invalid secret name")
	}
	if change.SecretName == manifest.TunnelTokenSecret {
		return errors.New(manifest.TunnelTokenSecret + " is reserved for managed ingress")
	}
	if change.ExpectedRevision < 0 {
		return errors.New("invalid expected revision")
	}
	if !validCloudflareText(change.AttemptID, maxCloudflareTextBytes) {
		return errors.New("attempt ID required")
	}
	if len(value) == 0 {
		return errors.New("empty secret value")
	}
	candidate, err := normalizeCloudflareToken(change.Candidate, false)
	if err != nil {
		return err
	}
	currentBlob, err := encodeCloudflareToken(candidate)
	if err != nil {
		return err
	}

	tx, err := s.begin(ctx)
	if err != nil {
		return err
	}
	defer tx.Rollback()
	if err = s.checkNoLock(ctx, tx); err != nil {
		return err
	}

	existing, hasRow, err := s.cloudflareCredentialRow(ctx, tx)
	if err != nil {
		return err
	}

	// Idempotent replay of the exact committed winning attempt.
	if hasRow && existing.Revision == change.ExpectedRevision+1 &&
		existing.AttemptID == change.AttemptID &&
		existing.SecretName == change.SecretName &&
		existing.Current != nil &&
		cloudflareTokensEqual(*existing.Current, candidate) {
		matches, err := s.cloudflareValueMatchesTx(ctx, tx, change.SecretName, value)
		if matches {
			return nil
		}
		// Without a readable stored value this is no replay, and the revision check below refuses it.
		if err != nil && !errors.Is(err, ErrConflict) {
			return err
		}
	}

	if existing.Revision != change.ExpectedRevision {
		return fmt.Errorf("%w: stale Cloudflare credential revision", ErrConflict)
	}
	if existing.Previous != nil {
		return fmt.Errorf("%w: previous Cloudflare credential retirement is pending", ErrConflict)
	}

	// Refuse overwriting a registry password with a managed Cloudflare credential.
	var existingRegistry string
	err = tx.QueryRowContext(ctx, `SELECT registry FROM secrets WHERE environment=? AND name=?`, s.env, change.SecretName).Scan(&existingRegistry)
	if err != nil && !errors.Is(err, sql.ErrNoRows) {
		return err
	}
	if err == nil && existingRegistry != "" {
		return RegistrySecretError{Name: change.SecretName}
	}

	if existing.Current != nil {
		if existing.SecretName != change.SecretName {
			return fmt.Errorf("%w: Cloudflare credential secret name mismatch", ErrConflict)
		}
		if existing.Current.AccountID != candidate.AccountID {
			return fmt.Errorf("%w: Cloudflare credential account mismatch", ErrConflict)
		}
		if existing.Current.ID == candidate.ID {
			return fmt.Errorf("%w: candidate token ID matches current Cloudflare credential", ErrConflict)
		}
	}

	if err = s.checkCloudflareCredentialDependenciesTx(ctx, tx, change.SecretName, cloudflare.CredentialReads{
		AccountID: candidate.AccountID, ZoneIDs: candidate.ZoneIDs, Access: candidate.AccessPermissions,
	}); err != nil {
		return err
	}

	// Previous metadata comes only from the previously trusted managed record.
	var previousBlob any
	if existing.Current != nil {
		previousBlob, err = encodeCloudflareToken(*existing.Current)
		if err != nil {
			return err
		}
	}

	if err = s.putSecretTx(ctx, tx, actor, SecretInfo{Name: change.SecretName}, value, "secret_set:"+change.SecretName); err != nil {
		return err
	}
	nextRevision := existing.Revision + 1
	if _, err = tx.ExecContext(ctx, `INSERT INTO cloudflare_credentials(env, secret_name, revision, attempt_id, current_metadata, previous_metadata)
		VALUES(?, ?, ?, ?, ?, ?)
		ON CONFLICT(env) DO UPDATE SET
			secret_name=excluded.secret_name,
			revision=excluded.revision,
			attempt_id=excluded.attempt_id,
			current_metadata=excluded.current_metadata,
			previous_metadata=excluded.previous_metadata`,
		s.env, change.SecretName, nextRevision, change.AttemptID, currentBlob, previousBlob); err != nil {
		return err
	}
	return tx.Commit()
}

// ReplaceCloudflareCredentialWithManual atomically stores value, a verified
// token the operator supplied, as the ordinary secret that held the managed
// credential, and moves Current into Previous for retirement. Ingress stays as
// it is. Every refusal and failure leaves the managed credential in place.
func (s *Store) ReplaceCloudflareCredentialWithManual(ctx context.Context, actor Actor, change CloudflareManualChange, value []byte) error {
	if actor.ID == "" {
		return errors.New("actor required")
	}
	if !validCloudflareText(change.SecretName, maxCloudflareTextBytes) {
		return errors.New("invalid secret name")
	}
	if change.SecretName == manifest.TunnelTokenSecret {
		return errors.New(manifest.TunnelTokenSecret + " is reserved for managed ingress")
	}
	if change.ExpectedRevision <= 0 {
		return errors.New("invalid expected revision")
	}
	if !validCloudflareText(change.AttemptID, maxCloudflareTextBytes) {
		return errors.New("attempt ID required")
	}
	if !cloudflare.ValidResourceID(change.Reads.AccountID) {
		return errors.New("invalid cloudflare account ID")
	}
	for _, zoneID := range change.Reads.ZoneIDs {
		if !cloudflare.ValidResourceID(zoneID) {
			return errors.New("invalid cloudflare zone ID")
		}
	}
	if len(value) == 0 {
		return errors.New("empty secret value")
	}

	tx, err := s.begin(ctx)
	if err != nil {
		return err
	}
	defer tx.Rollback()
	if err = s.checkNoLock(ctx, tx); err != nil {
		return err
	}

	existing, hasRow, err := s.cloudflareCredentialRow(ctx, tx)
	if err != nil {
		return err
	}
	if !hasRow {
		return fmt.Errorf("%w: no managed Cloudflare credential", ErrConflict)
	}
	if existing.Revision != change.ExpectedRevision {
		return fmt.Errorf("%w: stale Cloudflare credential revision", ErrConflict)
	}
	if existing.Previous != nil {
		return fmt.Errorf("%w: previous Cloudflare credential retirement is pending", ErrConflict)
	}
	if existing.Current == nil {
		return fmt.Errorf("%w: no active managed Cloudflare credential", ErrConflict)
	}
	if existing.SecretName != change.SecretName {
		return fmt.Errorf("%w: Cloudflare credential secret name mismatch", ErrConflict)
	}
	if existing.Current.AccountID != change.Reads.AccountID {
		return fmt.Errorf("%w: Cloudflare credential account mismatch", ErrConflict)
	}
	retiring, err := s.cloudflareValueMatchesTx(ctx, tx, change.SecretName, value)
	if err != nil {
		return err
	}
	if retiring {
		return fmt.Errorf("%w: %w", ErrConflict, cloudflare.ErrRetiringToken)
	}
	if err = s.checkCloudflareCredentialDependenciesTx(ctx, tx, change.SecretName, change.Reads); err != nil {
		return err
	}

	previousBlob, err := encodeCloudflareToken(*existing.Current)
	if err != nil {
		return err
	}
	if err = s.putSecretTx(ctx, tx, actor, SecretInfo{Name: change.SecretName}, value, "secret_set:"+change.SecretName); err != nil {
		return err
	}
	res, err := tx.ExecContext(ctx, `UPDATE cloudflare_credentials
		SET revision=?, attempt_id=?, current_metadata=NULL, previous_metadata=?
		WHERE env=? AND revision=?`,
		existing.Revision+1, change.AttemptID, previousBlob, s.env, existing.Revision)
	if err != nil {
		return err
	}
	n, _ := res.RowsAffected() //nolint:errcheck // The SQLite driver returns a stored row count with no error.
	if n != 1 {
		return ErrConflict
	}
	return tx.Commit()
}

// cloudflareValueMatchesTx reports whether the stored credential value is value.
// A missing or unreadable value, or a registry password, is ErrConflict: it
// cannot be compared, so it is never a mismatch.
func (s *Store) cloudflareValueMatchesTx(ctx context.Context, tx *sql.Tx, name string, value []byte) (bool, error) {
	var registry string
	var sealed []byte
	err := tx.QueryRowContext(ctx, `SELECT registry, sealed FROM secrets WHERE environment=? AND name=?`, s.env, name).Scan(&registry, &sealed)
	if errors.Is(err, sql.ErrNoRows) {
		return false, fmt.Errorf("%w: the managed Cloudflare credential has no stored value", ErrConflict)
	}
	if err != nil {
		return false, err
	}
	if registry != "" {
		return false, fmt.Errorf("%w: the managed Cloudflare credential is stored as a registry password", ErrConflict)
	}
	plain, err := s.open(secretRecord(name, ""), sealed)
	if err != nil {
		return false, fmt.Errorf("%w: the managed Cloudflare credential cannot be read", ErrConflict)
	}
	defer clear(plain)
	return subtle.ConstantTimeCompare(plain, value) == 1, nil
}

// checkCloudflareCredentialDependenciesTx refuses a credential that does not
// cover what the environment uses now: the applied account and secret name,
// every recorded DNS zone, and Access while any Access state is outstanding.
func (s *Store) checkCloudflareCredentialDependenciesTx(ctx context.Context, tx *sql.Tx, secretName string, reads cloudflare.CredentialReads) error {
	accessCounts, err := accessOutstandingCountsTx(ctx, tx, s.env)
	if err != nil {
		return err
	}
	if accessCounts.any() && !reads.Access {
		return fmt.Errorf("%w: %w (%s)", ErrConflict, ErrCloudflareAccessPermissionsMissing, accessCounts.summary())
	}
	var accountID, apiTokenSecret string
	err = tx.QueryRowContext(ctx, `SELECT account_id, api_token_secret FROM ingress WHERE environment=?`, s.env).Scan(&accountID, &apiTokenSecret)
	if err != nil && !errors.Is(err, sql.ErrNoRows) {
		return err
	}
	if err == nil {
		if accountID != reads.AccountID {
			return fmt.Errorf("%w: applied ingress uses a different Cloudflare account", ErrConflict)
		}
		if apiTokenSecret != secretName {
			return fmt.Errorf("%w: applied ingress uses a different Cloudflare secret name", ErrConflict)
		}
	}
	rows, err := tx.QueryContext(ctx, `SELECT DISTINCT zone_id FROM ingress_routes WHERE environment=? AND dns_record_id<>'' AND zone_id<>''`, s.env)
	if err != nil {
		return err
	}
	defer rows.Close()
	for rows.Next() {
		var zoneID string
		if err := rows.Scan(&zoneID); err != nil {
			return err
		}
		if !slices.Contains(reads.ZoneIDs, zoneID) {
			return fmt.Errorf("%w: candidate omits required DNS zone %s", ErrConflict, zoneID)
		}
	}
	return rows.Err()
}

func (s *Store) checkCloudflareDetachDependenciesTx(ctx context.Context, tx *sql.Tx) error {
	var count int
	if err := tx.QueryRowContext(ctx, `SELECT count(*) FROM ingress WHERE environment=?`, s.env).Scan(&count); err != nil {
		return err
	}
	if count > 0 {
		return fmt.Errorf("%w: managed ingress is still applied", ErrConflict)
	}
	if err := tx.QueryRowContext(ctx, `SELECT count(*) FROM ingress_routes WHERE environment=?`, s.env).Scan(&count); err != nil {
		return err
	}
	if count > 0 {
		return fmt.Errorf("%w: managed ingress routes remain", ErrConflict)
	}
	if err := tx.QueryRowContext(ctx, `SELECT count(*) FROM bindings WHERE environment=? AND app=? AND role='connector'`, s.env, manifest.ConnectorAppName).Scan(&count); err != nil {
		return err
	}
	if count > 0 {
		return fmt.Errorf("%w: managed ingress connector is still active", ErrConflict)
	}
	var rawManifest []byte
	err := tx.QueryRowContext(ctx, `SELECT r.manifest FROM releases r JOIN applied a ON a.release_id=r.id WHERE a.environment=? AND a.app=?`, s.env, manifest.ConnectorAppName).Scan(&rawManifest)
	if err != nil && !errors.Is(err, sql.ErrNoRows) {
		return err
	}
	if err == nil {
		m, decErr := manifest.DecodeRelease(rawManifest, true)
		if decErr != nil || m.Connector {
			return fmt.Errorf("%w: managed ingress connector release is still applied", ErrConflict)
		}
	}
	if err := tx.QueryRowContext(ctx, `SELECT count(*) FROM secrets WHERE environment=? AND name=?`, s.env, manifest.TunnelTokenSecret).Scan(&count); err != nil {
		return err
	}
	if count > 0 {
		return fmt.Errorf("%w: managed ingress tunnel token secret remains", ErrConflict)
	}
	accessCounts, err := accessOutstandingCountsTx(ctx, tx, s.env)
	if err != nil {
		return err
	}
	if accessCounts.any() {
		return fmt.Errorf("%w: Cloudflare Access resources remain (%s)", ErrConflict, accessCounts.summary())
	}
	return nil
}

// DetachCloudflareCredential atomically checks live ingress dependencies,
// deletes the active managed secret value, and moves Current into Previous for
// retirement. A kept tunnel record alone does not block detachment.
func (s *Store) DetachCloudflareCredential(ctx context.Context, actor Actor, revision int64, attemptID string) error {
	if actor.ID == "" {
		return errors.New("actor required")
	}
	if revision <= 0 {
		return errors.New("invalid revision")
	}
	if !validCloudflareText(attemptID, maxCloudflareTextBytes) {
		return errors.New("attempt ID required")
	}

	tx, err := s.begin(ctx)
	if err != nil {
		return err
	}
	defer tx.Rollback()
	if err = s.checkNoLock(ctx, tx); err != nil {
		return err
	}

	existing, hasRow, err := s.cloudflareCredentialRow(ctx, tx)
	if err != nil {
		return err
	}
	if !hasRow {
		return fmt.Errorf("%w: no managed Cloudflare credential", ErrConflict)
	}

	// Idempotent replay of the exact committed detach attempt.
	if existing.Revision == revision+1 && existing.AttemptID == attemptID && existing.Current == nil && existing.Previous != nil {
		var remaining int
		if err = tx.QueryRowContext(ctx, `SELECT count(*) FROM secrets WHERE environment=? AND name=?`, s.env, existing.SecretName).Scan(&remaining); err != nil {
			return err
		}
		if remaining == 0 {
			return nil
		}
	}

	if existing.Revision != revision {
		return fmt.Errorf("%w: stale Cloudflare credential revision", ErrConflict)
	}
	if existing.Previous != nil {
		return fmt.Errorf("%w: previous Cloudflare credential retirement is pending", ErrConflict)
	}
	if existing.Current == nil {
		return fmt.Errorf("%w: no active managed Cloudflare credential", ErrConflict)
	}
	if err = s.checkCloudflareDetachDependenciesTx(ctx, tx); err != nil {
		return err
	}

	previousBlob, err := encodeCloudflareToken(*existing.Current)
	if err != nil {
		return err
	}
	res, err := tx.ExecContext(ctx, `DELETE FROM secrets WHERE environment=? AND name=?`, s.env, existing.SecretName)
	if err != nil {
		return err
	}
	n, _ := res.RowsAffected() //nolint:errcheck // The SQLite driver returns a stored row count with no error.
	if n != 1 {
		return sql.ErrNoRows
	}
	if err = auditTx(ctx, tx, s.env, "", Admission{ActorID: actor.ID, ActorName: actor.Name, Remote: actor.Remote, Kind: "secret_delete:" + existing.SecretName}, "succeeded"); err != nil {
		return err
	}
	res, err = tx.ExecContext(ctx, `UPDATE cloudflare_credentials
		SET revision=?, attempt_id=?, current_metadata=NULL, previous_metadata=?
		WHERE env=? AND revision=?`,
		existing.Revision+1, attemptID, previousBlob, s.env, existing.Revision)
	if err != nil {
		return err
	}
	n, _ = res.RowsAffected() //nolint:errcheck // The SQLite driver returns a stored row count with no error.
	if n != 1 {
		return ErrConflict
	}
	return tx.Commit()
}

// FinishCloudflareRetirement clears Previous only when revision and tokenID
// match the stored pending-retirement record, advancing the revision and
// retaining the row after complete detachment.
func (s *Store) FinishCloudflareRetirement(ctx context.Context, actor Actor, revision int64, tokenID string) error {
	if actor.ID == "" {
		return errors.New("actor required")
	}
	if revision <= 0 {
		return errors.New("invalid revision")
	}
	if !validCloudflareText(tokenID, maxCloudflareTextBytes) {
		return errors.New("token ID required")
	}

	tx, err := s.begin(ctx)
	if err != nil {
		return err
	}
	defer tx.Rollback()
	if err = s.checkNoLock(ctx, tx); err != nil {
		return err
	}

	existing, hasRow, err := s.cloudflareCredentialRow(ctx, tx)
	if err != nil {
		return err
	}
	if !hasRow {
		return fmt.Errorf("%w: no managed Cloudflare credential", ErrConflict)
	}
	if existing.Revision != revision {
		return fmt.Errorf("%w: stale Cloudflare credential revision", ErrConflict)
	}
	if existing.Previous == nil {
		return fmt.Errorf("%w: no previous Cloudflare credential to retire", ErrConflict)
	}
	if existing.Previous.ID != tokenID {
		return fmt.Errorf("%w: previous Cloudflare credential ID mismatch", ErrConflict)
	}

	nextSecretName := existing.SecretName
	if existing.Current == nil {
		nextSecretName = ""
	}
	res, err := tx.ExecContext(ctx, `UPDATE cloudflare_credentials
		SET secret_name=?, revision=?, previous_metadata=NULL
		WHERE env=? AND revision=?`,
		nextSecretName, existing.Revision+1, s.env, existing.Revision)
	if err != nil {
		return err
	}
	n, _ := res.RowsAffected() //nolint:errcheck // The SQLite driver returns a stored row count with no error.
	if n != 1 {
		return ErrConflict
	}
	if err = auditTx(ctx, tx, s.env, "", Admission{ActorID: actor.ID, ActorName: actor.Name, Remote: actor.Remote, Kind: "cloudflare_retire:" + existing.SecretName}, "succeeded"); err != nil {
		return err
	}
	return tx.Commit()
}

// CloudflareSecret reads the named secret for trusted Cloudflare credential and
// redaction callers, including managed Cloudflare credentials that ordinary
// Store.Secret refuses.
func (s *Store) CloudflareSecret(ctx context.Context, name string) (SecretInfo, []byte, error) {
	var b []byte
	info := SecretInfo{Name: name}
	if err := s.queryRow(ctx, `SELECT registry,sealed FROM secrets WHERE environment=? AND name=?`, s.env, name).Scan(&info.Registry, &b); err != nil {
		return info, nil, err
	}
	v, err := s.open(secretRecord(name, info.Registry), b)
	return info, v, err
}
