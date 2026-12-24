package api

import "kedgr/internal/manifest"

// DeployRequest is the full request for deploy and related operations.
type DeployRequest struct {
	App             string `json:"app"`
	Version         string `json:"version"`
	VersionTag      string `json:"version_tag,omitempty"`
	ExpectedApplied *int64 `json:"expected_applied,omitempty"`
	Commit          string `json:"commit"`
	// Modified marks a deploy from a checkout whose manifest or Compose files have local changes, so Commit does not hold
	// what is deployed. A protected environment refuses it.
	Modified      bool              `json:"modified,omitempty"`
	RequestID     string            `json:"request_id"`
	Manifest      manifest.Manifest `json:"manifest"`
	DryRun        bool              `json:"dry_run,omitempty"`
	Adopt         bool              `json:"adopt,omitempty"`
	Kind          string            `json:"kind,omitempty"`
	TargetRelease int64             `json:"target_release,omitempty"`
	Role          string            `json:"role,omitempty"`
	Replicas      *int              `json:"replicas,omitempty"`
	// CurrentReplicas makes a scale refuse unless the role is configured for this many replicas. Nil: no check.
	CurrentReplicas *int     `json:"current_replicas,omitempty"`
	RevertSchema    bool     `json:"revert_schema,omitempty"`
	Command         []string `json:"command,omitempty"`
	// Service names the Compose service an exec runs in. It may be left out when the app has one service.
	Service string `json:"service,omitempty"`
	// Timeout is the time limit of a run, such as "30m". Empty means the default.
	Timeout string `json:"timeout,omitempty"`
	// ReplaceExisting takes over routes and DNS records that Kedgr did not create. It needs administrator access.
	ReplaceExisting bool `json:"replace_existing,omitempty"`
	// ComposeFile is the Compose file of a Compose app deploy. The CLI reads it from the manifest directory.
	ComposeFile string `json:"compose_file,omitempty"`
	// AllowRecreate lets a Compose deploy or rollback recreate or remove services of a stateful app, and lets a removal take
	// down a stateful Compose app. It needs administrator access.
	AllowRecreate bool `json:"allow_recreate,omitempty"`
	// Volumes makes a removal or a destroy delete the volumes of the apps too. Without it every volume stays.
	Volumes bool `json:"volumes,omitempty"`
	// Confirm is the environment name a destroy must repeat, so it cannot be sent by accident. Tunnel makes a destroy delete
	// the Cloudflare tunnel too, when it is clean.
	Confirm string `json:"confirm,omitempty"`
	Tunnel  bool   `json:"tunnel,omitempty"`
	// RestoreKey is the object key of the backup a restore reads, and RestoreInto the name of the new volume it fills.
	RestoreKey  string `json:"restore_key,omitempty"`
	RestoreInto string `json:"restore_into,omitempty"`
	// KeepVersion deploys the version the app runs now: the digest and tag of its applied release. It is for an image app and
	// excludes Version. The new manifest is applied as in any deploy.
	KeepVersion bool `json:"keep_version,omitempty"`
	// KeepDigest is the digest the client saw applied when it asked to keep the version. With KeepVersion the agent refuses the
	// deploy when the app's applied release has another digest by the time it resolves the version. Empty: no check.
	KeepDigest string `json:"keep_digest,omitempty"`
}

// CompactActionRequest is the body the TUI sends for restart and rollback.
type CompactActionRequest struct {
	App           string `json:"app"`
	DryRun        bool   `json:"dry_run"`
	RequestID     string `json:"request_id"`
	Role          string `json:"role,omitempty"`
	TargetRelease *int64 `json:"target_release,omitempty"`
}
