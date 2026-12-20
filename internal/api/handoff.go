package api

import (
	"net/netip"
	"time"
)

// ValidAgentAddr reports whether s is an agent's listen address as a move records it: ADDRESS:PORT that
// netip.ParseAddrPort accepts and writes back unchanged, with no zone and a port other than 0. Only a valid address is
// stored, so only a valid one reaches a doctor, gate or refusal text.
func ValidAgentAddr(s string) bool {
	ap, err := netip.ParseAddrPort(s)
	return err == nil && ap.String() == s && ap.Addr().Zone() == "" && ap.Port() != 0
}

// HandoffCaller is who asked for a handoff status: the token's scope, whether it is an agent token, and where it is defined.
type HandoffCaller struct {
	Scope  string `json:"scope"`
	Agent  bool   `json:"agent"`
	Origin string `json:"origin"` // "config" or "state"
}

// HandoffStatus is GET handoff: the environment's move, if any, and what it would move.
type HandoffStatus struct {
	Phase       string                `json:"phase,omitempty"` // "" when there is no row
	Side        string                `json:"side,omitempty"`
	Attempt     string                `json:"attempt,omitempty"`
	From        string                `json:"from,omitempty"`
	To          string                `json:"to,omitempty"`
	Since       *time.Time            `json:"since,omitempty"`
	Receipt     string                `json:"receipt,omitempty"`   // base64; only on a moved source
	Completed   bool                  `json:"completed,omitempty"` // the row holds a completion of its own attempt
	KeyID       string                `json:"key_id"`
	Network     string                `json:"network"`
	Protected   bool                  `json:"protected"`
	PinsChecked bool                  `json:"pins_checked,omitempty"` // the agent reports each app's placement.server and placement.labels requirements
	Caller      HandoffCaller         `json:"caller"`
	Apps        []HandoffAppStatus    `json:"apps"`
	Volumes     []HandoffVolumeStatus `json:"volumes"`
}

// HandoffPlacementLabels is the node labels one role (or the managed connector, with Role "") of an app's handoff
// target release requires via placement.labels or placement.every_server with labels.
type HandoffPlacementLabels struct {
	Role   string            `json:"role,omitempty"`
	Labels map[string]string `json:"labels"`
}

// HandoffAppStatus is one app of a move: the release recorded at park, and how far it has come.
type HandoffAppStatus struct {
	Name      string                   `json:"name"`
	Release   int64                    `json:"release"`          // the release recorded at park
	Target    int64                    `json:"target,omitempty"` // the release a handoff start runs
	Compose   bool                     `json:"compose"`
	Stateful  bool                     `json:"stateful,omitempty"`
	Pulled    bool                     `json:"pulled,omitempty"`
	Done      bool                     `json:"done"`
	Running   bool                     `json:"running,omitempty"`
	Restarted bool                     `json:"restarted,omitempty"`
	Reconcile string                   `json:"reconcile,omitempty"`
	Startable bool                     `json:"startable"`
	Reason    string                   `json:"reason,omitempty"`  // fixed text
	Servers   []string                 `json:"servers,omitempty"` // placement.server names of the release a handoff start runs
	Labels    []HandoffPlacementLabels `json:"labels,omitempty"`  // placement.labels requirements of the release a handoff start runs
}

// HandoffVolumeStatus is one volume a move copies.
type HandoffVolumeStatus struct {
	Name    string `json:"name"`
	Movable bool   `json:"movable"`
	Reason  string `json:"reason,omitempty"`
	Status  string `json:"status,omitempty"` // "", importing, done, purged, foreign
	Size    int64  `json:"size,omitempty"`
	SHA256  string `json:"sha256,omitempty"`
}

// HandoffImages is GET handoff/images: whether a move can reproduce each applied app on the target, read live.
type HandoffImages struct {
	Apps []HandoffAppImages `json:"apps"`
}

// HandoffAppImages is one app of HandoffImages. Reason is fixed text when the app is not reproducible.
type HandoffAppImages struct {
	Name         string `json:"name"`
	Reproducible bool   `json:"reproducible"`
	Reason       string `json:"reason,omitempty"`
}

// HandoffPark is POST handoff/park: stop the environment for a move from the agent at From to the one at To.
type HandoffPark struct {
	From      string `json:"from"`
	To        string `json:"to"`
	RequestID string `json:"request_id"`
}

// HandoffPull is POST handoff/images/pull: pull the images of the move Attempt on its parked target, as an operation.
type HandoffPull struct {
	Attempt   string `json:"attempt"`
	RequestID string `json:"request_id"`
}

// HandoffStart is POST handoff/apps/{app}/start: start the recorded app again at its target release ReleaseID for the
// move Attempt, as an operation. A resend after a transport error carries the same RequestID.
type HandoffStart struct {
	Attempt   string `json:"attempt"`
	ReleaseID int64  `json:"release_id"`
	RequestID string `json:"request_id"`
}

// HandoffDone is POST handoff/apps/{app}/done: mark the recorded app started for the move Attempt, by Operation, the
// handoff start that restarted it, or with Operation "" because it runs already.
type HandoffDone struct {
	Attempt   string `json:"attempt"`
	Operation string `json:"operation"`
}

// HandoffSealed carries a sealed proof of a move as the server that issued it stores it: an inventory, a receipt or a
// completion. Only the peer it is meant for opens it.
type HandoffSealed struct {
	Seal []byte `json:"seal"`
}

// HandoffComplete is POST handoff/complete: store on the source the target's Completion of the move Attempt.
type HandoffComplete struct {
	Attempt    string `json:"attempt"`
	Completion []byte `json:"completion"`
}

// HandoffRetire is POST handoff/retire: the source's fence for the move Attempt, given the target's Inventory.
type HandoffRetire struct {
	Attempt   string `json:"attempt"`
	Inventory []byte `json:"inventory"`
}

// HandoffActivate is POST handoff/activate: the target takes over for the move Attempt, given the source's Receipt.
type HandoffActivate struct {
	Attempt string `json:"attempt"`
	Receipt []byte `json:"receipt"`
}

// HandoffAttempt names the move a request acts on: resume, and later discard and purge.
type HandoffAttempt struct {
	Attempt string `json:"attempt"`
}

// HandoffImportStart is the request body of a volume import's upgrade: the move the bytes belong to. The client sends the
// attempt it verified on the target, and the agent refuses any other.
type HandoffImportStart struct {
	Attempt string `json:"attempt"`
}

// HandoffImportEnd is the CloseStdin frame of a volume import: the size and SHA-256 of the archive the client sent. The
// agent keeps the volume only when what it received matches.
type HandoffImportEnd struct {
	Size   int64  `json:"size"`
	SHA256 string `json:"sha256"`
}

// The headers of GET handoff/state's answer: the id of the key the state snapshot is sealed with, and the snapshot's
// SHA-256 as 64 hex digits.
const (
	HandoffKeyIDHeader  = "Kedgr-Key-Id"
	HandoffSHA256Header = "Kedgr-Sha256"
)
