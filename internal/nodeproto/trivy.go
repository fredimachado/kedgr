package nodeproto

import "time"

// TrivyPath is the node's authenticated Trivy ownership-exchange and report endpoint (protocol 3).
const TrivyPath = "/kedgr-node/v1/trivy"

type TrivyWorkload struct {
	Project     string `json:"project"`
	Environment string `json:"environment"`
	App         string `json:"app"`
	Role        string `json:"role"`
	Kind        string `json:"kind"`
}

type TrivyOwner struct {
	Workload       TrivyWorkload `json:"workload"`
	ServiceID      string        `json:"service_id,omitempty"`
	ServiceName    string        `json:"service_name,omitempty"`
	ComposeProject string        `json:"compose_project,omitempty"`
}

type TrivyRequest struct {
	Server string       `json:"server"`
	NodeID string       `json:"node_id"`
	Owners []TrivyOwner `json:"owners"`
}

type TrivyFinding struct {
	Advisory  string `json:"advisory"`
	Package   string `json:"package"`
	Installed string `json:"installed"`
	Fixed     string `json:"fixed,omitempty"`
	Severity  string `json:"severity"`
}

type TrivyImage struct {
	ID       string          `json:"id"`
	Owners   []TrivyWorkload `json:"owners"`
	Findings []TrivyFinding  `json:"findings"`
}

type TrivyReport struct {
	Version       int          `json:"version"`
	Server        string       `json:"server"`
	NodeID        string       `json:"node_id"`
	Slot          time.Time    `json:"slot"`
	Finished      time.Time    `json:"finished"`
	Next          time.Time    `json:"next"`
	ScheduledNext time.Time    `json:"scheduled_next,omitzero"`
	LastSuccess   time.Time    `json:"last_success"`
	Status        string       `json:"status"`
	Reason        string       `json:"reason,omitempty"`
	Images        []TrivyImage `json:"images"`
}

type TrivyPair struct {
	Workload TrivyWorkload `json:"workload"`
	ImageID  string        `json:"image_id"`
}

type TrivyInventory struct {
	Server     string      `json:"server"`
	NodeID     string      `json:"node_id"`
	ObservedAt time.Time   `json:"observed_at"`
	Pairs      []TrivyPair `json:"pairs"`
}

type TrivyResponse struct {
	Report    TrivyReport    `json:"report"`
	Inventory TrivyInventory `json:"inventory"`
}
