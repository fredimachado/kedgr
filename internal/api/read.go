package api

import (
	"kedgr/internal/logs"
	"kedgr/internal/manifest"
	"kedgr/internal/metrics"
	"kedgr/internal/session"
	"time"
)

type AgentInfo struct {
	EffectiveProtected *bool  `json:"effective_protected"`
	Environment        string `json:"environment"`
	Hostname           string `json:"hostname"`
	Project            string `json:"project"`
	Protected          bool   `json:"protected"`
	Version            string `json:"version"`
}
type DockerDisk struct {
	LayersSize int64 `json:"LayersSize"`
	Images     []struct {
		Size       int64 `json:"Size"`
		SharedSize int64 `json:"SharedSize"`
		Containers int64 `json:"Containers"`
	} `json:"Images"`
	Containers []struct {
		SizeRw int64 `json:"SizeRw"`
	} `json:"Containers"`
	Volumes []struct {
		UsageData struct {
			Size     int64 `json:"Size"`
			RefCount int64 `json:"RefCount"`
		} `json:"UsageData"`
	} `json:"Volumes"`
	BuildCache []struct {
		Size  int64 `json:"Size"`
		InUse bool  `json:"InUse"`
	} `json:"BuildCache"`
}
type DiskUsage struct {
	Docker       DockerDisk      `json:"docker"`
	DockerStatus string          `json:"docker_status"`
	Host         []metrics.Mount `json:"host"`
	HostError    string          `json:"host_error,omitempty"`
	HostStatus   string          `json:"host_status"`
}
type CheckState struct {
	Detail string    `json:"detail"`
	Name   string    `json:"name"`
	Since  time.Time `json:"since"`
	State  string    `json:"state"`
}

// Server is one server of the agent's Swarm cluster, as GET .../servers lists it. Name is the name ServerNames gives its node,
// so a node whose label or hostname is ambiguous is listed under its node ID prefix. Tasks counts the running tasks of the
// asking environment on it.
type Server struct {
	Name         string            `json:"name"`
	Role         string            `json:"role"`
	Agent        bool              `json:"agent"`
	Address      string            `json:"address"`
	State        string            `json:"state"`
	Availability string            `json:"availability"`
	Tasks        int               `json:"tasks"`
	Labels       map[string]string `json:"labels"`
	// Node is how the server's kedgr node answers, one of agent (the agent's own server, which has none), current,
	// behind (one protocol behind the agent), unregistered, unreachable, refused, mismatch and unsupported.
	Node string `json:"node"`
}

type ClusterCheckState struct {
	Server string    `json:"server"`
	Name   string    `json:"name"`
	State  string    `json:"state"`
	Detail string    `json:"detail"`
	Since  time.Time `json:"since"`
}
type AlertChannel struct {
	Channel string `json:"channel"`
	OK      bool   `json:"ok"`
	Error   string `json:"error,omitempty"`
}
type AlertTestResult struct {
	Channels []AlertChannel `json:"channels"`
}
type ImageTagsRequest struct {
	Manifest manifest.Manifest `json:"manifest"`
	App      string            `json:"app"`
}
type TunnelStatus struct {
	Name        string `json:"name"`
	ID          string `json:"id"`
	Status      string `json:"status,omitempty"`
	Connections int    `json:"connections"`
}
type RoleStatus struct {
	Role    string `json:"role"`
	Service string `json:"service"`
	Running int    `json:"running"`
	Desired int    `json:"desired"`
}
type RouteStatus struct {
	Hostname string `json:"hostname"`
	App      string `json:"app"`
	Role     string `json:"role"`
	Target   string `json:"target"`
	DNS      string `json:"dns,omitempty"`
	// Access is the Access policy of the route's recorded application, and AccessSession the session it was given. Both are
	// empty for a public route.
	Access        string `json:"access,omitempty"`
	AccessSession string `json:"access_session,omitempty"`
}
type IngressStatus struct {
	Configured bool          `json:"configured"`
	Tunnel     *TunnelStatus `json:"tunnel,omitempty"`
	Cloudflare string        `json:"cloudflare,omitempty"`
	Connector  []RoleStatus  `json:"connector"`
	Routes     []RouteStatus `json:"routes"`
	Problems   []string      `json:"problems,omitempty"`
	// While a hostname is meant to be protected, AccessSession is the session Kedgr last gave the Access applications,
	// empty before the first one, and GlobalSession the account's global session as Cloudflare reports it, or
	// "unavailable" when it cannot be read. GlobalSessionShorter says the global session ends first. All three are empty
	// otherwise.
	AccessSession        string `json:"access_session,omitempty"`
	GlobalSession        string `json:"global_session,omitempty"`
	GlobalSessionShorter bool   `json:"global_session_shorter,omitempty"`
}
type SessionRequest = session.Request
type StatsSample = metrics.Sample
type LogRecord = logs.Record

// LogRecordText preserves timestamps that older agents returned as arbitrary text.
type LogRecordText = logs.Row[string]
type LogDone struct {
	Complete bool `json:"complete"`
}

type StatsContainer = metrics.Container
