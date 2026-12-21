package manifest

import "strings"

// ServerFacts is the set of observed properties of one candidate server passed to Admit.
type ServerFacts struct {
	Name    string
	Labels  map[string]string
	Several bool
	Arch    string
	Docker  DockerBuild
	Held    map[string]string
}

// DockerBuild identifies a server's Docker Engine build. An empty Version means the build could not be read.
type DockerBuild struct {
	Version, Commit, Platform string
}

// Requirement is one placement or eligibility requirement evaluated by Admit. The set is closed.
type Requirement interface {
	requirement()
}

// DataPlacement requires that data in a multi-server cluster is pinned to a named server.
type DataPlacement struct {
	HasData, Pinned bool
}

// DataOn requires that a proposed server matches the exact server already holding the data.
type DataOn struct {
	Server string
}

// CopyVolume requires that a destination volume either is absent or carries a discard claim matching its observed attempt.
type CopyVolume struct {
	Name, DiscardAttempt string
}

// SupportedCPU requires a canonical Kedgr-supported CPU architecture.
type SupportedCPU struct{}

// SameDocker requires that the server's Docker build matches the agent's readable build.
type SameDocker struct {
	Agent DockerBuild
}

func (DataPlacement) requirement() {}
func (DataOn) requirement()        {}
func (CopyVolume) requirement()    {}
func (SupportedCPU) requirement()  {}
func (SameDocker) requirement()    {}

// Reason explains why Admit refused a Requirement against a candidate server. The set is closed.
type Reason interface {
	reason()
}

// PlacementFault classifies a non-label admission refusal.
type PlacementFault uint8

const (
	WrongServer PlacementFault = iota + 1
	DataNeedsServer
	DataElsewhere
	VolumeInTheWay
	UnsupportedCPU
	DockerUnreadable
	AgentDockerUnreadable
	DockerMismatch
	InvalidRequirement
)

// MissingLabels lists every required node label pair in key order that the candidate did not satisfy.
type MissingLabels []LabelPair

func (PlacementFault) reason() {}
func (MissingLabels) reason()  {}

// Admit decides whether have satisfies want, returning nil on admission or a typed Reason on refusal.
func Admit(want Requirement, have ServerFacts) Reason {
	switch w := want.(type) {
	case Anywhere, OnServer, OnLabels, EveryServer:
		where := w.(Where)
		pairs := where.NodeLabels().Pairs()
		for _, p := range pairs {
			if !ValidNodeLabel(p.Key, p.Value) {
				return InvalidRequirement
			}
		}
		if pin, ok := w.(OnServer); ok && pin.Server != have.Name {
			return WrongServer
		}
		var missing MissingLabels
		for _, p := range pairs {
			got, ok := have.Labels[p.Key]
			if !ok || !strings.EqualFold(got, p.Value) {
				missing = append(missing, p)
			}
		}
		if len(missing) != 0 {
			return missing
		}
		return nil
	case DataPlacement:
		if w.HasData && have.Several && !w.Pinned {
			return DataNeedsServer
		}
		return nil
	case DataOn:
		if w.Server != have.Name {
			return DataElsewhere
		}
		return nil
	case CopyVolume:
		attempt, ok := have.Held[w.Name]
		if !ok {
			return nil
		}
		if w.DiscardAttempt == "" || attempt != w.DiscardAttempt {
			return VolumeInTheWay
		}
		return nil
	case SupportedCPU:
		switch have.Arch {
		case "amd64", "arm64":
			return nil
		default:
			return UnsupportedCPU
		}
	case SameDocker:
		if have.Docker.Version == "" {
			return DockerUnreadable
		}
		if w.Agent.Version == "" {
			return AgentDockerUnreadable
		}
		if have.Docker != w.Agent {
			return DockerMismatch
		}
		return nil
	default:
		return InvalidRequirement
	}
}

// Constraints formats where's projected node labels as Swarm node-label equality constraints in key order.
func Constraints(where Where) []string {
	if where == nil {
		return nil
	}
	var constraints []string
	for _, p := range where.NodeLabels().Pairs() {
		constraints = append(constraints, "node.labels."+p.Key+"=="+p.Value)
	}
	return constraints
}
