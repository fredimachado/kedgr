// Package trivyscan discovers local running Kedgr-managed images and reconciles
// pre-scan and post-scan inventories.
package trivyscan

import (
	"cmp"
	"context"
	"errors"
	"regexp"
	"slices"

	"kedgr/internal/dockername"
	"kedgr/internal/engine"
	"kedgr/internal/scope"
	"kedgr/internal/trivy"
)

// Docker is the local Docker Engine subset required to discover running images.
type Docker interface {
	InventoryContainers(context.Context) ([]engine.InventoryContainer, error)
	InspectContainer(context.Context, string) (engine.ContainerSnapshot, error)
	InspectImage(context.Context, string) (engine.Image, error)
}

var _ Docker = (engine.Host)(nil)

// Target is one immutable local image ID and every running workload that uses it.
type Target struct {
	ImageID string
	Owners  []trivy.Workload
}

// Inventory discovers running managed workload-image pairs on one server.
type Inventory struct {
	Docker    Docker
	Ownership func(context.Context) (trivy.Ownership, error)
	Committed func(string) (bool, error)
}

var (
	errInventoryUnavailable = errors.New("trivy inventory unavailable")
	errOwnershipUnavailable = errors.New("ownership unavailable")
	errInvalidInventory     = errors.New("invalid trivy inventory")
	imageDigest             = regexp.MustCompile(`^sha256:[a-f0-9]{64}$`)
)

// Current inspects the server's local Docker Engine and returns the distinct
// running (workload, immutable image ID) pairs admitted by Ownership.
func (i Inventory) Current(ctx context.Context) (trivy.InventorySnapshot, error) {
	if i.Docker == nil || i.Ownership == nil {
		return trivy.InventorySnapshot{}, errInventoryUnavailable
	}
	ownership, err := i.Ownership(ctx)
	if err != nil {
		return trivy.InventorySnapshot{}, errOwnershipUnavailable
	}
	if trivy.ValidateOwnership(ownership) != nil {
		return trivy.InventorySnapshot{}, errInvalidInventory
	}

	swarmByID := map[string]trivy.Owner{}
	composeByProject := map[string]trivy.Owner{}
	for _, owner := range ownership.Owners {
		switch owner.Workload.Kind {
		case "image":
			swarmByID[owner.ServiceID] = owner
		case "compose":
			if i.Committed != nil {
				ok, cerr := i.Committed(owner.ComposeProject)
				if cerr != nil {
					return trivy.InventorySnapshot{}, errInvalidInventory
				}
				if !ok {
					continue
				}
			}
			composeByProject[owner.ComposeProject] = owner
		}
	}

	containers, err := i.Docker.InventoryContainers(ctx)
	if err != nil {
		return trivy.InventorySnapshot{}, errInventoryUnavailable
	}
	if containers == nil {
		return trivy.InventorySnapshot{}, errInvalidInventory
	}

	seenPairs := map[trivy.RunningPair]bool{}
	verifiedImages := map[string]bool{}
	for _, c := range containers {
		if !dockername.Valid(c.ID) || c.State == "" {
			return trivy.InventorySnapshot{}, errInvalidInventory
		}
		if c.State != "running" {
			continue
		}
		w, ok := matchContainer(c.Labels, swarmByID, composeByProject)
		if !ok {
			continue
		}
		snap, err := i.Docker.InspectContainer(ctx, c.ID)
		if err != nil {
			return trivy.InventorySnapshot{}, errInventoryUnavailable
		}
		if snap.ID != c.ID || snap.State == "" || snap.Running != (snap.State == "running") {
			return trivy.InventorySnapshot{}, errInvalidInventory
		}
		if !snap.Running {
			continue
		}
		inspectedW, ok := matchContainer(snap.Labels, swarmByID, composeByProject)
		if !ok || inspectedW != w {
			return trivy.InventorySnapshot{}, errInvalidInventory
		}
		if !imageDigest.MatchString(snap.ImageID) {
			return trivy.InventorySnapshot{}, errInvalidInventory
		}
		if c.ImageID != "" && c.ImageID != snap.ImageID {
			return trivy.InventorySnapshot{}, errInvalidInventory
		}
		if !verifiedImages[snap.ImageID] {
			img, err := i.Docker.InspectImage(ctx, snap.ImageID)
			if err != nil {
				return trivy.InventorySnapshot{}, errInventoryUnavailable
			}
			if img.ID != snap.ImageID {
				return trivy.InventorySnapshot{}, errInvalidInventory
			}
			verifiedImages[snap.ImageID] = true
		}
		seenPairs[trivy.RunningPair{Workload: w, ImageID: snap.ImageID}] = true
	}

	pairs := make([]trivy.RunningPair, 0, len(seenPairs))
	for pair := range seenPairs {
		pairs = append(pairs, pair)
	}
	slices.SortFunc(pairs, comparePair)

	now := trivy.Now()
	snapshot := trivy.InventorySnapshot{
		Server:     ownership.Server,
		NodeID:     ownership.NodeID,
		ObservedAt: now,
		Pairs:      pairs,
	}
	if trivy.ValidateInventory(snapshot, now) != nil {
		return trivy.InventorySnapshot{}, errInvalidInventory
	}
	return snapshot, nil
}

// Targets groups current running pairs by immutable local image ID with sorted
// distinct owners.
func Targets(current trivy.InventorySnapshot) []Target {
	byImage := map[string]map[trivy.Workload]bool{}
	for _, p := range current.Pairs {
		owners := byImage[p.ImageID]
		if owners == nil {
			owners = map[trivy.Workload]bool{}
			byImage[p.ImageID] = owners
		}
		owners[p.Workload] = true
	}
	out := make([]Target, 0, len(byImage))
	for id, ownerSet := range byImage {
		owners := make([]trivy.Workload, 0, len(ownerSet))
		for w := range ownerSet {
			owners = append(owners, w)
		}
		slices.SortFunc(owners, compareWorkload)
		out = append(out, Target{ImageID: id, Owners: owners})
	}
	slices.SortFunc(out, func(a, b Target) int { return cmp.Compare(a.ImageID, b.ImageID) })
	return out
}

// Reconcile keeps only scanned image assessments whose (workload, image ID)
// pairs were present both before and after scanning.
func Reconcile(before, after trivy.InventorySnapshot, scanned []trivy.Image) ([]trivy.Image, error) {
	if before.Server != after.Server || before.NodeID != after.NodeID ||
		before.ObservedAt.IsZero() || after.ObservedAt.IsZero() || after.ObservedAt.Before(before.ObservedAt) {
		return nil, errInvalidInventory
	}
	if trivy.ValidateInventory(before, after.ObservedAt) != nil || trivy.ValidateInventory(after, after.ObservedAt) != nil {
		return nil, errInvalidInventory
	}

	inBefore := make(map[trivy.RunningPair]bool, len(before.Pairs))
	for _, p := range before.Pairs {
		inBefore[p] = true
	}
	stable := make(map[trivy.RunningPair]bool, len(after.Pairs))
	for _, p := range after.Pairs {
		if inBefore[p] {
			stable[p] = true
		}
	}

	seenImages := make(map[string]bool, len(scanned))
	out := make([]trivy.Image, 0, len(scanned))
	for _, im := range scanned {
		if !imageDigest.MatchString(im.ID) || seenImages[im.ID] || im.Findings == nil {
			return nil, errInvalidInventory
		}
		seenImages[im.ID] = true
		ownerSet := map[trivy.Workload]bool{}
		for _, w := range im.Owners {
			if stable[trivy.RunningPair{Workload: w, ImageID: im.ID}] {
				ownerSet[w] = true
			}
		}
		if len(ownerSet) == 0 {
			continue
		}
		owners := make([]trivy.Workload, 0, len(ownerSet))
		for w := range ownerSet {
			owners = append(owners, w)
		}
		slices.SortFunc(owners, compareWorkload)
		out = append(out, trivy.Image{
			ID:       im.ID,
			Owners:   owners,
			Findings: slices.Clone(im.Findings),
		})
	}
	slices.SortFunc(out, func(a, b trivy.Image) int { return cmp.Compare(a.ID, b.ID) })
	return out, nil
}

func matchContainer(labels map[string]string, swarmByID, composeByProject map[string]trivy.Owner) (trivy.Workload, bool) {
	if labels["kedgr.helper"] != "" || labels["kedgr.oneoff"] != "" || labels["kedgr.job"] != "" || labels["kedgr.backup"] != "" {
		return trivy.Workload{}, false
	}
	svcID := labels["com.docker.swarm.service.id"]
	cmpProj := labels["com.docker.compose.project"]
	if svcID != "" && cmpProj != "" {
		return trivy.Workload{}, false
	}
	if svcID != "" {
		owner, ok := swarmByID[svcID]
		if !ok {
			return trivy.Workload{}, false
		}
		if labels["com.docker.swarm.service.name"] != owner.ServiceName || !dockername.Valid(labels["com.docker.swarm.task.id"]) {
			return trivy.Workload{}, false
		}
		if !consistentKedgrLabels(labels, owner.Workload, true) {
			return trivy.Workload{}, false
		}
		return owner.Workload, true
	}
	if cmpProj != "" {
		owner, ok := composeByProject[cmpProj]
		if !ok {
			return trivy.Workload{}, false
		}
		svc := labels["com.docker.compose.service"]
		if !dockername.Valid(svc) || (owner.Workload.Role != "" && owner.Workload.Role != svc) {
			return trivy.Workload{}, false
		}
		if oneOff, has := labels["com.docker.compose.oneoff"]; has && oneOff != "False" {
			return trivy.Workload{}, false
		}
		if !consistentKedgrLabels(labels, owner.Workload, false) {
			return trivy.Workload{}, false
		}
		return trivy.Workload{
			Project:     owner.Workload.Project,
			Environment: owner.Workload.Environment,
			App:         owner.Workload.App,
			Role:        svc,
			Kind:        "compose",
		}, true
	}
	return trivy.Workload{}, false
}

func consistentKedgrLabels(labels map[string]string, w trivy.Workload, checkRole bool) bool {
	proj, hasProj := labels[scope.LabelProject]
	env, hasEnv := labels[scope.LabelEnvironment]
	if checkRole {
		if hasProj && proj != w.Project || hasEnv && env != w.Environment {
			return false
		}
	} else if hasProj != hasEnv || hasProj && (proj != w.Project || env != w.Environment) {
		return false
	}
	if app, hasApp := labels["kedgr.app"]; hasApp && app != w.App {
		return false
	}
	if checkRole {
		if role, hasRole := labels["kedgr.role"]; hasRole && role != w.Role {
			return false
		}
	}
	return true
}

func compareWorkload(a, b trivy.Workload) int {
	return cmp.Or(
		cmp.Compare(a.Project, b.Project),
		cmp.Compare(a.Environment, b.Environment),
		cmp.Compare(a.App, b.App),
		cmp.Compare(a.Role, b.Role),
		cmp.Compare(a.Kind, b.Kind),
	)
}

func comparePair(a, b trivy.RunningPair) int {
	return cmp.Or(compareWorkload(a.Workload, b.Workload), cmp.Compare(a.ImageID, b.ImageID))
}
