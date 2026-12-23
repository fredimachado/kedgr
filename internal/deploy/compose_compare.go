package deploy

import (
	"context"
	"errors"
	"slices"
	"sort"
	"strings"

	"kedgr/internal/engine"
	"kedgr/internal/manifest"
	"kedgr/internal/reason"

	"github.com/containerd/platforms"
)

// composeExpected is what Compose compares a container with besides its config hash (Compose v5.5.1 mustRecreate).
type composeExpected struct {
	HasImage     bool                            // the service names an image; a build-only service has none and is not compared (the build blocker decides)
	ImageDigest  string                          // the com.docker.compose.image value Compose v5 writes; "" when Docker holds no such image
	ImageID      string                          // the image's inspect ID, which older Compose plugins (v2.39.4) write in that label instead
	ImageVolumes map[string]composeImageIdentity // by mount target, the held images com.docker.compose.image-volume-digest names
	Volumes      []string                        // resolved names of the named volumes the service mounts; anonymous volumes are not listed
	Networks     []string                        // IDs of the existing networks the service attaches to; none for a network_mode service
	ServiceRefs  bool                            // referencedServices names a service, whose container ID Compose hashes in; the guard skips the hash
}

// composeImageIdentity is the two digests a Compose label may name an image by: Digest, the one Compose v5 writes, and
// ID, the inspect ID older plugins (v2.39.4) write.
type composeImageIdentity struct{ Digest, ID string }

// scale returns the number of containers Compose keeps for the service: scale, else deploy.replicas, else 1, as
// compose-go's ServiceConfig.GetScale does.
func (s composeConfigService) scale() int {
	switch {
	case s.Scale != nil:
		return *s.Scale
	case s.Deploy != nil && s.Deploy.Replicas != nil:
		return *s.Deploy.Replicas
	}
	return 1
}

// composeContentDigest is Compose v5.5.1's localContentDigest (images.go:299-336). platform "" means the host default,
// platforms.Default(); otherwise it is parsed, and a malformed pin is an error, as in Compose. With manifest data it
// selects by contentDigestFor. Without manifest data it returns img.ID, satisfied always for the host default and, for a
// pin, only when the flat platform matches it.
func composeContentDigest(img engine.ImageContent, platform string) (digest string, satisfied bool, err error) {
	if platform == "" {
		d, ok := contentDigestFor(img, platforms.Default(), false)
		return d, ok, nil
	}
	p, err := platforms.Parse(platform)
	if err != nil {
		return "", false, err
	}
	d, ok := contentDigestFor(img, platforms.NewMatcher(p), true)
	return d, ok, nil
}

// contentDigestFor is composeContentDigest with the matcher given, so a test can stand in for the host default. pinned
// says whether the caller named a platform; it decides satisfaction on the manifest-less path, as in Compose. With
// manifest data (matchLocalManifest, images.go:338-365): the first available image manifest whose platform match
// accepts; else a lone available image manifest (satisfied only when its platform, or the flat platform when it has no
// image data, matches); else img.ID, unsatisfied.
func contentDigestFor(img engine.ImageContent, match platforms.Matcher, pinned bool) (string, bool) {
	flat := platforms.Platform{OS: img.OS, Architecture: img.Architecture, Variant: img.Variant}
	if len(img.Manifests) == 0 {
		return img.ID, !pinned || match.Match(flat)
	}
	var available []engine.ImageManifest
	for _, m := range img.Manifests {
		if m.Kind == "image" && m.Available {
			available = append(available, m)
		}
	}
	for _, m := range available {
		if m.Platform != nil && match.Match(platforms.Platform{OS: m.Platform.OS, Architecture: m.Platform.Architecture, Variant: m.Platform.Variant}) {
			return m.ID, true
		}
	}
	if len(available) == 1 {
		if available[0].Platform == nil {
			return available[0].ID, match.Match(flat)
		}
		return available[0].ID, false
	}
	return img.ID, false
}

// composeServiceImageDigest is the com.docker.compose.image value Compose writes for a service whose image Docker holds
// (serviceImageDigest, images.go:241-261): for a service pinned to a platform, the digest for that platform when the
// local content satisfies it, else the host default. A pin that platforms.Parse rejects is an error: Compose fails up
// with it for a local image (build.go:247-272), so the plan must not pass it.
func composeServiceImageDigest(img engine.ImageContent, platform string) (string, error) {
	if platform != "" {
		d, ok, err := composeContentDigest(img, platform)
		if err != nil {
			return "", err
		}
		if ok {
			return d, nil
		}
	}
	d, _, _ := composeContentDigest(img, "") //nolint:errcheck // The host default is never parsed, so it cannot fail.
	return d, nil
}

// composeExpectedFor works out one service's expectations from what Docker reported: contents by image reference
// (missing when Docker holds no such image) and network IDs by network key (missing when the network does not exist).
// It makes no calls. Its error is composeServiceImageDigest's.
func composeExpectedFor(svc composeConfigService, cfg composeConfigFile, contents map[string]engine.ImageContent, networkIDs map[string]string) (composeExpected, error) {
	w := composeExpected{HasImage: svc.Image != "", ServiceRefs: len(referencedServices(svc)) > 0}
	if img, ok := contents[svc.Image]; w.HasImage && ok {
		d, err := composeServiceImageDigest(img, svc.Platform)
		if err != nil {
			return composeExpected{}, err
		}
		w.ImageDigest, w.ImageID = d, img.ID
	}
	for _, m := range svc.Volumes {
		switch m.Type {
		case "volume":
			// An anonymous volume has no source and Docker names it; Compose does not compare it (reconcile.go:856, :863),
			// and composePlanIn's host-volume loop skips it the same way.
			if v, ok := cfg.Volumes[m.Source]; m.Source != "" && ok {
				w.Volumes = append(w.Volumes, v.Name)
			}
		case "image":
			// Compose leaves out a source it does not hold (build.go:178-187), but the target is kept here with no known
			// identity, which no label matches: an absent source makes the service diverge rather than look current.
			var id composeImageIdentity
			if img, ok := contents[m.Source]; ok {
				id.Digest, _, _ = composeContentDigest(img, "") //nolint:errcheck // The host default is never parsed, so it cannot fail.
				id.ID = img.ID
			}
			if w.ImageVolumes == nil {
				w.ImageVolumes = map[string]composeImageIdentity{}
			}
			w.ImageVolumes[m.Target] = id
		}
	}
	if svc.NetworkMode == "" {
		for _, key := range sortedKeys(svc.Networks) {
			if id := networkIDs[key]; id != "" {
				w.Networks = append(w.Networks, id)
			}
		}
	}
	sort.Strings(w.Volumes)
	sort.Strings(w.Networks)
	return w, nil
}

// composeExpectations reads, for the configured services, the image contents and network IDs that composeExpectedFor
// needs, and returns its result by service. A 404 leaves the image or network out, as Compose leaves it out. A malformed
// platform pin returns errComposeConfig; any other failure returns errComposePlan.
func (c *Controller) composeExpectations(ctx context.Context, m manifest.Manifest, app string, cfg composeConfigFile) (map[string]composeExpected, error) {
	// The images are the app's server's (4d).
	site, err := c.composeOn(ctx, m, app)
	if err != nil {
		return nil, err
	}
	inspector, ok := site.host.(interface {
		InspectImageContent(context.Context, string) (engine.ImageContent, error)
	})
	if !ok {
		return nil, errComposeUnavailable
	}
	contents := map[string]engine.ImageContent{}
	inspected := map[string]bool{} // also the references Docker does not hold, which contents leaves out
	networkIDs := map[string]string{}
	// A service's networks are its server's (4d, S35-8).
	inspectNetwork := c.appNetworks(m, app)
	var lookup appHostError
	for _, name := range sortedKeys(cfg.Services) {
		svc := cfg.Services[name]
		refs := []string{svc.Image}
		for _, m := range svc.Volumes {
			if m.Type == "image" {
				refs = append(refs, m.Source)
			}
		}
		for _, ref := range refs {
			if ref == "" || inspected[ref] {
				continue
			}
			inspected[ref] = true
			img, err := inspector.InspectImageContent(ctx, ref)
			switch {
			case statusIs(err, 404):
				continue
			case err != nil:
				return nil, site.failure(err, errComposePlan)
			}
			contents[ref] = img
		}
		for _, key := range sortedKeys(svc.Networks) {
			n, ok := cfg.Networks[key]
			if _, seen := networkIDs[key]; !ok || seen || svc.NetworkMode != "" {
				continue
			}
			network, err := inspectNetwork(ctx, n.Name)
			switch {
			case errors.As(err, &lookup):
				return nil, lookup.err
			case statusIs(err, 404):
				networkIDs[key] = ""
			case err != nil:
				return nil, errComposePlan
			default:
				networkIDs[key] = network.ID
			}
		}
	}
	out := map[string]composeExpected{}
	for name, svc := range cfg.Services {
		w, err := composeExpectedFor(svc, cfg, contents, networkIDs)
		if err != nil {
			return nil, errComposeConfig
		}
		out[name] = w
	}
	return out, nil
}

// composeDiverged reports whether Compose, under its default recreate policy, would recreate ctr. That is the case for a
// stale config hash (not compared for a service with service references), an image label or image-volume label that is
// not current, a missing network (running containers only) or a missing named volume.
func composeDiverged(ctr engine.ComposeContainer, hash string, want composeExpected) bool {
	switch {
	case !want.ServiceRefs && ctr.ConfigHash != hash,
		want.HasImage && !imageLabelCurrent(ctr.ImageLabel, want),
		!imageVolumesCurrent(ctr.ImageVolumeLabel, want.ImageVolumes):
		return true
	case ctr.State == "running" && !containsAll(ctr.Networks, want.Networks):
		return true
	}
	return !containsAll(ctr.Volumes, want.Volumes)
}

// imageLabelCurrent reports whether a container's com.docker.compose.image label names the image Docker holds now. What
// Compose writes there depends on the plugin: v5.5.1 writes the platform manifest digest it selects, v2.39.4 the image's
// inspect ID. Both come from the current image, so a match on either cannot hide an image change, and no table of
// plugin versions is needed. With no such image held, no label is current.
func imageLabelCurrent(label string, want composeExpected) bool {
	return want.ImageDigest != "" && (label == want.ImageDigest || label == want.ImageID)
}

// imageVolumesCurrent reports whether a container's com.docker.compose.image-volume-digest label, TARGET=DIGEST entries
// joined by ",", names exactly the mount targets of want, each by the current image's Compose v5 digest or inspect ID,
// as imageLabelCurrent accepts either. A missing label where an image mount exists is not current, and neither is a
// target whose source Docker does not hold.
func imageVolumesCurrent(label string, want map[string]composeImageIdentity) bool {
	if label == "" {
		return len(want) == 0
	}
	entries := strings.Split(label, ",")
	if len(entries) != len(want) {
		return false
	}
	seen := map[string]bool{}
	for _, e := range entries {
		i := strings.LastIndex(e, "=")
		if i < 0 {
			return false
		}
		target, value := e[:i], e[i+1:]
		w, ok := want[target]
		if !ok || seen[target] || w.Digest == "" || value != w.Digest && value != w.ID {
			return false
		}
		seen[target] = true
	}
	return true
}

// containsAll reports whether have holds every value of want.
func containsAll(have, want []string) bool {
	for _, w := range want {
		if !slices.Contains(have, w) {
			return false
		}
	}
	return true
}

func statefulScaleBlocker(app, service string, from, to int) reason.Reason {
	return reason.StatefulScaleDown(app, service, from, to)
}

// errComposeGuard fails a guarded up whose result differs from what Compose was told to keep.
var errComposeGuard = reason.Fixed(reason.ComposeStatefulGuard)

// composeChecked is what composePlanIn read and decided: the public plan, and what a guarded up is checked against.
type composeChecked struct {
	Plan       ComposePlan
	Blockers   []reason.Reason
	Difference reason.Reason             // what an adoption would change first, zero for nothing
	Secrets    composeSecrets            // what nothing shown of Config may hold
	Guarded    bool                      // composeInputs.guarded() && !Adopt: up must not replace or remove a container
	Config     composeConfigFile         // the staged file's configuration, to read the expectations again after up
	Hashes     map[string]string         // service -> config hash the staged file asks for, references resolved by composeRefHashes when it could
	Containers []engine.ComposeContainer // the project's containers when it was planned
	Site       composeSite               // where the app's Compose commands run
}

// composeGuardHolds reports whether a guarded up left the project as Compose was told to: every container the plan saw
// is still there under the same ID, no container of a configured service diverges from the file by composeDiverged,
// and no container of an unconfigured service remains. One-off containers are ignored.
func composeGuardHolds(before, after []engine.ComposeContainer, hashes map[string]string, want map[string]composeExpected) bool {
	present := map[string]bool{}
	for _, ctr := range after {
		if ctr.OneOff {
			continue
		}
		present[ctr.ID] = true
		w, configured := want[ctr.Service]
		if !configured || composeDiverged(ctr, hashes[ctr.Service], w) {
			return false
		}
	}
	for _, ctr := range before {
		if !ctr.OneOff && !present[ctr.ID] {
			return false
		}
	}
	return true
}
