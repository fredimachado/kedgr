package cfoauth

import "kedgr/internal/version"

const (
	// ProductionClientID is the public Cloudflare OAuth client ID used by release builds.
	ProductionClientID = "a9dab8c40f80a026dbd6e85ae4af999f"
	// DevelopmentClientID is the public Cloudflare OAuth client ID used by development builds.
	DevelopmentClientID = "4d57d89324b4ae9ba33877926986badf"
)

// Identity identifies the Cloudflare OAuth public client and its dedicated OS credential service.
type Identity struct {
	ClientID, Service string
}

// BuildIdentity returns the Cloudflare OAuth client identity for this build. Release-stamped
// builds (including release candidates) use the production client; development builds use the
// development client. No environment variable can override this selection.
func BuildIdentity() Identity {
	if version.Release() {
		return Identity{
			ClientID: ProductionClientID,
			Service:  ServiceName("prod", ProductionClientID),
		}
	}
	return Identity{
		ClientID: DevelopmentClientID,
		Service:  ServiceName("dev", DevelopmentClientID),
	}
}
