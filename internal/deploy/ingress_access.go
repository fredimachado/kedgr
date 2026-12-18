package deploy

import (
	"kedgr/internal/cloudflare"
	"kedgr/internal/state"
)

// ingressWork is everything one ingress pass would do: the public plan, the tunnel configuration it would write before
// Access guards are resolved, the DNS steps and the Access work. Planning builds it without writing; apply writes it.
type ingressWork struct {
	Plan   IngressPlan
	Config cloudflare.TunnelConfig
	DNS    []dnsStep
	Access accessWork
}

// accessAction is what a pass does to one Access policy or application.
type accessAction uint8

const (
	accessKeep accessAction = iota
	accessCreate
	accessAdopt
	accessUpdate
	accessTakeOver
	accessDelete
	accessRelease
)

// accessPolicyStep is the work for one reusable policy, named by its manifest key.
type accessPolicyStep struct {
	Name     string
	Action   accessAction
	Previous *state.AccessPolicy
	Live     *cloudflare.AccessPolicy
	Desired  cloudflare.AccessPolicySpec
}

// accessAppStep is the work for the Access application of one protected hostname.
type accessAppStep struct {
	Want     RouteWant
	Action   accessAction
	Previous *state.AccessApplication
	Live     *cloudflare.AccessApp
	Policy   string
	Session  string
}

// accessRevocation is an application whose users must log in again.
type accessRevocation struct {
	AppID, Hostname string
}

// accessWork is the Access part of an ingress pass, across every hostname it covers.
type accessWork struct {
	TeamName       string
	ProviderID     string
	CreateProvider bool
	Policies       []accessPolicyStep
	Apps           []accessAppStep
	Revoke         []accessRevocation
}

// guardWrite reports whether publishing want needs a write to the Access guard of its rule. A public want leaves any guard
// alone. A protected want's guard carries its application's audience, which this pass has not resolved yet, so its rule
// is always written.
func (w accessWork) guardWrite(want RouteWant) bool {
	return want.Access != ""
}

// guardOnly reports whether the change of want's rule only writes its Access guard: before the pass, the hostname had one
// rule, without a path, that already routed to want's service. Such a change keeps the rule's recorded ownership, so a rule
// Kedgr adopted does not become Kedgr's to delete because protection was attached to it.
func guardOnly(base cloudflare.TunnelConfig, want RouteWant) bool {
	existing := rulesFor(base.Ingress, want.Hostname)
	return len(existing) == 1 && existing[0].Path == "" && existing[0].Service == want.Service
}
