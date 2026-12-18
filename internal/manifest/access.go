package manifest

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"net/mail"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"time"
)

const DefaultAccessSession = "168h"

// SessionDuration resolves the application session, including for callers that have not validated the manifest.
func (a CloudflareAccess) SessionDuration() (time.Duration, error) {
	s := DefaultAccessSession
	if a.Session != nil {
		s = *a.Session
	}
	d, err := time.ParseDuration(s)
	if err != nil || d < 0 || d > 720*time.Hour {
		return 0, errors.New("Cloudflare Access session must be from 0s to 720h")
	}
	return d, nil
}

func (m *Manifest) checkAccess(p *Problems) {
	if m.Ingress == nil || m.Ingress.Cloudflare == nil || m.Ingress.Cloudflare.Access == nil {
		return
	}
	a := m.Ingress.Cloudflare.Access
	const path = "ingress.cloudflare.access"
	if !slices.Equal(a.Login, []string{"onetimepin"}) {
		p.add(path+".login", "Cloudflare Access login must be [onetimepin]")
	}
	if _, err := a.SessionDuration(); err != nil {
		p.add(path+".session", "%s", err)
	}
	if len(a.Policies) == 0 {
		p.add(path+".policies", "Cloudflare Access policies are required")
	}
	for _, name := range sortedKeys(a.Policies) {
		pp := join(path+".policies", name)
		policy := a.Policies[name]
		if !identifier.MatchString(name) {
			p.add(pp, "invalid Cloudflare Access policy name")
		}
		if len(policy.Emails)+len(policy.EmailDomains) == 0 {
			p.add(pp, "Cloudflare Access policy requires emails or email_domains")
		}
		seen := map[string]bool{}
		for i, email := range policy.Emails {
			ep := pp + ".emails." + strconv.Itoa(i)
			addr, err := mail.ParseAddress(email)
			_, domain, ok := strings.Cut(email, "@")
			if err != nil || addr.Name != "" || addr.Address != email || strings.ContainsAny(email, "()\r\n") || strings.TrimSpace(email) != email || !ok || !accessDomain(domain) {
				p.add(ep, "invalid Cloudflare Access email")
				continue
			}
			key := accessEmail(email)
			if seen[key] {
				p.add(ep, "duplicate Cloudflare Access email")
			}
			seen[key] = true
		}
		seen = map[string]bool{}
		for i, domain := range policy.EmailDomains {
			dp := pp + ".email_domains." + strconv.Itoa(i)
			if !accessDomain(domain) {
				p.add(dp, "invalid Cloudflare Access email domain")
				continue
			}
			key := strings.ToLower(domain)
			if seen[key] {
				p.add(dp, "duplicate Cloudflare Access email domain")
			}
			seen[key] = true
		}
	}
}

var accessDomainPattern = regexp.MustCompile(strings.ReplaceAll(hostnamePattern.String(), "a-z", "a-zA-Z"))

func accessDomain(s string) bool { return len(s) <= 253 && accessDomainPattern.MatchString(s) }

func accessEmail(s string) string {
	local, domain, _ := strings.Cut(s, "@")
	return local + "@" + strings.ToLower(domain)
}

func (m *Manifest) checkAccessReference(p *Problems, path string, ref *string) {
	if ref == nil {
		return
	}
	switch {
	case !identifier.MatchString(*ref):
		p.add(path, "invalid Cloudflare Access policy reference")
	case m.Ingress == nil || m.Ingress.Cloudflare == nil || m.Ingress.Cloudflare.Access == nil:
		p.add(path, "Cloudflare Access requires ingress.cloudflare.access")
	default:
		if _, ok := m.Ingress.Cloudflare.Access.Policies[*ref]; !ok {
			p.add(path, "unknown Cloudflare Access policy")
		}
	}
}

// defaultsAccess normalizes owned copies. DNS names ignore case; mailbox local parts retain it.
func (m *Manifest) defaultsAccess() {
	if m.Ingress == nil || m.Ingress.Cloudflare == nil || m.Ingress.Cloudflare.Access == nil {
		return
	}
	a := m.Ingress.Cloudflare.Access
	if d, err := a.SessionDuration(); err == nil {
		s := d.String()
		if d > 0 && d%time.Hour == 0 {
			s = fmt.Sprintf("%dh", d/time.Hour)
		}
		a.Session = &s
	}
	for name, policy := range a.Policies {
		policy.Emails = slices.Clone(policy.Emails)
		policy.EmailDomains = slices.Clone(policy.EmailDomains)
		for i, s := range policy.Emails {
			policy.Emails[i] = accessEmail(s)
		}
		for i, s := range policy.EmailDomains {
			policy.EmailDomains[i] = strings.ToLower(s)
		}
		slices.Sort(policy.Emails)
		slices.Sort(policy.EmailDomains)
		a.Policies[name] = policy
	}
}

// AccessNulls checks the Access input paths while raw request JSON still distinguishes null from omission.
// Overlay removals have already been applied before a request is sent.
func AccessNulls(data []byte) Problems {
	var doc map[string]json.RawMessage
	if json.Unmarshal(data, &doc) != nil {
		return nil
	}
	var p Problems
	var walk func(json.RawMessage, string)
	walk = func(raw json.RawMessage, path string) {
		if bytes.Equal(bytes.TrimSpace(raw), []byte("null")) {
			p.add(path, "Cloudflare Access values must not be null; write a value or leave the key out")
			return
		}
		var object map[string]json.RawMessage
		if json.Unmarshal(raw, &object) == nil {
			for _, key := range sortedKeys(object) {
				walk(object[key], join(path, key))
			}
			return
		}
		var list []json.RawMessage
		if json.Unmarshal(raw, &list) == nil {
			for i, item := range list {
				walk(item, path+"."+strconv.Itoa(i))
			}
		}
	}
	type accessField struct {
		Access json.RawMessage `json:"access"`
	}
	var ingress struct {
		Cloudflare accessField `json:"cloudflare"`
	}
	if json.Unmarshal(doc["ingress"], &ingress) == nil && len(ingress.Cloudflare.Access) > 0 {
		walk(ingress.Cloudflare.Access, "ingress.cloudflare.access")
	}
	var apps map[string]struct {
		Roles     map[string]accessField `json:"roles"`
		Hostnames []accessField          `json:"hostnames"`
	}
	if json.Unmarshal(doc["apps"], &apps) == nil {
		for _, name := range sortedKeys(apps) {
			a := apps[name]
			for _, role := range sortedKeys(a.Roles) {
				if raw := a.Roles[role].Access; len(raw) > 0 {
					walk(raw, join("apps", name)+".roles."+role+".access")
				}
			}
			for i, h := range a.Hostnames {
				if len(h.Access) > 0 {
					walk(h.Access, join("apps", name)+".hostnames."+strconv.Itoa(i)+".access")
				}
			}
		}
	}
	return p
}
