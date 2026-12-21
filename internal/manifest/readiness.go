package manifest

import (
	"errors"
	"regexp"
	"time"
)

// ReadinessPolicy is a role's Readiness with its defaults applied and its timeout resolved against the app's deploy budget.
// Timeout is the one effective value: validation, the plan note and the deploy all use it.
type ReadinessPolicy struct {
	Path    string
	Status  int
	Timeout time.Duration
}

const (
	// MinReadinessStatus and MaxReadinessStatus bound HTTP status codes accepted by readiness checks.
	MinReadinessStatus      = 100
	MaxReadinessStatus      = 599
	defaultReadinessStatus  = 200
	defaultReadinessTimeout = 30 * time.Second
	minReadinessTimeout     = time.Second
)

// probePath is the one path grammar of the overlay helper's HTTP probes; the helper refuses any other path.
var probePath = regexp.MustCompile(`^/[A-Za-z0-9._~!$&'()*+,;=:@%/?-]{0,1000}$`)

// ValidProbePath reports whether path is a path the overlay helper requests: it starts with / and uses URL characters.
func ValidProbePath(path string) bool { return probePath.MatchString(path) }

// readinessError is one rule a role's readiness breaks. key is the readiness key it is about, or "" when the cause is the
// app's deploy_timeout, which the deploy check reports.
type readinessError struct{ key, message string }

func (e *readinessError) Error() string { return e.message }

// ReadinessPolicy returns nil for a role without readiness. The effective timeout is the explicit timeout (1s..deploy_timeout),
// or else the shorter of 30s and deploy_timeout (defaultDeployTimeout when unset). An error joins one *readinessError per
// broken rule.
func (a App) ReadinessPolicy(role string) (*ReadinessPolicy, error) {
	r := a.Roles[role].Readiness
	if r == nil {
		return nil, nil
	}
	var errs []error
	if !ValidProbePath(r.Path) {
		errs = append(errs, &readinessError{"path", "readiness path must start with / and use URL characters"})
	}
	status := defaultReadinessStatus
	if r.Status != nil {
		status = *r.Status
	}
	if status < MinReadinessStatus || status > MaxReadinessStatus {
		errs = append(errs, &readinessError{"status", "readiness status must be from 100 to 599"})
	}
	budgetText := a.Deploy.DeployTimeout
	if budgetText == "" {
		budgetText = defaultDeployTimeout
	}
	budget, err := time.ParseDuration(budgetText)
	budgetOK := err == nil && budget > 0
	timeout := min(defaultReadinessTimeout, budget)
	switch {
	case !budgetOK:
		// The deploy check reports the budget. A timeout is judged only against a valid budget.
		errs = append(errs, &readinessError{"", "invalid deploy_timeout"})
	case r.Timeout != "":
		var err error
		timeout, err = time.ParseDuration(r.Timeout)
		if err != nil || timeout < minReadinessTimeout || timeout > budget {
			errs = append(errs, &readinessError{"timeout", "readiness timeout must be from 1s to deploy_timeout"})
		}
	}
	if len(errs) > 0 {
		return nil, errors.Join(errs...)
	}
	return &ReadinessPolicy{Path: r.Path, Status: status, Timeout: timeout}, nil
}

// checkReadiness checks the readiness of role, whose key is at path. The app's kind must be known.
func (a App) checkReadiness(p *Problems, path, where, role string, port int) {
	path += ".readiness"
	if a.Kind != "image" {
		p.add(path, "%s: readiness is for image apps", where)
	}
	if port == 0 {
		p.add(path, "%s: readiness needs port", where)
	}
	_, err := a.ReadinessPolicy(role)
	var joined interface{ Unwrap() []error }
	if !errors.As(err, &joined) {
		return
	}
	for _, e := range joined.Unwrap() {
		if re, ok := e.(*readinessError); ok && re.key != "" {
			p.add(path+"."+re.key, "%s: %s", where, re.message)
		}
	}
}
