package cloudflare

import (
	"context"
	"errors"
)

var (
	errInvalidResponse  = errors.New("invalid cloudflare response")
	errInvalidResult    = errors.New("invalid cloudflare result")
	errResponseTooLarge = errors.New("cloudflare response too large")
)

// Failure describes a failed request using only fixed categories and numeric API data.
type Failure struct {
	Class  string
	Status int
	Codes  []int
}

// ClassifyFailure keeps external error text out of diagnostics.
func ClassifyFailure(err error) Failure {
	var api *APIError
	switch {
	case errors.As(err, &api):
		return Failure{Class: "status", Status: api.Status, Codes: api.Codes}
	case errors.Is(err, context.DeadlineExceeded):
		return Failure{Class: "timeout"}
	case errors.Is(err, context.Canceled):
		return Failure{Class: "canceled"}
	case errors.Is(err, errAccessResult), errors.Is(err, errInvalidResponse), errors.Is(err, errInvalidResult), errors.Is(err, errResponseTooLarge):
		return Failure{Class: "response"}
	default:
		return Failure{Class: "transport"}
	}
}

type accessRequestError struct{ cause error }

func (e *accessRequestError) Error() string { return "cloudflare Access request failed" }
func (e *accessRequestError) Unwrap() error { return e.cause }
