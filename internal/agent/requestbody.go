package agent

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"reflect"
	"strings"

	"kedgr/internal/api"
	"kedgr/internal/manifest"
	"kedgr/internal/strictjson"
)

// planCallKey marks a request the approval gate serves for its plan. Only asPlan sets it.
type planCallKey struct{}

// asPlan marks a request so its route answers with a dry run, whatever the body says.
func asPlan(r *http.Request) *http.Request {
	return r.WithContext(context.WithValue(r.Context(), planCallKey{}, true))
}

// planning reports whether the gate asked for the plan of r.
func planning(r *http.Request) bool {
	v, _ := r.Context().Value(planCallKey{}).(bool)
	return v
}

// errNoDryRun refuses a planning call whose body type has no dry_run field.
var errNoDryRun = errors.New("the route has no dry run")

// decodeBody reads a JSON body into a struct pointer. Routes read bodies only through this or decodeOptionalBody.
// A planning call sets its dry_run field or fails closed.
func decodeBody(w http.ResponseWriter, r *http.Request, v any) error {
	return readRequest(w, r, v, false)
}

// decodeOptionalBody also accepts an empty body or JSON whitespace as an empty object.
func decodeOptionalBody(w http.ResponseWriter, r *http.Request, v any) error {
	return readRequest(w, r, v, true)
}

func readRequest(w http.ResponseWriter, r *http.Request, v any, optional bool) error {
	b, err := readBody(w, r) //nolint:forbidigo // The shared decoder validates these bounded bytes with strictjson.
	if err != nil {
		return err
	}
	if optional && len(bytes.Trim(b, " \t\r\n")) == 0 {
		b = []byte("{}")
	}
	if err := strictjson.Unmarshal(b, v); err != nil {
		return err
	}
	if err := refusePlacementNulls(b, v); err != nil {
		return err
	}
	if err := refuseCloudflareSecretNulls(b, v); err != nil {
		return err
	}
	if planning(r) && !setDryRun(v) {
		return errNoDryRun
	}
	return nil
}

// refusePlacementNulls refuses explicit nulls in placement selectors and Access fields of a request's manifest.
// Here the null is still visible; v holds an absent key in its place.
func refusePlacementNulls(body []byte, v any) error {
	t := reflect.TypeOf(v).Elem()
	if t.Kind() != reflect.Struct {
		return nil
	}
	var fields map[string]json.RawMessage
	for i := 0; i < t.NumField(); i++ {
		f := t.Field(i)
		if f.Type != reflect.TypeFor[manifest.Manifest]() && f.Type != reflect.TypeFor[*manifest.Manifest]() {
			continue
		}
		if fields == nil && json.Unmarshal(body, &fields) != nil {
			return nil
		}
		name, _, _ := strings.Cut(f.Tag.Get("json"), ",")
		if problems := manifest.PlacementNulls(fields[name]); len(problems) > 0 {
			return problems
		}
		if problems := manifest.AccessNulls(fields[name]); len(problems) > 0 {
			return problems
		}
	}
	return nil
}

// refuseCloudflareSecretNulls refuses explicit JSON null values on managed
// Cloudflare secret requests, including {"cloudflare": null} and null nested
// fields that encoding/json would otherwise treat as omitted.
func refuseCloudflareSecretNulls(body []byte, v any) error {
	if _, ok := v.(*api.SecretRequest); !ok {
		return nil
	}
	var fields map[string]json.RawMessage
	if json.Unmarshal(body, &fields) != nil {
		return nil
	}
	cfKey := api.JSONField[api.SecretRequest]("Cloudflare")
	if _, hasCF := fields[cfKey]; !hasCF {
		return nil
	}
	dec := json.NewDecoder(bytes.NewReader(body))
	for {
		tok, err := dec.Token()
		if err != nil {
			break
		}
		if tok == nil {
			return errors.New("null is not allowed in a managed Cloudflare secret request")
		}
	}
	return nil
}

// setDryRun sets the exported bool or *bool field whose JSON tag name is dry_run, if one exists.
func setDryRun(v any) bool {
	s := reflect.ValueOf(v).Elem()
	if s.Kind() != reflect.Struct {
		return false
	}
	dryRunKey := api.JSONField[api.DryRunRequest]("DryRun")
	for i := 0; i < s.NumField(); i++ {
		f := s.Type().Field(i)
		name, _, _ := strings.Cut(f.Tag.Get("json"), ",")
		if !f.IsExported() || name != dryRunKey {
			continue
		}
		if f.Type.Kind() == reflect.Bool {
			s.Field(i).SetBool(true)
			return true
		}
		switch f.Type {
		case reflect.TypeFor[*bool]():
			value := true
			s.Field(i).Set(reflect.ValueOf(&value))
			return true
		}
	}
	return false
}
