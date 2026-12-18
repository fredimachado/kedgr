package deploy

import (
	"encoding/json"
	"errors"
	"reflect"
	"strconv"
	"testing"

	"kedgr/internal/cloudflare"
	"kedgr/internal/manifest"
	"kedgr/internal/state"
)

// describeConfig lists each rule as hostname|path|service|fields Kedgr does not model, and the configuration's own
// other fields last, so a characterization sees everything a PUT would send.
func describeConfig(t *testing.T, cfg cloudflare.TunnelConfig) []string {
	t.Helper()
	var out []string
	for _, r := range cfg.Ingress {
		extra, err := json.Marshal(r.Extra)
		if err != nil {
			t.Fatal(err)
		}
		out = append(out, r.Hostname+"|"+r.Path+"|"+r.Service+"|"+string(extra))
	}
	extra, err := json.Marshal(cfg.Extra)
	if err != nil {
		t.Fatal(err)
	}
	return append(out, "config|"+string(extra))
}

// TestIngressWorkPreservesExistingPlans pins what plan and apply do for public routes: the public plan, the configuration a
// PUT would send, the DNS steps, the writes Cloudflare sees and the ownership recorded per hostname. A protected want on an
// unchanged route still needs its guard written, so it previews as a change and keeps the rule's recorded ownership.
func TestIngressWorkPreservesExistingPlans(t *testing.T) {
	const host = "api.example.com"
	wantAPI := []RouteWant{{Hostname: host, App: "api", Role: "web", Service: apiTarget}}
	type seeded struct {
		tid, record string
	}
	type want struct {
		changes   []IngressChange
		conflicts []string
		config    []string // after merging; nil when the plan has conflicts
		steps     []string // hostname|action|remove|replaced records
		writes    []string // method kind, in order
		routes    []state.IngressRoute
		applyErr  error
	}
	marked := func(f *ingressFixture, content, comment string) string {
		return f.cf.AddRecord(f.zone, cloudflare.DNSRecord{Type: "CNAME", Name: host, Content: content, Proxied: true, Comment: comment})
	}
	catchAll := "||http_status:404|null"
	extraRule := `{"originRequest":{"noTLSVerify":true}}`
	config := func(f *ingressFixture, tid, rules string) {
		f.cf.SetConfig(tid, json.RawMessage(`{"ingress":[`+rules+`{"service":"http_status:404"}],"warp-routing":{"enabled":false}}`))
	}
	cases := []struct {
		name    string
		wants   []RouteWant
		replace bool
		dns     bool
		seed    func(t *testing.T, f *ingressFixture, tid string) seeded
		// planOnly cases stop after the plan: the writer does not publish protected routes yet.
		planOnly bool
		want     func(s seeded) want
	}{
		{
			name:  "add",
			wants: wantAPI,
			dns:   true,
			seed: func(t *testing.T, f *ingressFixture, tid string) seeded {
				config(f, tid, "")
				return seeded{tid: tid}
			},
			want: func(s seeded) want {
				return want{
					changes: []IngressChange{{Hostname: host, App: "api", Role: "web", Route: "add", DNS: "add", Target: apiTarget}},
					config:  []string{host + "||" + apiTarget + "|null", catchAll, `config|{"warp-routing":{"enabled":false}}`},
					steps:   []string{host + "|add|false|0"},
					writes:  []string{"PUT config_put", "POST record_create"},
					routes:  []state.IngressRoute{{Hostname: host, App: "api", Role: "web", Service: apiTarget, RouteCreated: true, DNSCreated: true}},
				}
			},
		},
		{
			name:  "keep of an adopted rule and record",
			wants: wantAPI,
			dns:   true,
			seed: func(t *testing.T, f *ingressFixture, tid string) seeded {
				config(f, tid, `{"hostname":"`+host+`","service":"`+apiTarget+`","originRequest":{"noTLSVerify":true}},`)
				record := marked(f, cloudflare.TunnelTarget(tid), cloudflare.RecordComment(ingressID))
				seedOwnedRoute(t, f, state.IngressRoute{Hostname: host, App: "api", Role: "web", Service: apiTarget, ZoneID: f.zone, DNSRecordID: record, DNSPriorComment: "manual"})
				return seeded{tid: tid, record: record}
			},
			want: func(s seeded) want {
				return want{
					changes: []IngressChange{{Hostname: host, App: "api", Role: "web", Route: "keep", DNS: "keep", Target: apiTarget}},
					config:  []string{host + "||" + apiTarget + "|" + extraRule, catchAll, `config|{"warp-routing":{"enabled":false}}`},
					steps:   []string{host + "|keep|false|0"},
					routes:  []state.IngressRoute{{Hostname: host, App: "api", Role: "web", Service: apiTarget, DNSRecordID: s.record, DNSPriorComment: "manual"}},
				}
			},
		},
		{
			name:  "adopt",
			wants: wantAPI,
			dns:   true,
			seed: func(t *testing.T, f *ingressFixture, tid string) seeded {
				config(f, tid, `{"hostname":"`+host+`","service":"`+apiTarget+`"},`)
				return seeded{tid: tid, record: marked(f, cloudflare.TunnelTarget(tid), "manual")}
			},
			want: func(s seeded) want {
				return want{
					changes: []IngressChange{{Hostname: host, App: "api", Role: "web", Route: "adopt", DNS: "adopt", Target: apiTarget}},
					config:  []string{host + "||" + apiTarget + "|null", catchAll, `config|{"warp-routing":{"enabled":false}}`},
					steps:   []string{host + "|adopt|false|0"},
					writes:  []string{"PUT record_update"},
					routes:  []state.IngressRoute{{Hostname: host, App: "api", Role: "web", Service: apiTarget, DNSRecordID: s.record, DNSPriorComment: "manual"}},
				}
			},
		},
		{
			name:    "replace",
			wants:   wantAPI,
			dns:     true,
			replace: true,
			seed: func(t *testing.T, f *ingressFixture, tid string) seeded {
				config(f, tid, `{"hostname":"`+host+`","service":"http://old:80","originRequest":{"noTLSVerify":true}},`)
				f.cf.AddRecord(f.zone, cloudflare.DNSRecord{Type: "A", Name: host, Content: "203.0.113.9"})
				return seeded{tid: tid}
			},
			want: func(s seeded) want {
				return want{
					changes: []IngressChange{{Hostname: host, App: "api", Role: "web", Route: "change", DNS: "add", Target: apiTarget, Previous: "http://old:80"}},
					config:  []string{host + "||" + apiTarget + "|" + extraRule, catchAll, `config|{"warp-routing":{"enabled":false}}`},
					steps:   []string{host + "|add|false|1"},
					writes:  []string{"PUT config_put", "DELETE record_delete", "POST record_create"},
					routes:  []state.IngressRoute{{Hostname: host, App: "api", Role: "web", Service: apiTarget, RouteCreated: true, DNSCreated: true}},
				}
			},
		},
		{
			name: "release",
			dns:  true,
			seed: func(t *testing.T, f *ingressFixture, tid string) seeded {
				config(f, tid, `{"hostname":"`+host+`","service":"`+apiTarget+`"},`)
				record := marked(f, cloudflare.TunnelTarget(tid), cloudflare.RecordComment(ingressID))
				seedOwnedRoute(t, f, state.IngressRoute{Hostname: host, App: "api", Role: "web", Service: apiTarget, ZoneID: f.zone, DNSRecordID: record, DNSPriorComment: "manual"})
				return seeded{tid: tid, record: record}
			},
			want: func(s seeded) want {
				return want{
					changes: []IngressChange{{Hostname: host, App: "api", Role: "web", Route: "release", DNS: "release", Previous: apiTarget}},
					config:  []string{host + "||" + apiTarget + "|null", catchAll, `config|{"warp-routing":{"enabled":false}}`},
					steps:   []string{host + "|release|true|0"},
					writes:  []string{"PUT record_update"},
				}
			},
		},
		{
			name:  "conflict",
			wants: wantAPI,
			dns:   true,
			seed: func(t *testing.T, f *ingressFixture, tid string) seeded {
				config(f, tid, `{"hostname":"`+host+`","service":"http://other:80"},`)
				return seeded{tid: tid}
			},
			want: func(s seeded) want {
				return want{
					changes:   []IngressChange{},
					conflicts: []string{"route " + host + " is used by another rule"},
					steps:     []string{host + "|add|false|0"},
					applyErr:  errIngressConflict,
				}
			},
		},
		{
			name:  "DNS off",
			wants: wantAPI,
			seed: func(t *testing.T, f *ingressFixture, tid string) seeded {
				config(f, tid, "")
				return seeded{tid: tid}
			},
			want: func(s seeded) want {
				return want{
					changes: []IngressChange{{Hostname: host, App: "api", Role: "web", Route: "add", Target: apiTarget}},
					config:  []string{host + "||" + apiTarget + "|null", catchAll, `config|{"warp-routing":{"enabled":false}}`},
					steps:   []string{host + "||false|0"},
					writes:  []string{"PUT config_put"},
					routes:  []state.IngressRoute{{Hostname: host, App: "api", Role: "web", Service: apiTarget, RouteCreated: true, DNSCreated: true}},
				}
			},
		},
		{
			name:     "guard change on an unchanged adopted rule",
			wants:    []RouteWant{{Hostname: host, App: "api", Role: "web", Service: apiTarget, Access: "family"}},
			dns:      true,
			planOnly: true,
			seed: func(t *testing.T, f *ingressFixture, tid string) seeded {
				config(f, tid, `{"hostname":"`+host+`","service":"`+apiTarget+`","originRequest":{"noTLSVerify":true}},`)
				record := marked(f, cloudflare.TunnelTarget(tid), cloudflare.RecordComment(ingressID))
				seedOwnedRoute(t, f, state.IngressRoute{Hostname: host, App: "api", Role: "web", Service: apiTarget, ZoneID: f.zone, DNSRecordID: record, DNSPriorComment: "manual"})
				return seeded{tid: tid, record: record}
			},
			want: func(s seeded) want {
				return want{
					changes: []IngressChange{{Hostname: host, App: "api", Role: "web", Route: "change", DNS: "keep", Target: apiTarget, Previous: apiTarget,
						Access: host + " becomes protected by access policy family (session 168h); Kedgr creates its Access application"}},
					config: []string{host + "||" + apiTarget + "|" + extraRule, catchAll, `config|{"warp-routing":{"enabled":false}}`},
					steps:  []string{host + "|keep|false|0"},
				}
			},
		},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			f := newIngressFixture(t)
			tid := f.cf.AddTunnel(ingressTunnel, true)
			s := tc.seed(t, f, tid)
			w := tc.want(s)
			for i := range w.routes {
				if tc.dns {
					w.routes[i].ZoneID = f.zone
				}
			}
			op := openIngressPlan(t, f.store)
			sy := &ingressSync{c: f.ctrl, cf: f.api, opID: op.ID, access: accessBlock(map[string]manifest.AccessPolicy{"family": {Emails: []string{"a@example.com"}}}), st: state.IngressState{AccountID: ingressAccount, APITokenSecret: ingressSecret, TunnelID: tid, TunnelName: ingressTunnel, DNS: tc.dns}}
			work, err := sy.plan(t.Context(), tc.wants, everyRoute, tc.replace)
			plan, cfg, steps := work.Plan, work.Config, work.DNS
			if err != nil {
				t.Fatal(err)
			}
			if !reflect.DeepEqual(plan.Changes, w.changes) || !reflect.DeepEqual(plan.Conflicts, w.conflicts) {
				t.Errorf("changes %+v conflicts %q, want %+v %q", plan.Changes, plan.Conflicts, w.changes, w.conflicts)
			}
			if w.config != nil {
				if got := describeConfig(t, cfg); !reflect.DeepEqual(got, w.config) {
					t.Errorf("configuration %q, want %q", got, w.config)
				}
			}
			var gotSteps []string
			for _, st := range steps {
				gotSteps = append(gotSteps, st.Want.Hostname+"|"+st.Action+"|"+strconv.FormatBool(st.remove)+"|"+strconv.Itoa(len(st.Replace)))
			}
			if !reflect.DeepEqual(gotSteps, w.steps) {
				t.Errorf("DNS steps %q, want %q", gotSteps, w.steps)
			}
			if tc.planOnly {
				return
			}
			before := len(f.cf.Snapshot().Writes)
			if err := sy.apply(t.Context(), work); !errors.Is(err, w.applyErr) {
				t.Fatalf("apply = %v, want %v", err, w.applyErr)
			}
			var writes []string
			for _, wr := range f.cf.Snapshot().Writes[before:] {
				writes = append(writes, wr.Method+" "+wr.Kind)
			}
			if !reflect.DeepEqual(writes, w.writes) {
				t.Errorf("writes %q, want %q", writes, w.writes)
			}
			routes, err := f.store.IngressRoutes(t.Context(), "")
			if err != nil {
				t.Fatal(err)
			}
			for i := range routes {
				if s.record == "" {
					// A record created by apply has an ID the fake chose; compare its presence, not its value.
					if routes[i].DNSRecordID == "" && tc.dns {
						t.Errorf("route %s has no record", routes[i].Hostname)
					}
					routes[i].DNSRecordID = ""
				}
			}
			if len(routes) == 0 {
				routes = nil
			}
			if !reflect.DeepEqual(routes, w.routes) {
				t.Errorf("routes %+v, want %+v", routes, w.routes)
			}
			if w.config != nil {
				if got := describeConfig(t, f.tunnelConfig(tid)); !reflect.DeepEqual(got, w.config) {
					t.Errorf("stored configuration %q, want %q", got, w.config)
				}
			}
		})
	}
}
