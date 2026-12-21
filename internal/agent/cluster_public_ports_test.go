package agent

import (
	"context"
	"encoding/json"
	"errors"
	"strings"
	"testing"
	"testing/synctest"
	"time"

	"kedgr/internal/api"
	"kedgr/internal/engine"
	"kedgr/internal/manifest"
	"kedgr/internal/monitor"
	"kedgr/internal/state"
)

const acceptedListener = "0: 00000000:1538 00000000:0000 0A\n"

type acceptanceHost struct {
	doctorServerHost
	ports []engine.PublishedPort
	err   error
	read  chan struct{}
}

func (h *acceptanceHost) PublishedPorts(context.Context) ([]engine.PublishedPort, error) {
	if h.read != nil {
		select {
		case h.read <- struct{}{}:
		default:
		}
	}
	return h.ports, h.err
}

func TestPublicPortsPreservesListenerEvidenceAfterDockerTimeout(t *testing.T) {
	for _, accepted := range []bool{false, true} {
		name := "unaccepted"
		if accepted {
			name = "accepted"
		}
		t.Run(name, func(t *testing.T) {
			synctest.Test(t, func(t *testing.T) {
				setHostFiles(t, map[string]string{"proc/net/tcp": acceptedListener})
				sh, f, ids, readers := clusterRouteFile(t)
				hs, err := engine.HostsOf("box", map[string]engine.Host{"box": doctorServerHost{portsDelay: 2 * hostDoctorTimeout}})
				if err != nil {
					t.Fatal(err)
				}
				sh.Engine = engine.Assemble(&serverCluster{}, hs)
				h := openClusterRouteHost(t, sh, f)
				if accepted {
					acceptBindings(t, h.cluster, "0.0.0.0:5432")
				}
				ctx, cancel := context.WithTimeout(t.Context(), hostDoctorTimeout)
				defer cancel()
				got := hostChecks(sh.Engine, f.Listen, h.cluster.store.AcceptedPublicPorts)[0].Run(ctx)
				wantState, wantFindings := monitor.Warning, 1
				if accepted {
					wantState, wantFindings = monitor.Unknown, 0
				}
				if got.State != wantState || len(got.Findings) != wantFindings || !got.FindingsIncomplete {
					t.Errorf("accepted=%t monitor after Docker timeout: %+v", accepted, got)
				}
				w := serve(h, "GET", ids[0].APIPath()+"doctor", readers[0], "")
				var report api.DoctorReport
				if w.Code != 200 || json.Unmarshal(w.Body.Bytes(), &report) != nil {
					t.Fatalf("doctor: %d %s", w.Code, w.Body.String())
				}
				doctor, found := findCheck(report.Checks, "public_ports")
				if !found || doctor.OK || doctor.Critical {
					t.Errorf("accepted=%t doctor after Docker timeout: %+v", accepted, doctor)
				}
				for _, detail := range []string{got.Detail, doctor.Detail} {
					if !strings.Contains(detail, "5432 PostgreSQL on 0.0.0.0") || !strings.Contains(detail, "Not checked: container ports.") || strings.Contains(detail, " (accepted)") != accepted {
						t.Errorf("accepted=%t lost listener evidence after Docker timeout: %s", accepted, detail)
					}
				}
			})
		})
	}
}

func acceptanceEngine(t *testing.T, host *acceptanceHost) *engine.Engine {
	t.Helper()
	hs, err := engine.HostsOf("box", map[string]engine.Host{"box": host})
	if err != nil {
		t.Fatal(err)
	}
	return engine.Assemble(&serverCluster{}, hs)
}

func acceptBindings(t *testing.T, c *Cluster, keys ...string) {
	t.Helper()
	if err := c.store.ReplaceAcceptedPublicPorts(context.Background(), keys); err != nil {
		t.Fatal(err)
	}
}

func TestAcceptedPortsAgreeAcrossHostedDoctors(t *testing.T) {
	setHostFiles(t, map[string]string{"proc/net/tcp": acceptedListener})
	synctest.Test(t, func(t *testing.T) {
		sh, f, ids, readers := clusterRouteFile(t)
		sh.Engine = acceptanceEngine(t, &acceptanceHost{})
		h := openClusterRouteHost(t, sh, f)
		var previous string
		for _, accepted := range []bool{true, false, true} {
			wantCount := 0
			if accepted {
				wantCount = 1
				acceptBindings(t, h.cluster, "0.0.0.0:5432")
			} else {
				acceptBindings(t, h.cluster)
			}
			for i, id := range ids {
				w := serve(h, "GET", id.APIPath()+"doctor", readers[i], "")
				var body struct{ Checks []api.Check }
				if w.Code != 200 || json.Unmarshal(w.Body.Bytes(), &body) != nil {
					t.Fatalf("doctor: %d %s", w.Code, w.Body.String())
				}
				got, found := findCheck(body.Checks, "public_ports")
				if !found || got.OK != accepted || got.Critical || strings.Count(got.Detail, " (accepted)") != wantCount {
					t.Fatalf("accepted=%t doctor %s: %+v", accepted, id, got)
				}
				if i == 1 && got.Detail != previous {
					t.Fatalf("doctors disagree: %q / %q", previous, got.Detail)
				}
				previous = got.Detail
			}
		}
		if rows, err := h.cluster.store.Checks(context.Background()); err != nil || len(rows) != 0 {
			t.Fatalf("doctor wrote monitor state: %v %v", rows, err)
		}
	})
}

func TestClusterMonitorUsesAcceptedPublicPorts(t *testing.T) {
	setHostFiles(t, map[string]string{"proc/net/tcp": acceptedListener})
	synctest.Test(t, func(t *testing.T) {
		_, f, _, _ := clusterRouteFile(t)
		f.Cluster.Alerts = &ClusterAlerts{Reminder: "0s", Webhook: &manifest.Webhook{URLSecret: "HOOK"}}
		deliveries := make(chan clusterDelivery, 16)
		host := &acceptanceHost{}
		c := openCutoverCluster(t, Shared{Engine: acceptanceEngine(t, host)}, f, deliveries)
		defer c.Close()
		if err := c.store.PutSecret(context.Background(), state.Actor{ID: "fixture"}, state.SecretInfo{Name: "HOOK"}, []byte("http://fixture.example.test/hook")); err != nil {
			t.Fatal(err)
		}
		acceptBindings(t, c, "0.0.0.0:5432")
		c.Start(context.Background())
		synctest.Wait()
		if row := cutoverCheck(t, c, "public_ports"); row.State != monitor.OK || !strings.Contains(row.Detail, " (accepted)") {
			t.Fatalf("accepted monitor row: %+v", row)
		}
		for _, d := range cutoverMessages(deliveries) {
			if strings.Contains(d.text, "public_ports") {
				t.Fatalf("accepted warning delivered: %+v", d)
			}
		}
		setHostFiles(t, map[string]string{"proc/net/tcp": acceptedListener + "1: 00000000:18EB 00000000:0000 0A\n"})
		c.mon.Kick("public_ports")
		synctest.Wait()
		if row := cutoverCheck(t, c, "public_ports"); row.State != monitor.Warning || !strings.Contains(row.Detail, "6379 Redis") {
			t.Fatalf("new exposure: %+v", row)
		}
		found := false
		for _, d := range cutoverMessages(deliveries) {
			found = found || strings.Contains(d.text, "public_ports") && strings.Contains(d.text, "6379 Redis")
		}
		if !found {
			t.Fatal("new unaccepted exposure did not alert")
		}
		acceptBindings(t, c, "0.0.0.0:5432", "0.0.0.0:6379")
		host.read = make(chan struct{}, 1)
		c.mon.Kick("public_ports")
		select {
		case <-host.read:
		case <-time.After(time.Minute):
			t.Fatal("monitor did not evaluate accepted ports")
		}
		synctest.Wait()
		if row := cutoverCheck(t, c, "public_ports"); row.State != monitor.OK {
			t.Fatalf("acceptance not reread: %+v", row)
		}
	})
}

func TestAcceptedPortsDoNotCrossClusterStores(t *testing.T) {
	setHostFiles(t, map[string]string{"proc/net/tcp": acceptedListener})
	synctest.Test(t, func(t *testing.T) {
		sh, f, ids, readers := clusterRouteFile(t)
		sh.Engine = acceptanceEngine(t, &acceptanceHost{})
		first := openClusterRouteHost(t, sh, f)
		sh2, f2, ids2, readers2 := clusterRouteFile(t)
		sh2.Engine = sh.Engine
		second := openClusterRouteHost(t, sh2, f2)
		acceptBindings(t, first.cluster, "0.0.0.0:5432")
		for i, h := range []*Host{first, second, first} {
			id, token := ids[0], readers[0]
			if i == 1 {
				id, token = ids2[0], readers2[0]
			}
			w := serve(h, "GET", id.APIPath()+"doctor", token, "")
			var body struct{ Checks []api.Check }
			if w.Code != 200 || json.Unmarshal(w.Body.Bytes(), &body) != nil {
				t.Fatalf("doctor: %d %s", w.Code, w.Body.String())
			}
			got, found := findCheck(body.Checks, "public_ports")
			if !found || got.OK != (i != 1) || strings.Contains(got.Detail, " (accepted)") != (i != 1) {
				t.Fatalf("agent %d: %+v", i, got)
			}
		}
	})
}

func TestPublicPortsAcceptanceReadFailure(t *testing.T) {
	setHostFiles(t, map[string]string{"proc/net/tcp": ""})
	e := acceptanceEngine(t, &acceptanceHost{})
	got := publicPorts(context.Background(), e, "", func(context.Context) (map[string]bool, error) { return nil, errors.New("private driver diagnostic") })
	if got.State != monitor.Unknown || got.Detail != "accepted public ports unavailable" {
		t.Fatalf("acceptance read failure: %+v", got)
	}
}

func TestAcceptedPortSurvivesDockerReadFailure(t *testing.T) {
	setHostFiles(t, map[string]string{"proc/net/tcp": acceptedListener})
	for _, path := range []string{"monitor", "doctor"} {
		t.Run(path, func(t *testing.T) {
			synctest.Test(t, func(t *testing.T) {
				host := &acceptanceHost{ports: []engine.PublishedPort{{IP: "0.0.0.0", PublicPort: 5432, Type: "tcp", Container: "first-db", Image: "postgres"}}}
				e := acceptanceEngine(t, host)
				reading := readPublicPorts(context.Background(), e)
				if len(reading.ports) != 1 || reading.ports[0].Publisher == nil {
					t.Fatalf("initial publication: %+v", reading)
				}
				keys := map[string]bool{reading.ports[0].key(): true}
				reader := func(context.Context) (map[string]bool, error) { return keys, nil }
				for step, failed := range []bool{false, false, true, false} {
					name, image := "first-db", "postgres"
					if step > 0 {
						name, image = "replacement-db", "test/postgres"
					}
					host.ports[0].Container, host.ports[0].Image = name, image
					if failed {
						host.err = errors.New("private Docker failure")
					} else {
						host.err = nil
					}
					var detail string
					if path == "monitor" {
						got := hostChecks(e, "", reader)[0].Run(context.Background())
						want := monitor.OK
						if failed {
							want = monitor.Unknown
						}
						if got.State != want || len(got.Findings) != 0 || got.FindingsIncomplete != failed {
							t.Fatalf("failed=%t result: %+v", failed, got)
						}
						detail = got.Detail
					} else {
						got := hostDoctorChecks(context.Background(), e, "", reader)[0]
						if got.OK == failed || got.Critical {
							t.Fatalf("failed=%t doctor: %+v", failed, got)
						}
						detail = got.Detail
					}
					if !strings.Contains(detail, "5432 PostgreSQL on 0.0.0.0") || strings.Count(detail, " (accepted)") != 1 || strings.Contains(detail, " (published by container "+name+" from image "+image+")") == failed || failed && strings.Contains(detail, "published by") || strings.Contains(detail, "Not checked: container ports") != failed {
						t.Fatalf("failed=%t detail: %s", failed, detail)
					}
				}
			})
		})
	}
}

func TestAcceptedPortAddressChangeWarns(t *testing.T) {
	for _, tc := range []struct{ before, after, key string }{
		{"0500000A", "00000000", "10.0.0.5:5432"},
		{"00000000", "00000000000000000000000000000000", "0.0.0.0:5432"},
	} {
		t.Run(tc.key, func(t *testing.T) {
			e := acceptanceEngine(t, &acceptanceHost{})
			ip, err := parseKernelAddress(tc.before)
			if err != nil {
				t.Fatal(err)
			}
			key := (exposedPort{Address: ip.String(), Port: 5432}).key()
			reader := func(context.Context) (map[string]bool, error) { return map[string]bool{key: true}, nil }
			setHostFiles(t, map[string]string{"proc/net/tcp": "0: " + tc.before + ":1538 00000000:0000 0A\n"})
			if got := publicPorts(context.Background(), e, "", reader); got.State != monitor.OK {
				t.Fatalf("before: %+v", got)
			}
			setHostFiles(t, map[string]string{"proc/net/tcp": "0: " + tc.after + ":1538 00000000:0000 0A\n"})
			if got := publicPorts(context.Background(), e, "", reader); got.State != monitor.Warning || len(got.Findings) != 1 || strings.Contains(got.Detail, " (accepted)") {
				t.Fatalf("changed address: %+v", got)
			}
		})
	}
}
