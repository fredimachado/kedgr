package agent

import (
	"bufio"
	"context"
	"encoding/json"
	"errors"
	"io"
	"io/fs"
	"net"
	"net/http"
	"net/url"
	"slices"
	"strings"
	"sync"
	"testing"
	"testing/synctest"
	"time"

	"kedgr/internal/api"
	"kedgr/internal/engine"
	"kedgr/internal/manifest"
	"kedgr/internal/metrics"
	"kedgr/internal/monitor"
	"kedgr/internal/scope"
	"kedgr/internal/state"
)

func cutoverSample(t *testing.T, col *metrics.Collector) {
	t.Helper()
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan struct{})
	go func() { defer close(done); col.Run(ctx) }()
	synctest.Wait()
	cancel()
	<-done
	if _, ok := col.Latest(); !ok {
		t.Fatal("collector did not publish its first sample")
	}
}

func TestHostChecksBelongOnlyToTheCluster(t *testing.T) {
	files := updateNotifierFiles("")
	files[vmstatFile] = vmstat(0)
	files["sys/class/hwmon/hwmon1/name"], files[alarmFile] = "rpi_volt\n", "0\n"
	setHostFiles(t, files)
	synctest.Test(t, func(t *testing.T) {
		sh, f, _, _ := clusterRouteFile(t)
		sh.Engine = nil
		sh.Collector = metrics.New(fixedHost{metrics.Host{Mounts: []metrics.Mount{{Path: "/", Total: 100, Available: 80}}}}, nilDocker{})
		cutoverSample(t, sh.Collector)
		h, err := Open(sh, f)
		if err != nil {
			t.Fatal(err)
		}
		defer h.Close()
		want := []string{"disk:/", "docker_disk", "memory", "oom_kills", "public_ports", "reboot_required", "undervoltage"}
		for _, r := range h.order {
			for _, check := range r.monitoring.checks(context.Background()) {
				if slices.Contains(want, check.Name()) {
					t.Errorf("%s owns host check %s", r.Config.ID(), check.Name())
				}
			}
		}
		var got []string
		for _, check := range h.cluster.checks(context.Background()) {
			got = append(got, check.Name())
		}
		slices.Sort(got)
		if !slices.Equal(got, want) {
			t.Errorf("cluster checks = %v, want %v", got, want)
		}
	})
}

func TestClusterDiskCheckReportsInodePressure(t *testing.T) {
	sample := metrics.Sample{Host: metrics.Host{Mounts: []metrics.Mount{
		{Path: "/data", Total: 2 << 30, Available: 1 << 30, InodesTotal: 100, InodesFree: 3},
	}}}
	c := &Cluster{samples: func() (metrics.Sample, bool) { return sample, true }}
	for _, check := range c.checks(context.Background()) {
		if check.Name() == "disk:/data" {
			got := check.Run(context.Background())
			if got.State != monitor.Warning || got.Detail != "97.0% inodes used" {
				t.Fatalf("cluster disk result = %+v", got)
			}
			return
		}
	}
	t.Fatal("cluster disk check for /data is missing")
}

func TestOnlyClusterChecksWaitForTheFirstSample(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		sh, f, _, _ := clusterRouteFile(t)
		sh.Engine = nil
		sh.Collector = metrics.New(fixedHost{}, nilDocker{})
		h, err := Open(sh, f)
		if err != nil {
			t.Fatal(err)
		}
		defer h.Close()
		w := h.order[0].monitoring
		recordRelease(t, w.store, "first-sample", monitoredManifest(`,"probes":{"site":{"tcp":"127.0.0.1:1"}}`))
		probeAvailable := func(phase string) {
			t.Helper()
			if !slices.ContainsFunc(w.checks(context.Background()), func(c monitor.Check) bool { return c.Name() == "probe:site" }) {
				t.Errorf("environment probe unavailable %s the first host sample", phase)
			}
		}
		probeAvailable("before")
		if rows := h.order[1].monitoring.checks(context.Background()); rows == nil {
			t.Error("the empty environment returned the retry sentinel")
		}
		if got := h.cluster.checks(context.Background()); got != nil {
			t.Errorf("cluster checks were named before the sample: %v", got)
		}
		cutoverSample(t, sh.Collector)
		probeAvailable("after")
		if !slices.ContainsFunc(h.cluster.checks(context.Background()), func(c monitor.Check) bool { return c.Name() == "memory" }) {
			t.Error("the cluster did not build memory after the first sample")
		}
	})
}

type clusterDelivery struct {
	channel, host, text string
}

func clusterTestDial(deliveries chan<- clusterDelivery) monitor.DialFunc {
	return func(context.Context, string, string) (net.Conn, error) {
		client, server := net.Pipe()
		go func() {
			defer server.Close()
			r, err := http.ReadRequest(bufio.NewReader(server))
			if err != nil {
				return
			}
			defer r.Body.Close()
			body, err := io.ReadAll(r.Body)
			if err != nil {
				return
			}
			delivery := clusterDelivery{channel: "webhook", host: r.Host}
			if strings.HasSuffix(r.URL.Path, "/sendMessage") {
				form, _ := url.ParseQuery(string(body))
				delivery.channel, delivery.text = "telegram", form.Get("text")
			} else {
				var a struct{ Text string }
				if json.Unmarshal(body, &a) != nil {
					return
				}
				delivery.text = a.Text
			}
			select {
			case deliveries <- delivery:
			default:
				return
			}
			if r.Host == "failed.example.test" {
				_, _ = io.WriteString(server, "HTTP/1.1 503 Service Unavailable\r\nContent-Length: 0\r\n\r\n")
				return
			}
			_, _ = io.WriteString(server, "HTTP/1.1 200 OK\r\nContent-Length: 11\r\n\r\n{\"ok\":true}")
		}()
		return client, nil
	}
}

func openCutoverCluster(t *testing.T, sh Shared, f File, deliveries chan<- clusterDelivery) *Cluster {
	t.Helper()
	c, err := OpenCluster(sh, f)
	if err != nil {
		t.Fatal(err)
	}
	if deliveries != nil {
		c.alertConfig.dial = clusterTestDial(deliveries)
	}
	return c
}

func cutoverCheck(t *testing.T, c *Cluster, name string) state.CheckState {
	t.Helper()
	rows, err := c.store.Checks(context.Background())
	if err == nil {
		for _, row := range rows {
			if row.Name == name {
				return row
			}
		}
	}
	t.Fatalf("no stored cluster %s: %v, rows %v", name, err, rows)
	return state.CheckState{}
}

func cutoverMessages(deliveries chan clusterDelivery) []clusterDelivery {
	var messages []clusterDelivery
	for len(deliveries) != 0 {
		messages = append(messages, <-deliveries)
	}
	return messages
}

func cutoverCredential(t *testing.T, c ClusterConfig, name, value string) {
	t.Helper()
	if err := WriteClusterSecret(context.Background(), c, name, []byte(value)); err != nil {
		t.Fatal(err)
	}
}

func TestHostWarningSurvivesRestartAndRecoversOnce(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		_, f, _, _ := clusterRouteFile(t)
		f.TelegramAPIURL = "http://127.0.0.1:19000"
		f.Cluster.Alerts = &ClusterAlerts{Reminder: "0s", Telegram: &manifest.Telegram{BotTokenSecret: "TG", ChatID: "1"}, Webhook: &manifest.Webhook{URLSecret: "HOOK"}}
		deliveries := make(chan clusterDelivery, 16)
		initial := openCutoverCluster(t, Shared{}, f, deliveries)
		initial.Close()
		cutoverCredential(t, f.Cluster, "TG", "fixture-token")
		cutoverCredential(t, f.Cluster, "HOOK", "http://fixture.example.test/hook")
		for _, tc := range []struct {
			packages, detail, notifiedState string
			count                           int
		}{
			{"first", "reboot required for first", monitor.Warning, 2},
			{"second", "reboot required for second", monitor.Warning, 0},
			{"", "no reboot pending", monitor.OK, 2},
		} {
			files := updateNotifierFiles("")
			if tc.packages != "" {
				files["var/run/reboot-required"], files["var/run/reboot-required.pkgs"] = "", tc.packages
			}
			setHostFiles(t, files)
			func() {
				c := openCutoverCluster(t, Shared{}, f, deliveries)
				defer c.Close()
				c.Start(context.Background())
				synctest.Wait()
				row := cutoverCheck(t, c, "reboot_required")
				if row.Detail != tc.detail || row.NotifiedState != tc.notifiedState {
					t.Fatalf("reboot check = %+v, want detail %q and notification %q", row, tc.detail, tc.notifiedState)
				}
				got := cutoverMessages(deliveries)
				var channels []string
				for _, delivery := range got {
					channels = append(channels, delivery.channel)
					want := "server " + c.hostname + " (demo/lab, shop/lab) reboot_required"
					if !strings.Contains(delivery.text, want) {
						t.Errorf("wrong delivery: %+v, want substring %q", delivery, want)
					}
				}
				slices.Sort(channels)
				if len(got) != tc.count || tc.count != 0 && !slices.Equal(channels, []string{"telegram", "webhook"}) {
					t.Errorf("%s: got %v, want %d deliveries", tc.detail, got, tc.count)
				}
			}()
		}
	})
}

func TestClusterPublicPortFindingsSurviveRestart(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		_, f, _, _ := clusterRouteFile(t)
		f.TelegramAPIURL = "http://127.0.0.1:19000"
		f.Cluster.Alerts = &ClusterAlerts{Reminder: "0s", Telegram: &manifest.Telegram{BotTokenSecret: "TG", ChatID: "1"}, Webhook: &manifest.Webhook{URLSecret: "HOOK"}}
		deliveries := make(chan clusterDelivery, 16)
		initial := openCutoverCluster(t, Shared{}, f, deliveries)
		hostname := initial.hostname
		initial.Close()
		cutoverCredential(t, f.Cluster, "TG", "fixture-token")
		cutoverCredential(t, f.Cluster, "HOOK", "http://fixture.example.test/hook")
		subject := "server " + hostname + " (demo/lab, shop/lab) public_ports: "
		const postgres, redis = "0: 00000000:1538 00000000:0000 0A\n", "1: 00000000:18EB 00000000:0000 0A\n"
		for i, tc := range []struct{ sockets, text string }{
			{postgres, "🟠 " + subject + "listening on a public address: 5432 PostgreSQL on 0.0.0.0. A listening port is not proof that it is reachable, since a firewall may sit in front. Not checked: container ports."},
			{postgres + redis, "🟠 new finding: " + subject + "6379 Redis on 0.0.0.0 (published by container redis-a from image redis)"},
			{postgres + redis, ""},
		} {
			setHostFiles(t, map[string]string{"proc/net/tcp": tc.sockets})
			func() {
				sh := Shared{}
				if i > 0 {
					name, image := "redis-a", "redis"
					if i > 1 {
						name, image = "redis-b", "test/redis"
					}
					sh.Engine = acceptanceEngine(t, &acceptanceHost{ports: []engine.PublishedPort{{IP: "0.0.0.0", PublicPort: 6379, Type: "tcp", Container: name, Image: image}}})
				}
				c := openCutoverCluster(t, sh, f, deliveries)
				defer c.Close()
				c.Start(context.Background())
				synctest.Wait()
				if row := cutoverCheck(t, c, "public_ports"); row.State != monitor.Warning || row.NotifiedState != monitor.Warning {
					t.Fatalf("start %d: public_ports = %+v", i+1, row)
				}
			}()
			var want []clusterDelivery
			if tc.text != "" {
				want = []clusterDelivery{{"telegram", "127.0.0.1:19000", tc.text}, {"webhook", "fixture.example.test", tc.text}}
			}
			got := cutoverMessages(deliveries)
			slices.SortFunc(got, func(a, b clusterDelivery) int { return strings.Compare(a.channel, b.channel) })
			if !slices.Equal(got, want) {
				t.Errorf("start %d: deliveries %q, want %q", i+1, got, want)
			}
		}
	})
}

func TestDeliveredPublicPortSurvivesDockerReadFailure(t *testing.T) {
	setHostFiles(t, map[string]string{"proc/net/tcp": "0: 00000000:1538 00000000:0000 0A\n"})
	published, _ := doctorDockerContainers(t, nil, `[{"Names":["/first-db"],"Image":"postgres:16","Ports":[{"IP":"0.0.0.0","PublicPort":5432,"Type":"tcp"}]}]`)
	replacement, _ := doctorDockerContainers(t, nil, `[{"Names":["/replacement-db"],"Image":"test/postgres:17","Ports":[{"IP":"0.0.0.0","PublicPort":5432,"Type":"tcp"}]}]`)
	failed, _ := doctorDockerContainers(t, nil, "not JSON")
	noProtocol, _ := doctorDockerContainers(t, nil, `[{"Names":["/first-db"],"Image":"postgres:16","Ports":[{"IP":"0.0.0.0","PublicPort":5432}]}]`)
	// The readings use real Docker clients, so they are taken before the bubble, whose clock cannot wait on a socket.
	var results []monitor.Result
	for _, e := range []*engine.Engine{published, replacement, failed, replacement, noProtocol, replacement} {
		results = append(results, publicPorts(context.Background(), e, "", nil))
	}
	if !strings.Contains(results[0].Detail, "(published by container first-db from image postgres)") || !strings.Contains(results[1].Detail, "(published by container replacement-db from image test/postgres)") || strings.Contains(results[2].Detail, "published by") || !results[2].FindingsIncomplete || results[3].Detail != results[1].Detail || results[4].Detail != results[2].Detail || !results[4].FindingsIncomplete || results[5].Detail != results[1].Detail {
		t.Fatalf("readings do not lose the publication: %+v", results)
	}
	synctest.Test(t, func(t *testing.T) {
		_, f, _, _ := clusterRouteFile(t)
		f.TelegramAPIURL = "http://127.0.0.1:19000"
		f.Cluster.Alerts = &ClusterAlerts{Reminder: "0s", Telegram: &manifest.Telegram{BotTokenSecret: "TG", ChatID: "1"}, Webhook: &manifest.Webhook{URLSecret: "HOOK"}}
		deliveries := make(chan clusterDelivery, 16)
		initial := openCutoverCluster(t, Shared{}, f, deliveries)
		initial.Close()
		cutoverCredential(t, f.Cluster, "TG", "fixture-token")
		cutoverCredential(t, f.Cluster, "HOOK", "http://fixture.example.test/hook")
		for i, res := range results {
			func() {
				c := openCutoverCluster(t, Shared{}, f, deliveries)
				defer c.Close()
				m := &monitor.Monitor{Server: c.hostname, Hosted: c.hosted, Store: c.store, Notifier: c.notifier,
					Checks: func(context.Context) []monitor.Check {
						return []monitor.Check{monitor.NewFunc("public_ports", hostCheckInterval, 1, func(context.Context) monitor.Result { return res })}
					}}
				ctx, cancel := context.WithCancel(context.Background())
				done := make(chan struct{})
				go func() { defer close(done); m.Run(ctx) }()
				synctest.Wait()
				cancel()
				<-done
				if row := cutoverCheck(t, c, "public_ports"); !slices.Equal(row.DeliveredKeys, []string{"0.0.0.0:5432"}) || row.Detail != res.Detail {
					t.Fatalf("reading %d: public_ports = %+v", i+1, row)
				}
			}()
			// Only the first reading alerts: losing and regaining the publication keeps the delivered binding.
			got := cutoverMessages(deliveries)
			want := 0
			if i == 0 {
				want = 2
			}
			if len(got) != want {
				t.Errorf("reading %d: deliveries %q, want %d", i+1, got, want)
			}
			for _, d := range got {
				if !strings.HasPrefix(d.text, "🟠 server ") || !strings.Contains(d.text, "5432 PostgreSQL on 0.0.0.0 (published by container first-db from image postgres)") {
					t.Errorf("reading %d: unexpected delivery %+v", i+1, d)
				}
			}
		}
	})
}

func TestSetupCredentialCorrectionRetriesPendingHostWarning(t *testing.T) {
	files := updateNotifierFiles("")
	files["var/run/reboot-required"] = ""
	setHostFiles(t, files)
	synctest.Test(t, func(t *testing.T) {
		_, f, _, _ := clusterRouteFile(t)
		f.Cluster.Alerts = &ClusterAlerts{Reminder: "0s", Webhook: &manifest.Webhook{URLSecret: "HOOK"}}
		deliveries := make(chan clusterDelivery, 16)
		logs := make(chan string, 16)
		sh := Shared{Log: testMessageLogger(func(s string) {
			select {
			case logs <- s:
			default:
			}
		})}
		initial := openCutoverCluster(t, sh, f, deliveries)
		initial.Close()
		cutoverCredential(t, f.Cluster, "HOOK", "http://failed.example.test/hook")
		begin := time.Now()
		for i, want := range []string{"failed.example.test", "fixed.example.test", ""} {
			if i > 0 {
				cutoverCredential(t, f.Cluster, "HOOK", "http://fixed.example.test/hook")
			}
			func() {
				c := openCutoverCluster(t, sh, f, deliveries)
				defer c.Close()
				c.Start(context.Background())
				synctest.Wait()
				got := cutoverMessages(deliveries)
				if want == "" && len(got) != 0 || want != "" && (len(got) != 1 || got[0].host != want) {
					t.Fatalf("start %d: sends %+v, want one to %q when nonempty", i+1, got, want)
				}
				row := cutoverCheck(t, c, "reboot_required")
				if i == 0 {
					select {
					case msg := <-logs:
						if !strings.Contains(msg, "alert not sent for reboot_required: webhook: webhook returned HTTP 503") {
							t.Fatalf("failure log = %q", msg)
						}
					default:
						t.Fatal("delivery failure was not finished and logged")
					}
					if row.NotifiedState != "" || !row.Notified.IsZero() {
						t.Fatalf("failed warning counted as delivered: %+v", row)
					}
				} else if row.NotifiedState != monitor.Warning || time.Since(begin) >= 30*time.Second {
					t.Fatalf("pending warning did not deliver on first evaluation: %+v after %s", row, time.Since(begin))
				}
			}()
		}
	})
}

func TestClusterRecordsChecksWithoutUsableChannels(t *testing.T) {
	setHostFiles(t, updateNotifierFiles(""))
	synctest.Test(t, func(t *testing.T) {
		_, f, ids, readers := clusterRouteFile(t)
		for _, alerts := range []*ClusterAlerts{nil, {Webhook: &manifest.Webhook{URLSecret: "HOOK"}}} {
			f.Cluster.Alerts = alerts
			func() {
				c := openCutoverCluster(t, Shared{}, f, nil)
				defer c.Close()
				c.Start(context.Background())
				synctest.Wait()
				if row := cutoverCheck(t, c, "reboot_required"); row.State != monitor.OK {
					t.Errorf("reboot with no usable channel: %+v", row)
				}
				if alerts != nil {
					if row := cutoverCheck(t, c, "webhook"); row.State != monitor.Warning || row.NotifiedState != "" {
						t.Errorf("missing webhook: %+v", row)
					}
				}
			}()
		}
		cutoverCredential(t, f.Cluster, "HOOK", "http://fixture.example.test/hook")
		h, err := Open(Shared{}, f)
		if err != nil {
			t.Fatal(err)
		}
		defer h.Close()
		w := serve(h, "GET", ids[0].APIPath()+"doctor", readers[0], "")
		var body struct{ Checks []api.Check }
		if w.Code != 200 || json.Unmarshal(w.Body.Bytes(), &body) != nil {
			t.Fatalf("doctor: %d %s", w.Code, w.Body.String())
		}
		if check, found := findCheck(body.Checks, "cluster_webhook"); !found || !check.OK || check.Critical {
			t.Errorf("doctor readiness: %+v", check)
		}
	})
}

type blockingHostFiles struct {
	fs.FS
	read, release chan struct{}
}

func (f blockingHostFiles) Open(name string) (fs.File, error) {
	if name == "proc/net/tcp" {
		close(f.read)
		<-f.release
	}
	return f.FS.Open(name)
}

func TestHostCloseDrainsClusterMonitorBeforeClosingItsStore(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		_, f, _, _ := clusterRouteFile(t)
		unstarted := openCutoverCluster(t, Shared{}, f, nil)
		(&Host{cluster: unstarted}).Close()
		if _, err := unstarted.store.Checks(context.Background()); !errors.Is(err, state.ErrClosed) {
			t.Fatalf("close-before-start left the store open: %v", err)
		}
		c := openCutoverCluster(t, Shared{}, f, nil)
		h := &Host{cluster: c}
		finished := make(chan struct{})
		read, release := make(chan struct{}), make(chan struct{})
		unblock := sync.OnceFunc(func() { close(release) })
		saved := hostFiles
		hostFiles = blockingHostFiles{FS: saved, read: read, release: release}
		defer func() { hostFiles = saved }()
		defer func() {
			unblock()
			if finished != nil {
				h.Close()
			}
		}()
		if err := h.Start(context.Background()); err != nil {
			t.Fatal(err)
		}
		synctest.Wait()
		select {
		case <-read:
		default:
			t.Fatal("Host.Start did not start the cluster monitor")
		}
		done := finished
		go func() { h.Close(); close(done) }()
		finished = nil
		defer func() { unblock(); <-done }()
		synctest.Wait()
		select {
		case <-done:
			t.Fatal("Host.Close returned while the host check was blocked")
		default:
		}
		if _, err := c.store.Checks(context.Background()); err != nil {
			t.Errorf("cluster store closed before the worker drained: %v", err)
		}
		unblock()
		<-done
		if _, err := c.store.Checks(context.Background()); !errors.Is(err, state.ErrClosed) {
			t.Errorf("cluster store remained open after shutdown: %v", err)
		}
	})
}

func TestClusterMonitorGetsSortedHostedEnvironments(t *testing.T) {
	if got := hostedNames(nil); len(got) != 0 {
		t.Errorf("hostedNames(nil) = %v, want empty", got)
	}
	// Project a-b sorts after a by Project name; string-sorting "a/x" and "a-b/x" reverses them.
	if got := hostedNames([]Hosted{
		{Project: "a-b", Environment: "x"},
		{Project: "a", Environment: "x"},
	}); !slices.Equal(got, []string{"a/x", "a-b/x"}) {
		t.Errorf("hostedNames(a, a-b) = %v, want [a/x a-b/x]", got)
	}
	sh, f := hostedFile(t,
		scope.ID{Project: "shop", Environment: "prod"},
		scope.ID{Project: "blog", Environment: "prod"},
	)
	c, err := OpenCluster(sh, f)
	if err != nil {
		t.Fatal(err)
	}
	defer c.Close()
	want := []string{"blog/prod", "shop/prod"}
	if !slices.Equal(c.hosted, want) {
		t.Errorf("OpenCluster hosted = %v, want %v", c.hosted, want)
	}
	c.Start(context.Background())
	if !slices.Equal(c.mon.Hosted, want) {
		t.Errorf("monitor Hosted = %v, want %v", c.mon.Hosted, want)
	}
}
