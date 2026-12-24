package agent

import (
	"context"
	"errors"
	"io/fs"
	"net"
	"net/http"
	"os"
	"reflect"
	"slices"
	"strconv"
	"strings"
	"testing"
	"testing/fstest"
	"time"
	"unicode/utf8"

	"kedgr/internal/cloudflare"
	"kedgr/internal/dialtest"
	"kedgr/internal/engine"
	"kedgr/internal/monitor"
	"kedgr/internal/observation"
)

// observedTCP is rows as observePublishedTCP returns them.
func observedTCP(t *testing.T, rows []engine.PublishedPort) []engine.PublishedPort {
	t.Helper()
	return observation.Fold(observePublishedTCP(t.Context(), acceptanceEngine(t, &acceptanceHost{ports: rows})),
		func(tcp []engine.PublishedPort) []engine.PublishedPort { return tcp },
		func() []engine.PublishedPort { t.Error("publications reported absent"); return nil },
		func(reason string) []engine.PublishedPort { t.Errorf("publications unknown: %s", reason); return nil },
	)
}

func TestObservePublishedTCPRequiresProtocolEvidence(t *testing.T) {
	const absent, unknown = "absent", "unknown: container ports"
	outcome := func(ctx context.Context, e *engine.Engine) string {
		return observation.Fold(observePublishedTCP(ctx, e),
			func(tcp []engine.PublishedPort) string {
				var rows []string
				for _, p := range tcp {
					rows = append(rows, exposedPort{Port: p.PublicPort, Address: p.IP}.key()+" "+p.Container)
				}
				return strings.Join(rows, ", ")
			},
			func() string { return absent },
			func(reason string) string { return "unknown: " + reason },
		)
	}
	row := func(fields string) string { return `{"IP":"0.0.0.0","PublicPort":5432` + fields + `}` }
	list := func(ports ...string) string {
		return `[{"Names":["/db"],"Ports":[` + strings.Join(ports, ",") + `]}]`
	}
	valid := row(`,"Type":"tcp"`)
	for _, tc := range []struct{ name, containers, want string }{
		{"missing type", list(row("")), unknown},
		{"null type", list(row(`,"Type":null`)), unknown},
		{"empty type", list(row(`,"Type":""`)), unknown},
		{"mistyped type", list(row(`,"Type":6`)), unknown},
		{"upper-case type", list(row(`,"Type":"TCP"`)), unknown},
		{"unknown type", list(row(`,"Type":"quic"`)), unknown},
		{"missing address", list(`{"PublicPort":5432,"Type":"tcp"}`), unknown},
		{"invalid address", list(`{"IP":"private-canary","PublicPort":5432,"Type":"tcp"}`), unknown},
		{"malformed later row", list(valid, row("")), unknown},
		{"malformed private row", list(valid, `{"IP":"127.0.0.1","PublicPort":5433}`), unknown},
		{"trailing bytes", list(valid) + "{}", unknown},
		{"cut answer", strings.TrimSuffix(list(valid), "]"), unknown},
		{"null answer", "null", unknown},
		{"no containers", "[]", absent},
		{"no ports", `[{"Names":["/db"],"Ports":null},{"Names":["/web"]}]`, absent},
		{"not published", list(`{"PrivatePort":5432}`), absent},
		{"private address", list(`{"IP":"127.0.0.1","PublicPort":5432,"Type":"tcp"}`), absent},
		{"other protocols", list(row(`,"Type":"udp"`), row(`,"Type":"sctp"`), `{"PublicPort":53,"Type":"udp"}`), absent},
		{"public address", list(valid, row(`,"Type":"udp"`), `{"IP":"0:0:0:0:0:0:0:0","PublicPort":5432,"Type":"tcp"}`), "0.0.0.0:5432 db, [::]:5432 db"},
		{"duplicate bindings", list(valid, valid), "0.0.0.0:5432 db, 0.0.0.0:5432 db"},
	} {
		e, _ := doctorDockerContainers(t, nil, tc.containers)
		if got := outcome(t.Context(), e); got != tc.want {
			t.Errorf("%s: %s, want %s", tc.name, got, tc.want)
		}
	}

	canceled, cancel := context.WithCancel(t.Context())
	cancel()
	rows := []engine.PublishedPort{{IP: "0.0.0.0", PublicPort: 5432, Type: "tcp"}}
	for name, got := range map[string]string{
		"no daemon":            outcome(t.Context(), nil),
		"canceled":             outcome(canceled, acceptanceEngine(t, &acceptanceHost{ports: rows})),
		"canceled, empty list": outcome(canceled, acceptanceEngine(t, &acceptanceHost{})),
		"rows with an error":   outcome(t.Context(), acceptanceEngine(t, &acceptanceHost{ports: rows, err: errors.New("private-canary")})),
	} {
		if got != unknown {
			t.Errorf("%s: %s, want %s", name, got, unknown)
		}
	}
}

func TestPublicPortIdentityUsesAddressAndPort(t *testing.T) {
	ex := exposures([]listener{{net.ParseIP("0.0.0.0"), 5432}, {net.ParseIP("::"), 5432}, {net.ParseIP("203.0.113.7"), 5432}, {net.ParseIP("0.0.0.0"), 5433}}, observedTCP(t, []engine.PublishedPort{
		{IP: "0:0:0:0:0:0:0:0", PublicPort: 5432, Type: "tcp"},
		{IP: "::ffff:203.0.113.7", PublicPort: 5432, Type: "tcp"},
	}))
	var keys []string
	for _, p := range ex {
		keys = append(keys, p.key())
		before := p.key()
		for _, publisher := range []*engine.PublishedPort{nil, {Container: "first", Image: "postgres"}, {Container: "second", Image: "redis"}} {
			p.Publisher = publisher
			if p.key() != before {
				t.Fatal("publication annotation changed identity")
			}
		}
	}
	want := []string{"0.0.0.0:5432", "203.0.113.7:5432", "[::]:5432", "0.0.0.0:5433"}
	if !reflect.DeepEqual(keys, want) {
		t.Fatalf("keys %v, want %v", keys, want)
	}
}

func TestPublicPortsReadingDistinguishesEmptyFromUnavailable(t *testing.T) {
	for _, tc := range []struct{ name, containers, missing string }{
		{"empty", "[]", ""},
		{"Docker error", "not JSON", "container ports"},
		{"malformed address", `[{"Ports":[{"IP":"invalid","PublicPort":5432,"Type":"tcp"}]}]`, "container ports"},
		{"host error", "[]", "host sockets"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			files := map[string]string{"proc/net/tcp": ""}
			if tc.name == "host error" {
				files = map[string]string{}
			}
			setHostFiles(t, files)
			e, _ := doctorDockerContainers(t, nil, tc.containers)
			ports, missing := readPublicPorts(context.Background(), e).exposed()
			if len(ports) != 0 || strings.Join(missing, ",") != tc.missing {
				t.Fatalf("reading %+v without %q, want missing %q", ports, missing, tc.missing)
			}
		})
	}
	setHostFiles(t, map[string]string{"proc/net/tcp": ""})
	if _, missing := readPublicPorts(context.Background(), nil).exposed(); !reflect.DeepEqual(missing, []string{"container ports"}) {
		t.Fatalf("unavailable Docker: missing %q", missing)
	}
}

func TestPublicPortsReadingIgnoresSCTPPublications(t *testing.T) {
	setHostFiles(t, map[string]string{"proc/net/tcp": ""})
	e, _ := doctorDockerContainers(t, nil, `[{"Names":["/test-db"],"Image":"postgres:16","Ports":[
		{"IP":"0.0.0.0","PublicPort":9899,"Type":"sctp"},
		{"IP":"0.0.0.0","PublicPort":5432,"Type":"tcp"}]}]`)
	got, missing := readPublicPorts(context.Background(), e).exposed()
	want := []exposedPort{{Port: 5432, Address: "0.0.0.0", Publisher: &engine.PublishedPort{IP: "0.0.0.0", PublicPort: 5432, Type: "tcp", Container: "test-db", Image: "postgres"}}}
	if len(missing) != 0 || !reflect.DeepEqual(got, want) {
		t.Fatalf("reading %+v without %q, want ports %v with no missing sources", got, missing, want)
	}
}

func TestPublicPortsOrdersUnacceptedWarningsFirst(t *testing.T) {
	var ex []exposedPort
	accepted := map[string]bool{}
	for port := uint16(1000); port < 1040; port++ {
		p := exposedPort{Port: port, Address: "0.0.0.0"}
		ex = append(ex, p)
		accepted[p.key()] = true
	}
	ex = append(ex, exposedPort{Port: 65000, Address: "0.0.0.0", Publisher: &engine.PublishedPort{Container: strings.Repeat("n", 33), Image: strings.Repeat("i", 43) + "/image"}})
	got := publicPortsResult(ex, nil, 0, accepted)
	if got.State != monitor.Warning || !strings.HasPrefix(got.Detail, "listening on a public address: 65000 on 0.0.0.0 (published by container nnnnnnnnnnnnnnnnnnnnnnnnnnnnn… from image …iiiiiiiiiiiiiiiiiiiiiiiiiiiiiiiiiiiiiii/image), 1000 on 0.0.0.0 (accepted)") || !strings.Contains(got.Detail[:512], "65000") {
		t.Fatalf("warning hidden by accepted ports: %+v", got)
	}
}

func TestPublicPortsFindingsExcludeAcceptedAndQuietPorts(t *testing.T) {
	ex := exposures(nil, []engine.PublishedPort{
		{IP: "0.0.0.0", PublicPort: 22, Type: "tcp", Container: "test-publisher", Image: "test/image"},
		{IP: "0.0.0.0", PublicPort: 80, Type: "tcp", Container: "test-publisher", Image: "test/image"},
		{IP: "::", PublicPort: 80, Type: "tcp", Container: "test-publisher", Image: "test/image"},
		{IP: "0.0.0.0", PublicPort: 443, Type: "tcp", Container: "test-publisher", Image: "test/image"},
		{IP: "0.0.0.0", PublicPort: 5432, Type: "tcp", Container: "test-publisher", Image: "test/image"},
		{IP: "::", PublicPort: 5432, Type: "tcp", Container: "test-publisher", Image: "test/image"},
		{IP: "0.0.0.0", PublicPort: 6379, Type: "tcp", Container: "test-publisher", Image: "test/image"},
		{IP: "0.0.0.0", PublicPort: 6379, Type: "tcp", Container: "test-publisher", Image: "test/image"},
		{IP: "::", PublicPort: 6379, Type: "tcp", Container: "test-publisher", Image: "test/image"},
		{IP: "0.0.0.0", PublicPort: 7000, Type: "tcp", Container: "test-publisher", Image: "test/image"},
		{IP: "0.0.0.0", PublicPort: 7946, Type: "tcp", Container: "test-publisher", Image: "test/image"},
	})
	got := publicPortsResult(ex, []string{"host sockets"}, 0, map[string]bool{"0.0.0.0:5432": true, "[::]:5432": true, "0.0.0.0:7000": true})
	want := []monitor.Finding{
		{Key: "0.0.0.0:6379", Text: "6379 Redis on 0.0.0.0 (published by container test-publisher from image test/image)"},
		{Key: "[::]:6379", Text: "6379 Redis on :: (published by container test-publisher from image test/image)"},
		{Key: "0.0.0.0:7946", Text: "7946 Swarm gossip on 0.0.0.0 (published by container test-publisher from image test/image)"},
	}
	if got.State != monitor.Warning || !got.FindingsIncomplete || !reflect.DeepEqual(got.Findings, want) {
		t.Fatalf("mixed findings: %+v", got)
	}
	wantLines := []string{
		"6379 Redis on 0.0.0.0 (published by container test-publisher from image test/image)",
		"6379 Redis on :: (published by container test-publisher from image test/image)",
		"7946 Swarm gossip on 0.0.0.0 (published by container test-publisher from image test/image)",
		"22 SSH on 0.0.0.0 (published by container test-publisher from image test/image)",
		"80 HTTP on 0.0.0.0 (published by container test-publisher from image test/image)",
		"80 HTTP on :: (published by container test-publisher from image test/image)",
		"443 HTTPS on 0.0.0.0 (published by container test-publisher from image test/image)",
		"5432 PostgreSQL on 0.0.0.0 (published by container test-publisher from image test/image) (accepted)",
		"5432 PostgreSQL on :: (published by container test-publisher from image test/image) (accepted)",
		"7000 on 0.0.0.0 (published by container test-publisher from image test/image) (accepted)",
	}
	if !strings.HasPrefix(got.Detail, "listening on a public address: "+strings.Join(wantLines, ", ")+". ") {
		t.Fatalf("mixed display order: %s", got.Detail)
	}
	accepted := map[string]bool{}
	for _, p := range ex {
		accepted[p.key()] = true
	}
	for _, ports := range [][]exposedPort{ex, ex[:3], {}} {
		res := publicPortsResult(ports, nil, 0, accepted)
		if res.State != monitor.OK || res.Findings == nil || len(res.Findings) != 0 || res.FindingsIncomplete {
			t.Errorf("no warning findings: %+v", res)
		}
	}
	quiet := publicPortsResult(ex[:3], nil, 0, nil)
	if quiet.State != monitor.OK || len(quiet.Findings) != 0 {
		t.Fatalf("quiet ports: %+v", quiet)
	}
}

func TestAcceptedPublishedPortSurvivesDockerOutage(t *testing.T) {
	setHostFiles(t, map[string]string{"proc/net/tcp": "0: 00000000:1538 00000000:0000 0A\n"})
	e, _ := doctorDockerContainers(t, nil, `[{"Names":["/test-db"],"Image":"postgres:16","Ports":[{"IP":"0.0.0.0","PublicPort":5432,"Type":"tcp"}]}]`)
	ports, missing := readPublicPorts(context.Background(), e).exposed()
	if len(ports) != 1 || ports[0].Publisher == nil || len(missing) != 0 {
		t.Fatalf("published reading: %+v without %q", ports, missing)
	}
	accepted := map[string]bool{ports[0].key(): true}
	failed, _ := doctorDockerContainers(t, nil, "not JSON")
	ports, missing = readPublicPorts(context.Background(), failed).exposed()
	got := publicPortsResult(ports, missing, 0, accepted)
	if got.State != monitor.Unknown || len(got.Findings) != 0 || !got.FindingsIncomplete || !strings.Contains(got.Detail, "5432 PostgreSQL on 0.0.0.0 (accepted)") || !strings.Contains(got.Detail, "Not checked: container ports") {
		t.Fatalf("accepted binding during Docker outage: %+v", got)
	}
}

// procNetTCP is /proc/net/tcp as the kernel writes it. Its LISTEN lines cover loopback, private, VPN, link-local and public
// addresses, and its other lines are sockets in other states, which the check ignores.
const procNetTCP = `  sl  local_address rem_address   st tx_queue rx_queue tr tm->when retrnsmt   uid  timeout inode
   0: 0100007F:1F90 00000000:0000 0A 00000000:00000000 00:00000000 00000000  1000        0 101 1 0000000000000000 100 0 0 10 0
   1: 00000000:0016 00000000:0000 0A 00000000:00000000 00:00000000 00000000     0        0 102 1 0000000000000000 100 0 0 10 0
   2: 0500000A:1538 00000000:0000 0A 00000000:00000000 00:00000000 00000000     0        0 103 1 0000000000000000 100 0 0 10 0
   3: 077100CB:0BB8 00000000:0000 0A 00000000:00000000 00:00000000 00000000     0        0 104 1 0000000000000000 100 0 0 10 0
   4: 09004064:0050 00000000:0000 0A 00000000:00000000 00:00000000 00000000     0        0 105 1 0000000000000000 100 0 0 10 0
   5: 010AFEA9:01BB 00000000:0000 0A 00000000:00000000 00:00000000 00000000     0        0 106 1 0000000000000000 100 0 0 10 0
   6: 0A01A8C0:0947 00000000:0000 0A 00000000:00000000 00:00000000 00000000     0        0 107 1 0000000000000000 100 0 0 10 0
   7: 077100CB:0947 0100007F:D2F0 01 00000000:00000000 00:00000000 00000000     0        0 108 1 0000000000000000 100 0 0 10 0
   8: 00000000:1F0A 00000000:0000 0A 00000000:00000000 00:00000000 00000000     0        0 109 1 0000000000000000 100 0 0 10 0
   9: 00000000:270F 00000000:0000 06 00000000:00000000 00:00000000 00000000     0        0 110 1 0000000000000000 100 0 0 10 0
`

// procNetTCP6 is /proc/net/tcp6 as the kernel writes it: IPv6 listeners, and an IPv4-mapped listener on each side of the
// private boundary.
const procNetTCP6 = `  sl  local_address                         remote_address                        st tx_queue rx_queue tr tm->when retrnsmt   uid  timeout inode
   0: 00000000000000000000000000000000:1F90 00000000000000000000000000000000:0000 0A 00000000:00000000 00:00000000 00000000     0        0 201 1 0000000000000000 100 0 0 10 0
   1: 00000000000000000000000001000000:0BB8 00000000000000000000000000000000:0000 0A 00000000:00000000 00:00000000 00000000     0        0 202 1 0000000000000000 100 0 0 10 0
   2: 0000000000000000FFFF00000500000A:0050 00000000000000000000000000000000:0000 0A 00000000:00000000 00:00000000 00000000     0        0 203 1 0000000000000000 100 0 0 10 0
   3: 0000000000000000FFFF0000077100CB:01BB 00000000000000000000000000000000:0000 0A 00000000:00000000 00:00000000 00000000     0        0 204 1 0000000000000000 100 0 0 10 0
   4: B80D0120000000000000000001000000:01BB 00000000000000000000000000000000:0000 0A 00000000:00000000 00:00000000 00000000     0        0 205 1 0000000000000000 100 0 0 10 0
   5: 000000FD000000000000000001000000:1538 00000000000000000000000000000000:0000 0A 00000000:00000000 00:00000000 00000000     0        0 206 1 0000000000000000 100 0 0 10 0
`

// TestMain gives the whole package an empty host, so no test depends on the sockets of the machine that runs it: a test that
// counts alerts would otherwise see the public listeners of a developer's workstation. Tests that need host files set them
// with setHostFiles.
func TestMain(m *testing.M) {
	hostFiles = fstest.MapFS{}
	monitor.RepanicRuntimeErrorsForTest(true)
	// Empty configs must refuse outside API calls without a DNS lookup, including inside synctest bubbles.
	cloudflare.DefaultBaseURL = "https://" + dialtest.Refused
	monitor.DefaultTelegramURL = "https://" + dialtest.Refused
	http.DefaultTransport = dialtest.Client().Transport
	os.Exit(m.Run())
}

// A check that faults on a broken fake must stop this package's tests: TestMain turns the monitor's recovery of it off.
func TestAFaultInACheckStopsTheTests(t *testing.T) {
	was := monitor.RepanicRuntimeErrorsForTest(true)
	monitor.RepanicRuntimeErrorsForTest(was)
	if !was {
		t.Error("the monitor recovers runtime errors in this package's tests")
	}
}

// setHostFiles makes the host's files these for the rest of the test. The names are those the host checks read, relative to
// the host's root, such as proc/net/tcp.
func setHostFiles(t *testing.T, files map[string]string) {
	t.Helper()
	m := fstest.MapFS{}
	for name, body := range files {
		m[name] = &fstest.MapFile{Data: []byte(body)}
	}
	setHostFS(t, m)
}

// setHostFS makes fsys the host's file system for the rest of the test.
func setHostFS(t *testing.T, fsys fs.FS) {
	t.Helper()
	saved := hostFiles
	hostFiles = fsys
	t.Cleanup(func() { hostFiles = saved })
}

// updateNotifierFiles are the host files of a host that provides the reboot mechanism, with the TCP tables given.
func updateNotifierFiles(tcp string) map[string]string {
	return map[string]string{
		"proc/net/tcp": tcp,
		"usr/share/update-notifier/notify-reboot-required": "",
	}
}

// listenerStrings renders the listeners as host:port, in order.
func listenerStrings(ls []listener) []string {
	out := make([]string, 0, len(ls))
	for _, l := range ls {
		out = append(out, net.JoinHostPort(l.IP.String(), strconv.Itoa(int(l.Port))))
	}
	return out
}

func TestProcNetReadsTheListeningSockets(t *testing.T) {
	got, err := parseListeners(strings.NewReader(procNetTCP))
	if err != nil {
		t.Fatal(err)
	}
	want := []string{
		"127.0.0.1:8080", "0.0.0.0:22", "10.0.0.5:5432", "203.0.113.7:3000", "100.64.0.9:80",
		"169.254.10.1:443", "192.168.1.10:2375", "0.0.0.0:7946",
	}
	if strings.Join(listenerStrings(got), " ") != strings.Join(want, " ") {
		t.Fatalf("tcp listeners:\n got %v\nwant %v", listenerStrings(got), want)
	}

	got, err = parseListeners(strings.NewReader(procNetTCP6))
	if err != nil {
		t.Fatal(err)
	}
	want = []string{"[::]:8080", "[::1]:3000", "10.0.0.5:80", "203.0.113.7:443", "[2001:db8::1]:443", "[fd00::1]:5432"}
	if strings.Join(listenerStrings(got), " ") != strings.Join(want, " ") {
		t.Fatalf("tcp6 listeners:\n got %v\nwant %v", listenerStrings(got), want)
	}
}

func TestProcNetRejectsAMalformedAddress(t *testing.T) {
	if _, err := parseListeners(strings.NewReader("   0: 0100ZZZZ:1F90 00000000:0000 0A\n")); err == nil {
		t.Fatal("a malformed address was accepted")
	}
}

func TestPublicAddressFollowsTheHostRules(t *testing.T) {
	for addr, public := range map[string]bool{
		"127.0.0.1":     false,
		"::1":           false,
		"10.1.2.3":      false,
		"172.16.0.1":    false,
		"192.168.1.1":   false,
		"fd00::1":       false,
		"169.254.10.1":  false,
		"fe80::1":       false,
		"100.64.0.9":    false,
		"100.127.255.1": false,
		"0.0.0.0":       true,
		"::":            true,
		"203.0.113.7":   true,
		"100.128.0.1":   true,
		"2001:db8::1":   true,
	} {
		if got := publicAddress(net.ParseIP(addr)); got != public {
			t.Errorf("%s: public %v, want %v", addr, got, public)
		}
	}
}

// TestListenRuleIsPinned pins which addresses the agent accepts to listen on. The rule is shared with the public ports check,
// so a change to it shows here first.
func TestListenRuleIsPinned(t *testing.T) {
	base := Config{Project: "demo", Environment: "lab", Tokens: []Token{{Digest: Digest(monitoringToken("a")), Scope: "read"}}}
	for addr, ok := range map[string]bool{
		"127.0.0.1:9999":   true,
		"[::1]:9999":       true,
		"10.1.2.3:9999":    true,
		"172.16.0.1:9999":  true,
		"192.168.1.1:9999": true,
		"[fd00::1]:9999":   true,
		"100.64.0.1:9999":  true,
		"169.254.1.1:9999": false,
		"0.0.0.0:9999":     false,
		"203.0.113.1:9999": false,
		"224.0.0.1:9999":   false,
	} {
		c := base
		c.Listen = addr
		if err := c.Validate(); (err == nil) != ok {
			t.Errorf("%s: valid %v, error %v", addr, err == nil, err)
		}
	}
}

func TestPublicPortsWarnsAboutAPublishedDatabase(t *testing.T) {
	// docker-proxy listens on 0.0.0.0:5432 for the published port, so the same port shows as a listener and as a container's.
	setHostFiles(t, updateNotifierFiles(procNetTCP+"  10: 00000000:1538 00000000:0000 0A\n"))
	e, _ := doctorDockerContainers(t, map[string]string{}, `[{"Names":["/test-db"],"Image":"postgres:16","Ports":[
		{"IP":"0.0.0.0","PrivatePort":5432,"PublicPort":5432,"Type":"tcp"},
		{"IP":"0.0.0.0","PrivatePort":53,"PublicPort":5353,"Type":"udp"},
		{"PrivatePort":6379,"Type":"tcp"}]}]`)
	res := publicPorts(context.Background(), e, "10.0.0.5:9999", nil)
	if res.State != monitor.Warning {
		t.Fatalf("state %s, want warning: %+v", res.State, res)
	}
	if !strings.Contains(res.Detail, "5432 PostgreSQL on 0.0.0.0 (published by container test-db from image postgres)") {
		t.Fatalf("detail does not name the database: %q", res.Detail)
	}
	if strings.Count(res.Detail, "5432 PostgreSQL") != 1 {
		t.Errorf("the port is listed more than once: %q", res.Detail)
	}
	if strings.Contains(res.Detail, "5353") {
		t.Errorf("a UDP port is listed: %q", res.Detail)
	}
	if !strings.Contains(res.Detail, "not proof that it is reachable") {
		t.Errorf("detail does not say a listening port may not be reachable: %q", res.Detail)
	}
}

func TestPublicPortsListsWebAndSSHWithoutWarning(t *testing.T) {
	setHostFiles(t, map[string]string{"proc/net/tcp": `  sl  local_address rem_address   st
   0: 00000000:0016 00000000:0000 0A
   1: 00000000:0050 00000000:0000 0A
   2: 00000000:01BB 00000000:0000 0A
   3: 0500000A:1538 00000000:0000 0A
   4: 0100007F:1F90 00000000:0000 0A
`})
	e, _ := doctorDocker(t, map[string]string{})
	res := publicPorts(context.Background(), e, "10.0.0.5:9999", nil)
	if res.State != monitor.OK {
		t.Fatalf("state %s, want ok: %+v", res.State, res)
	}
	for _, want := range []string{"22 SSH on 0.0.0.0", "80 HTTP on 0.0.0.0", "443 HTTPS on 0.0.0.0", "not proof that it is reachable"} {
		if !strings.Contains(res.Detail, want) {
			t.Errorf("detail lacks %q: %q", want, res.Detail)
		}
	}
	if strings.Contains(res.Detail, "5432") {
		t.Errorf("a private port is listed: %q", res.Detail)
	}
}

func TestPublicPortsIsOKWhenNothingIsPublic(t *testing.T) {
	setHostFiles(t, map[string]string{"proc/net/tcp": `  sl  local_address rem_address   st
   0: 0100007F:1F90 00000000:0000 0A
   1: 0500000A:1538 00000000:0000 0A
`})
	e, _ := doctorDocker(t, map[string]string{})
	res := publicPorts(context.Background(), e, "10.0.0.5:9999", nil)
	if res.State != monitor.OK || res.Detail != "no port listens on a public address" {
		t.Fatalf("nothing public: %+v", res)
	}
}

func TestPublicPortsNamesTheAgentsOwnPort(t *testing.T) {
	setHostFiles(t, map[string]string{"proc/net/tcp": `  sl  local_address rem_address   st
   0: 00000000:270F 00000000:0000 0A
`})
	e, _ := doctorDocker(t, map[string]string{})
	res := publicPorts(context.Background(), e, "10.0.0.5:9999", nil)
	if res.State != monitor.Warning || !strings.Contains(res.Detail, "9999 kedgr agent on 0.0.0.0") {
		t.Fatalf("agent port: %+v", res)
	}
}

func TestPublicPortsIsUnknownWhenASourceIsMissing(t *testing.T) {
	setHostFiles(t, map[string]string{"proc/net/tcp": `  sl  local_address rem_address   st
   0: 00000000:0016 00000000:0000 0A
`})
	res := publicPorts(context.Background(), nil, "10.0.0.5:9999", nil)
	if res.State != monitor.Unknown || !strings.Contains(res.Detail, "Not checked: container ports") {
		t.Fatalf("without Docker: %+v", res)
	}

	setHostFiles(t, map[string]string{})
	e, _ := doctorDocker(t, map[string]string{})
	res = publicPorts(context.Background(), e, "10.0.0.5:9999", nil)
	if res.State != monitor.Unknown || !strings.Contains(res.Detail, "Not checked: host sockets") {
		t.Fatalf("without /proc: %+v", res)
	}
}

// A kernel without IPv6 has no tcp6 file, which is not a missing source: the check still answers.
func TestPublicPortsAcceptsAKernelWithoutIPv6(t *testing.T) {
	setHostFiles(t, map[string]string{"proc/net/tcp": `  sl  local_address rem_address   st
   0: 00000000:0016 00000000:0000 0A
`})
	e, _ := doctorDocker(t, map[string]string{})
	res := publicPorts(context.Background(), e, "10.0.0.5:9999", nil)
	if res.State != monitor.OK {
		t.Fatalf("without tcp6: %+v", res)
	}
}

func TestDoctorShowsTheHostChecksAsWarnings(t *testing.T) {
	files := updateNotifierFiles(procNetTCP)
	files["var/run/reboot-required"] = ""
	files["var/run/reboot-required.pkgs"] = "libc6\n"
	setHostFiles(t, files)
	e, _ := doctorDockerContainers(t, map[string]string{}, `[{"Names":["/test-db"],"Image":"postgres:16","Ports":[{"IP":"0.0.0.0","PrivatePort":5432,"PublicPort":5432,"Type":"tcp"}]}]`)
	checks := doctorChecks(t, NewDeploymentHandler(monitoringConfig(""), e, nil, nil))
	ports, ok := findCheck(checks, "public_ports")
	if !ok || ports.OK || ports.Critical || !strings.Contains(ports.Detail, "5432 PostgreSQL on 0.0.0.0 (published by container test-db from image postgres)") {
		t.Fatalf("public_ports: %+v found %v", ports, ok)
	}
	reboot, ok := findCheck(checks, "reboot_required")
	if !ok || reboot.OK || reboot.Critical || reboot.Detail != "reboot required for libc6" {
		t.Fatalf("reboot_required: %+v found %v", reboot, ok)
	}
}

func TestRebootRequiredWarnsAndListsThePackages(t *testing.T) {
	files := updateNotifierFiles("")
	files["var/run/reboot-required"] = "*** System restart required ***\n"
	files["var/run/reboot-required.pkgs"] = "linux-image-6.8.0-1\nlibc6\nlibc6\n"
	setHostFiles(t, files)
	res := rebootResult(hostFiles)
	if res.State != monitor.Warning || res.Detail != "reboot required for libc6, linux-image-6.8.0-1" {
		t.Fatalf("pending reboot: %+v", res)
	}
}

func TestRebootRequiredIsOKWithoutTheFile(t *testing.T) {
	setHostFiles(t, updateNotifierFiles(""))
	res := rebootResult(hostFiles)
	if res.State != monitor.OK || res.Detail != "no reboot pending" {
		t.Fatalf("no reboot file: %+v", res)
	}
}

func TestRebootRequiredWithoutPackageListSaysOnlyThatARebootIsPending(t *testing.T) {
	files := updateNotifierFiles("")
	files["var/run/reboot-required"] = "*** System restart required ***\n"
	setHostFiles(t, files)
	res := rebootResult(hostFiles)
	if res.State != monitor.Warning || res.Detail != "reboot required" {
		t.Fatalf("reboot without packages: %+v", res)
	}
}

func TestRebootCheckIsSkippedWhereTheHostHasNoMechanism(t *testing.T) {
	setHostFiles(t, map[string]string{"proc/net/tcp": ""})
	if rebootMechanism(hostFiles) {
		t.Fatal("a host without the update notifier has the mechanism")
	}
	for _, c := range hostChecks(nil, "10.0.0.5:9999", nil, nil) {
		if c.Name() == "reboot_required" {
			t.Fatal("reboot check on a host without the mechanism")
		}
	}
}

func TestMonitorChecksTheHostOnTenMinutes(t *testing.T) {
	setHostFiles(t, updateNotifierFiles(""))
	c := &Cluster{}
	found := map[string]bool{}
	for _, c := range c.checks(context.Background()) {
		if c.Name() != "public_ports" && c.Name() != "reboot_required" {
			continue
		}
		found[c.Name()] = true
		if c.Interval() != 10*time.Minute || c.Failures() != 1 {
			t.Errorf("%s settings: %v %d", c.Name(), c.Interval(), c.Failures())
		}
	}
	if !found["public_ports"] || !found["reboot_required"] {
		t.Fatalf("host checks missing from the monitor: %v", found)
	}
}

func TestPublicPortPublisherDisplay(t *testing.T) {
	for _, tc := range []struct{ name, image, suffix string }{
		{"test-db", "postgres", " (published by container test-db from image postgres)"},
		{"", "postgres", " (published by a container from image postgres)"},
		{"test-db", "", " (published by container test-db)"},
		{"", "", " (published by a container)"},
	} {
		t.Run(tc.suffix, func(t *testing.T) {
			ls := []listener{{net.ParseIP("0.0.0.0"), 6501}}
			if got := portLine(exposures(ls, nil)[0], 0); got != "6501 on 0.0.0.0" {
				t.Fatalf("listener: %q", got)
			}
			ex := exposures(ls, []engine.PublishedPort{{IP: "0.0.0.0", PublicPort: 6501, Type: "tcp", Container: tc.name, Image: tc.image}})
			want := "6501 on 0.0.0.0" + tc.suffix
			if len(ex) != 1 || portLine(ex[0], 0) != want {
				t.Fatalf("publication: %+v, want %q", publicPortsResult(ex, nil, 0, nil), want)
			}
			got := publicPortsResult(ex, nil, 0, map[string]bool{"0.0.0.0:6501": true})
			if !strings.Contains(got.Detail, want+" (accepted)") || strings.Count(got.Detail, " (accepted)") != 1 {
				t.Fatalf("accepted: %+v", got)
			}
		})
	}
}

func TestPublicPortPublisherLimits(t *testing.T) {
	for _, n := range []int{31, 32, 33} {
		for _, m := range []int{47, 48, 49} {
			name, image := strings.Repeat("n", n-1)+"z", strings.Repeat("i", m-6)+"/final"
			published := []engine.PublishedPort{{IP: "0.0.0.0", PublicPort: 6501, Type: "tcp", Container: name, Image: image}}
			before := slices.Clone(published)
			wantName, wantImage := name, image
			if n > 32 {
				wantName = strings.Repeat("n", 29) + "…"
			}
			if m > 48 {
				wantImage = "…" + strings.Repeat("i", 39) + "/final"
			}
			want := "6501 on 0.0.0.0 (published by container " + wantName + " from image " + wantImage + ")"
			got := portLine(exposures(nil, published)[0], 0)
			_, annotation, _ := strings.Cut(got, " (published by container ")
			displayedName, displayedImage, _ := strings.Cut(strings.TrimSuffix(annotation, ")"), " from image ")
			if got != want || !utf8.ValidString(got) || len(displayedName) > 32 || len(displayedImage) > 48 || !reflect.DeepEqual(published, before) {
				t.Errorf("name %d image %d: %q, want %q; inventory %+v", n, m, got, want, published)
			}
		}
	}
}

func TestPublicPortPublisherSelection(t *testing.T) {
	for _, tc := range []struct {
		name   string
		pairs  [][2]string
		suffix string
	}{
		{"identical", [][2]string{{"db", "postgres"}, {"db", "postgres"}}, " (published by container db from image postgres)"},
		{"image", [][2]string{{"zzz", "alpha"}, {"aaa", "zeta"}}, " (published by container aaa from image zeta)"},
		{"name", [][2]string{{"aaa", "postgres"}, {"zzz", "postgres"}}, " (published by container zzz from image postgres)"},
		{"partial", [][2]string{{"db", ""}, {"", "postgres"}}, " (published by a container from image postgres)"},
		{"empty", [][2]string{{"", ""}, {"", ""}}, " (published by a container)"},
		{"same display", [][2]string{{"db", "a" + strings.Repeat("x", 50)}, {"ab", "z" + strings.Repeat("x", 50)}}, " (published by container ab from image …" + strings.Repeat("x", 45) + ")"},
		{"full values", [][2]string{{"db", "a" + strings.Repeat("x", 45) + "/db"}, {"ab", "z" + strings.Repeat("x", 45) + "/db"}}, " (published by container ab from image …" + strings.Repeat("x", 42) + "/db)"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			var published []engine.PublishedPort
			for i, pair := range tc.pairs {
				published = append(published, engine.PublishedPort{IP: []string{"0.0.0.0", "::ffff:0.0.0.0"}[i], PublicPort: 6501, Type: "tcp", Container: pair[0], Image: pair[1]})
			}
			before := slices.Clone(published)
			for range 2 {
				ex := exposures([]listener{{net.ParseIP("0.0.0.0"), 6501}}, observedTCP(t, published))
				got := publicPortsResult(ex, nil, 0, nil)
				want := []monitor.Finding{{Key: "0.0.0.0:6501", Text: "6501 on 0.0.0.0" + tc.suffix}}
				if !reflect.DeepEqual(got.Findings, want) || !reflect.DeepEqual(published, before) {
					t.Fatalf("selection: %+v, want %+v; inventory %+v", got, want, published)
				}
				slices.Reverse(published)
				slices.Reverse(before)
			}
		})
	}
}
