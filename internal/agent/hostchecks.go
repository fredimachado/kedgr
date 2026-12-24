package agent

import (
	"bufio"
	"cmp"
	"context"
	"encoding/hex"
	"errors"
	"io"
	"io/fs"
	"net"
	"os"
	"slices"
	"strconv"
	"strings"
	"time"

	"kedgr/internal/api"
	"kedgr/internal/engine"
	"kedgr/internal/listenaddr"
	"kedgr/internal/monitor"
	"kedgr/internal/observation"
)

// hostFiles is the host's file system, which the host checks read: the socket tables and kernel counters of /proc, the sensors
// of /sys, and the files that the update notifier writes when a reboot is pending. Tests point it at fixtures.
var hostFiles fs.FS = os.DirFS("/")

const (
	// hostCheckInterval is how often the monitor runs the host checks, except those of hostFaults. hostDoctorTimeout bounds the
	// doctor's answer about them all.
	hostCheckInterval = 10 * time.Minute
	hostDoctorTimeout = 5 * time.Second
	// updateNotifierDir is the package directory that writes the reboot-required file. A host without it does not provide the
	// mechanism, so the reboot check is left out there.
	updateNotifierDir  = "usr/share/update-notifier"
	rebootFlagFile     = "var/run/reboot-required"
	rebootPackagesFile = "var/run/reboot-required.pkgs"
)

// portNotes names the ports that the public ports check shows with a note. Any other port is shown by its number.
var portNotes = map[uint16]string{
	22:    "SSH",
	80:    "HTTP",
	443:   "HTTPS",
	2375:  "Docker API without TLS",
	2376:  "Docker API",
	2377:  "Swarm management",
	7946:  "Swarm gossip",
	5432:  "PostgreSQL",
	3306:  "MySQL",
	6379:  "Redis",
	27017: "MongoDB",
}

// quietPorts are listed on a public address without making the check warn: the web and SSH ports a server is expected to show.
var quietPorts = []uint16{22, 80, 443}

// listener is a TCP socket in the LISTEN state.
type listener struct {
	IP   net.IP
	Port uint16
}

// parseListeners reads a socket table, /proc/net/tcp or /proc/net/tcp6, and returns its LISTEN sockets in table order. The
// header and the sockets in other states are skipped.
func parseListeners(r io.Reader) ([]listener, error) {
	var out []listener
	sc := bufio.NewScanner(r)
	for sc.Scan() {
		f := strings.Fields(sc.Text())
		// Field 3 is the socket state, and 0A is LISTEN.
		if len(f) < 4 || f[3] != "0A" {
			continue
		}
		addr, port, ok := strings.Cut(f[1], ":")
		if !ok {
			return nil, errors.New("invalid local address")
		}
		ip, err := parseKernelAddress(addr)
		if err != nil {
			return nil, err
		}
		p, err := strconv.ParseUint(port, 16, 16)
		if err != nil {
			return nil, err
		}
		out = append(out, listener{IP: ip, Port: uint16(p)})
	}
	return out, sc.Err()
}

// parseKernelAddress decodes an address of a socket table: 8 hex digits for IPv4, 32 for IPv6. The kernel writes each 32-bit
// word in the host's byte order, so on the little-endian hosts Kedgr runs on the bytes of each word come out reversed. An
// IPv4-mapped IPv6 address is returned as IPv4.
func parseKernelAddress(s string) (net.IP, error) {
	b, err := hex.DecodeString(s)
	if err != nil || (len(b) != net.IPv4len && len(b) != net.IPv6len) {
		return nil, errors.New("invalid address")
	}
	for i := 0; i < len(b); i += 4 {
		slices.Reverse(b[i : i+4])
	}
	ip := net.IP(b)
	if v4 := ip.To4(); v4 != nil {
		return v4, nil
	}
	return ip, nil
}

// readListeners returns the LISTEN sockets of the IPv4 and the IPv6 tables. A kernel without IPv6 has no tcp6 table, which is
// not an error.
func readListeners(fsys fs.FS) ([]listener, error) {
	var out []listener
	for _, name := range []string{"proc/net/tcp", "proc/net/tcp6"} {
		f, err := fsys.Open(name)
		if errors.Is(err, fs.ErrNotExist) && name == "proc/net/tcp6" {
			continue
		}
		if err != nil {
			return nil, err
		}
		ls, err := parseListeners(f)
		f.Close() //nolint:errcheck // Parsing the read-only proc file determines the listener result.
		if err != nil {
			return nil, err
		}
		out = append(out, ls...)
	}
	return out, nil
}

// publicAddress reports whether a socket on ip can be reached from beyond the private network. Loopback, private, VPN and
// link-local addresses cannot be; an unspecified address (0.0.0.0 or ::) listens on every address, so it can.
func publicAddress(ip net.IP) bool {
	return !listenaddr.Private(ip) && !ip.IsLinkLocalUnicast()
}

// exposedPort is one TCP port open on a public address: a socket that listens there, or a port that a container publishes
// there. Address is the address as text. Publisher is nil for a listener without a publication.
type exposedPort struct {
	Port      uint16
	Address   string
	Publisher *engine.PublishedPort
}

func (p exposedPort) key() string {
	return net.JoinHostPort(p.Address, strconv.Itoa(int(p.Port)))
}

// publicPortReading is one read of the two sources of public ports: the host's sockets and Docker's publications.
type publicPortReading struct {
	listeners      []listener
	socketsMissing bool
	published      observation.Observation[[]engine.PublishedPort]
}

// dockerPortsSource names Docker's publications in the public_ports check when they are unknown.
const dockerPortsSource = "container ports"

// exposed combines the two sources. A source in missing could not be read and contributes no port, so ports is then not
// proof that nothing else is exposed.
func (r publicPortReading) exposed() (ports []exposedPort, missing []string) {
	if r.socketsMissing {
		missing = append(missing, "host sockets")
	}
	published := observation.Fold(r.published,
		func(published []engine.PublishedPort) []engine.PublishedPort { return published },
		func() []engine.PublishedPort { return nil },
		func(string) []engine.PublishedPort { missing = append(missing, dockerPortsSource); return nil },
	)
	return exposures(r.listeners, published), missing
}

// observePublishedTCP reports the TCP ports that containers publish on a public address, each with its address in canonical
// form. One publication without a usable protocol, address or port makes the whole list unknown: it may be a public port.
func observePublishedTCP(ctx context.Context, e *engine.Engine) observation.Observation[[]engine.PublishedPort] {
	unknown := observation.Unknown[[]engine.PublishedPort](dockerPortsSource)
	host, err := agentHost(e)
	if err != nil {
		return unknown
	}
	published, err := host.PublishedPorts(ctx)
	if err != nil || ctx.Err() != nil {
		return unknown
	}
	var tcp []engine.PublishedPort
	for _, p := range published {
		switch p.Type {
		case "udp", "sctp":
		case "tcp":
			ip := net.ParseIP(p.IP)
			if ip == nil || p.PublicPort == 0 {
				return unknown
			}
			if publicAddress(ip) {
				p.IP = ip.String()
				tcp = append(tcp, p)
			}
		default:
			return unknown
		}
	}
	if len(tcp) == 0 {
		return observation.ProvenAbsent[[]engine.PublishedPort]()
	}
	return observation.Seen(tcp)
}

// exposures returns the public exposures: the public listeners and the ports of published, which observePublishedTCP returned.
// A listener and a published port on the same address and port are one exposure, which is marked published. The result is
// sorted by port, then address.
func exposures(listeners []listener, published []engine.PublishedPort) []exposedPort {
	type key struct {
		port uint16
		addr string
	}
	seen := map[key]*engine.PublishedPort{}
	for _, l := range listeners {
		if !publicAddress(l.IP) {
			continue
		}
		k := key{l.Port, l.IP.String()}
		if _, ok := seen[k]; !ok {
			seen[k] = nil
		}
	}
	for i := range published {
		p := &published[i]
		k := key{p.PublicPort, p.IP}
		previous := seen[k]
		if previous == nil || p.Image > previous.Image || p.Image == previous.Image && p.Container > previous.Container {
			seen[k] = p
		}
	}
	out := make([]exposedPort, 0, len(seen))
	for k, pub := range seen {
		out = append(out, exposedPort{Port: k.port, Address: k.addr, Publisher: pub})
	}
	slices.SortFunc(out, func(a, b exposedPort) int {
		if c := cmp.Compare(a.Port, b.Port); c != 0 {
			return c
		}
		return strings.Compare(a.Address, b.Address)
	})
	return out
}

// portNote is the note of a port: its known name, or the agent's name for the agent's own port.
func portNote(port, agentPort uint16) string {
	if note, ok := portNotes[port]; ok {
		return note
	}
	if agentPort != 0 && port == agentPort {
		return "kedgr agent"
	}
	return ""
}

// portLine is one exposure as the check's detail shows it: the port, its note when one is known, the address, and whether a
// container publishes it.
func portLine(p exposedPort, agentPort uint16) string {
	s := strconv.Itoa(int(p.Port))
	if note := portNote(p.Port, agentPort); note != "" {
		s += " " + note
	}
	s += " on " + p.Address
	if p.Publisher != nil {
		name, image := p.Publisher.Container, p.Publisher.Image
		// Publisher fields have already been validated as ASCII identifiers by the engine.
		if len(name) > 32 {
			name = name[:29] + "…"
		}
		if len(image) > 48 {
			image = "…" + image[len(image)-45:]
		}
		s += " (published by "
		if name != "" {
			s += "container " + name
		} else {
			s += "a container"
		}
		if image != "" {
			s += " from image " + image
		}
		s += ")"
	}
	return s
}

// publicPortsResult is the public_ports check's result for the exposures ex, the sources that could not be read in missing,
// and the agent's own port. It warns about unaccepted exposures except quiet ports, which are listed. It is unknown when nothing
// warns and a source is missing, so a source that cannot be read is never taken for no exposure.
func publicPortsResult(ex []exposedPort, missing []string, agentPort uint16, accepted map[string]bool) monitor.Result {
	findings := make([]monitor.Finding, 0)
	var warningLines, quietLines, acceptedLines []string
	for _, p := range ex {
		line := portLine(p, agentPort)
		switch {
		case accepted[p.key()]:
			acceptedLines = append(acceptedLines, line+" (accepted)")
		case slices.Contains(quietPorts, p.Port):
			quietLines = append(quietLines, line)
		default:
			warningLines = append(warningLines, line)
			findings = append(findings, monitor.Finding{Key: p.key(), Text: line})
		}
	}
	lines := append(warningLines, quietLines...)
	lines = append(lines, acceptedLines...)
	detail := ""
	switch {
	case len(lines) > 0:
		detail = "listening on a public address: " + strings.Join(lines, ", ") + ". A listening port is not proof that it is reachable, since a firewall may sit in front."
	case len(missing) == 0:
		detail = "no port listens on a public address"
	}
	state := monitor.OK
	switch {
	case len(findings) > 0:
		state = monitor.Warning
	case len(missing) > 0:
		state = monitor.Unknown
	}
	result := monitor.Result{State: state, Detail: detail, Findings: findings, FindingsIncomplete: len(missing) > 0}
	if len(missing) > 0 {
		result.AppendDetailSuffix("Not checked: " + strings.Join(missing, ", ") + ".")
	}
	return result
}

// agentPortOf returns the port of the agent's listen address, or 0 when it has none.
func agentPortOf(listen string) uint16 {
	_, port, err := net.SplitHostPort(listen)
	if err != nil {
		return 0
	}
	n, err := strconv.ParseUint(port, 10, 16)
	if err != nil {
		return 0
	}
	return uint16(n)
}

type acceptedPortsReader func(context.Context) (map[string]bool, error)

// publicPorts is the public_ports check: the public listeners of the host and the ports that containers publish on a public
// address. e is nil when Docker cannot be asked, and listen is the agent's listen address.
func publicPorts(ctx context.Context, e *engine.Engine, listen string, accepted acceptedPortsReader) monitor.Result {
	var keys map[string]bool
	if accepted != nil {
		var err error
		keys, err = accepted(ctx)
		if err != nil {
			return monitor.Result{State: monitor.Unknown, Detail: "accepted public ports unavailable"}
		}
	}
	ports, missing := readPublicPorts(ctx, e).exposed()
	return publicPortsResult(ports, missing, agentPortOf(listen), keys)
}

func readPublicPorts(ctx context.Context, e *engine.Engine) publicPortReading {
	listeners, err := readListeners(hostFiles)
	return publicPortReading{listeners: listeners, socketsMissing: err != nil, published: observePublishedTCP(ctx, e)}
}

// rebootMechanism reports whether the host provides the reboot-required file. The update notifier writes it, so a host without
// its package directory is not asked.
func rebootMechanism(fsys fs.FS) bool {
	_, err := fs.Stat(fsys, updateNotifierDir)
	return !errors.Is(err, fs.ErrNotExist)
}

// rebootResult reports whether a reboot is pending, which is when the reboot-required file exists. The packages that asked for
// it are listed from the .pkgs file when the host writes one.
func rebootResult(fsys fs.FS) monitor.Result {
	_, err := fs.Stat(fsys, rebootFlagFile)
	switch {
	case errors.Is(err, fs.ErrNotExist):
		return monitor.Result{State: monitor.OK, Detail: "no reboot pending"}
	case err != nil:
		return monitor.Result{State: monitor.Unknown, Detail: "unavailable"}
	}
	detail := "reboot required"
	if b, err := fs.ReadFile(fsys, rebootPackagesFile); err == nil {
		if pkgs := packageNames(b); len(pkgs) > 0 {
			detail += " for " + strings.Join(pkgs, ", ")
		}
	}
	return monitor.Result{State: monitor.Warning, Detail: detail}
}

// packageNames returns the distinct package names of a .pkgs file, which lists one name per line, in sorted order.
func packageNames(b []byte) []string {
	pkgs := strings.Fields(string(b))
	slices.Sort(pkgs)
	return slices.Compact(pkgs)
}

// hostChecks returns the monitor's host checks: the public ports, the reboot check when the host provides the mechanism, and
// the checks of faults. None is critical; they warn and change nothing on the host.
func hostChecks(e *engine.Engine, listen string, accepted acceptedPortsReader, faults *hostFaults) []monitor.Check {
	out := []monitor.Check{monitor.NewFunc("public_ports", hostCheckInterval, 1, func(ctx context.Context) monitor.Result {
		return publicPorts(ctx, e, listen, accepted)
	})}
	if rebootMechanism(hostFiles) {
		out = append(out, monitor.NewFunc("reboot_required", hostCheckInterval, 1, func(context.Context) monitor.Result {
			return rebootResult(hostFiles)
		}))
	}
	return append(out, faults.checks(hostFiles)...)
}

// hostDoctorChecks is the doctor's view of hostChecks: the same results, each as a check that is never critical, so the
// doctor still exits 0 with them.
func hostDoctorChecks(parent context.Context, e *engine.Engine, listen string, accepted acceptedPortsReader, faults *hostFaults) []api.Check {
	ctx, cancel := context.WithTimeout(parent, hostDoctorTimeout)
	defer cancel()
	ports := publicPorts(ctx, e, listen, accepted)
	out := []api.Check{{Name: "public_ports", OK: ports.State == monitor.OK, Detail: ports.Detail}}
	if rebootMechanism(hostFiles) {
		reboot := rebootResult(hostFiles)
		out = append(out, api.Check{Name: "reboot_required", OK: reboot.State == monitor.OK, Detail: reboot.Detail})
	}
	for _, check := range faults.checks(hostFiles) {
		result := check.Run(ctx)
		out = append(out, api.Check{Name: check.Name(), OK: result.State == monitor.OK, Detail: result.Detail})
	}
	return out
}
