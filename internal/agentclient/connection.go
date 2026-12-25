package agentclient

import (
	"context"
	"errors"
	"fmt"
	"io"
	"net"
	"net/url"
	"strings"
	"syscall"
	"unicode"
)

// ConnectionMessage describes a transport failure without exposing the request URL or credentials.
func ConnectionMessage(base *url.URL, err error, redact func(string) string) string {
	port := base.Port()
	if port == "" {
		port = "80"
	}
	reason := ""
	var netErr net.Error
	var dnsErr *net.DNSError
	switch {
	case errors.Is(err, context.DeadlineExceeded) || errors.As(err, &netErr) && netErr.Timeout():
		reason = "connection timed out"
	case errors.As(err, &dnsErr):
		if dnsErr.IsNotFound {
			reason = "name not found"
		} else {
			reason = "DNS lookup failed"
		}
	case errors.Is(err, syscall.ECONNREFUSED) || errors.Is(err, syscall.Errno(10061)):
		reason = "connection refused"
	case errors.Is(err, syscall.ENETUNREACH) || errors.Is(err, syscall.EHOSTUNREACH) || errors.Is(err, syscall.Errno(10051)) || errors.Is(err, syscall.Errno(10065)):
		reason = "network unreachable"
	default:
		reason = "connection failed"
	}
	return TerminalSafe(redact(fmt.Sprintf("agent connection failed at %s: %s", net.JoinHostPort(base.Hostname(), port), reason)))
}

// mayHaveReached reports whether a request may have reached the agent before it failed: the connection closed (EOF) or was reset
// or aborted while the request was written or its answer awaited, or the answer timed out. It is an allowlist: every other
// failure, a dial error (refused, name not found, unreachable, dial timeout) or one the transport raised before writing the
// request, such as a header value it refuses, reached nothing. ConnectionMessage cannot decide this, because it classifies by
// cause, and a dial timeout and a response header timeout are both timeouts.
func mayHaveReached(err error) bool {
	var op *net.OpError
	if errors.As(err, &op) && op.Op == "dial" {
		return false
	}
	var netErr net.Error
	return errors.Is(err, io.EOF) || errors.Is(err, io.ErrUnexpectedEOF) ||
		errors.Is(err, syscall.ECONNRESET) || errors.Is(err, syscall.ECONNABORTED) || errors.Is(err, syscall.EPIPE) ||
		errors.Is(err, syscall.Errno(10053)) || errors.Is(err, syscall.Errno(10054)) || // WSAECONNABORTED, WSAECONNRESET
		errors.As(err, &netErr) && netErr.Timeout()
}

// ShownFlagName is the name of the flag arg, safe to print. What is attached to the name may be a secret and is left out;
// after an = that is shown as ..., so the refusal of a flag that exists says what was not read. A word without a leading dash
// is no flag and comes back as it is.
func ShownFlagName(arg string) string {
	if !strings.HasPrefix(arg, "-") {
		return arg
	}
	if i := strings.IndexFunc(arg, func(r rune) bool { return r == '=' || unicode.IsSpace(r) }); i >= 0 {
		if arg[i] == '=' {
			return TerminalSafe(arg[:i]) + "=..."
		}
		arg = arg[:i]
	}
	return TerminalSafe(arg)
}

// TerminalSafe makes control characters visible without allowing terminal rewriting.
func TerminalSafe(s string) string {
	var b strings.Builder
	for _, r := range s {
		switch {
		case r == '\t':
			b.WriteString("    ")
		case r == '\n' || r == '\r':
			b.WriteByte(' ')
		case r < 0x20 || r == 0x7f || r >= 0x80 && r < 0xa0:
			fmt.Fprintf(&b, `\x%02x`, r)
		default:
			b.WriteRune(r)
		}
	}
	return b.String()
}
