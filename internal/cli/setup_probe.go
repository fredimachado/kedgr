package cli

import (
	"bytes"
	"context"
	"flag"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/url"
	"strconv"
	"time"

	"kedgr/internal/agentclient"
	"kedgr/internal/monitor"
	"kedgr/internal/scope"
	"kedgr/internal/setup"
)

func setupProbeFlagSet(command string, listen, scopeName *string, timeout *time.Duration) *flag.FlagSet {
	flags := flag.NewFlagSet("setup-probe", flag.ContinueOnError)
	flags.SetOutput(io.Discard)
	flags.StringVar(listen, "listen", "", "")
	if command == "health" {
		flags.DurationVar(timeout, "timeout", 0, "")
	} else {
		flags.StringVar(scopeName, "scope", "", "")
	}
	return flags
}

func runSetupProbe(args []string, stdin io.Reader, out, errout io.Writer) int {
	if len(args) == 1 && args[0] == "version" {
		if _, err := fmt.Fprintln(out, "kedgr-setup-probe/2"); err != nil {
			fmt.Fprintln(errout, "setup-probe: cannot write version")
			return 1
		}
		return 0
	}
	if len(args) == 0 || (args[0] != "health" && args[0] != "doctor" && args[0] != "servers") {
		fmt.Fprintln(errout, "setup-probe: invalid command")
		return 2
	}

	var listen, scopeName string
	var timeout time.Duration
	flags := setupProbeFlagSet(args[0], &listen, &scopeName, &timeout)
	if err := parseFlagSet(flags, args[1:]); err != nil || flags.NArg() != 0 {
		fmt.Fprintln(errout, "setup-probe: invalid arguments")
		return 2
	}
	ip, port, err := setup.ParseListen(listen)
	if err != nil {
		fmt.Fprintln(errout, "setup-probe: invalid listen address")
		return 2
	}
	base := url.URL{Scheme: "http", Host: net.JoinHostPort(ip.String(), strconv.Itoa(port))}
	if args[0] == "doctor" || args[0] == "servers" {
		client := agentclient.NewHTTPClient()
		defer client.CloseIdleConnections()
		return setupProbeRoute(client, &base, args[0], scopeName, stdin, out, errout)
	}
	if timeout <= 0 || timeout > 3*time.Second {
		fmt.Fprintln(errout, "setup-probe: timeout must be positive and at most 3s")
		return 2
	}
	if monitor.ProbePeer(context.Background(), base.String(), timeout, nil).State != monitor.OK {
		return 1
	}
	return 0
}

func setupProbeDoctor(client *http.Client, base *url.URL, scopeName string, stdin io.Reader, out, errout io.Writer) int {
	return setupProbeRoute(client, base, "doctor", scopeName, stdin, out, errout)
}

func setupProbeRoute(client *http.Client, base *url.URL, route, scopeName string, stdin io.Reader, out, errout io.Writer) int {
	id, err := scope.Parse(scopeName)
	if err != nil {
		fmt.Fprintln(errout, "setup-probe: invalid scope")
		return 2
	}
	const maxTokenInput = 1024 + len(setup.ClusterSecretEnd)
	input, err := io.ReadAll(io.LimitReader(stdin, int64(maxTokenInput)+1))
	defer clear(input)
	raw, complete := bytes.CutSuffix(input, []byte(setup.ClusterSecretEnd))
	if err != nil || !complete || len(input) > maxTokenInput || bytes.ContainsRune(raw, 0) {
		fmt.Fprintln(errout, "setup-probe: invalid token input")
		return 2
	}
	token, err := parseToken(raw)
	if err != nil {
		fmt.Fprintln(errout, "setup-probe:", err)
		return 2
	}
	// A legacy probe after a 404 shares the scoped request's budget.
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()
	body, status, err := agentclient.Do(ctx, client, base, id.APIPath(), token, http.MethodGet, route, "", nil)
	if err != nil {
		fmt.Fprintf(errout, "setup-probe: %s request failed\n", route)
		return 1
	}
	if status != http.StatusOK {
		fmt.Fprintf(errout, "setup-probe: %s returned HTTP %d\n", route, status)
		return 1
	}
	if _, err := out.Write(body); err != nil {
		fmt.Fprintf(errout, "setup-probe: cannot write %s response\n", route)
		return 1
	}
	return 0
}
