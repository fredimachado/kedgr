package cli

import (
	"context"
	"crypto/rand"
	"encoding/json"
	"fmt"
	"io"
	"net/netip"
	"os"
	"syscall"

	"kedgr/internal/agent"
	"kedgr/internal/engine"
	"kedgr/internal/nodeproto"
	"kedgr/internal/state"
)

// The kedgr agent subcommands that register the servers the agent reaches through kedgr node. server-register and
// server-unregister need the agent stopped; server-digest reads while it runs.
const (
	serverRegisterCommand   = "server-register"
	serverUnregisterCommand = "server-unregister"
	serverDigestCommand     = "server-digest"
	serverIDsCommand        = "server-ids"
)

var serverCommands = []string{serverRegisterCommand, serverUnregisterCommand, serverDigestCommand, serverIDsCommand}

var serverCommandUsage = map[string]string{
	serverIDsCommand:        "server-ids: expected no arguments",
	serverRegisterCommand:   "server-register: expected a Swarm node ID and a private ADDRESS:PORT",
	serverUnregisterCommand: "server-unregister: expected a Swarm node ID",
	serverDigestCommand:     "server-digest: expected a Swarm node ID",
}

// runServerCommand runs kedgr agent server-register NODE_ID ADDRESS:PORT, server-unregister NODE_ID or server-digest
// NODE_ID. It checks the whole line before anything else, then that it runs as the agent user, then loads the installed
// agent configuration.
func runServerCommand(name string, args []string, out, errout io.Writer) (code int) {
	nodeID, address, ok := serverCommandArgs(name, args)
	if !ok {
		fmt.Fprintln(errout, serverCommandUsage[name])
		return 2
	}
	if code := asAgentUser(name, errout); code != 0 {
		return code
	}
	f, err := agent.LoadFile("/etc/kedgr/agent.json")
	if err == nil {
		err = f.ValidateResolved(agent.ResolveLocal)
	}
	if err != nil {
		fmt.Fprintln(errout, name+": cannot load the installed agent configuration")
		return 1
	}
	ctx, stop := commandContextFor(os.Interrupt, syscall.SIGTERM)
	defer finishInterrupt(ctx, stop, &code)
	switch name {
	case serverRegisterCommand:
		self := func(ctx context.Context) (string, error) {
			e := engine.New(f.DockerSocket, "agent", nil)
			h, err := e.Hosts().Host(ctx, "agent")
			if err != nil {
				return "", err
			}
			return h.NodeID(ctx)
		}
		return registerServer(ctx, f.Cluster, nodeID, address, self, out, errout)
	case serverIDsCommand:
		return printServerIDs(ctx, f.Cluster.StateDir, out, errout)
	case serverUnregisterCommand:
		return unregisterServer(ctx, f.Cluster, nodeID, out, errout)
	}
	return printServerDigest(ctx, f.Cluster.StateDir, nodeID, out, errout)
}

// serverCommandArgs checks a server command's arguments: a Swarm node ID, and for server-register a private
// ADDRESS:PORT the servers table stores. Anything else, -- included, is a usage error.
func serverCommandArgs(name string, args []string) (string, netip.AddrPort, bool) {
	if name == serverIDsCommand {
		return "", netip.AddrPort{}, len(args) == 0
	}
	want := 1
	if name == serverRegisterCommand {
		want = 2
	}
	if len(args) != want || !state.ValidNodeID(args[0]) {
		return "", netip.AddrPort{}, false
	}
	if want == 1 {
		return args[0], netip.AddrPort{}, true
	}
	address, err := netip.ParseAddrPort(args[1])
	if err != nil || !state.ValidServerAddress(address) {
		return "", netip.AddrPort{}, false
	}
	return args[0], address, true
}

// registerServer generates a new node token, registers the server with it, and prints only the token's digest, which
// goes into the server's node.json. A second registration of the same server rotates its token. self reads the Swarm node
// of the agent's own server: the agent reads that server itself and needs no kedgr node there, so registering it is
// refused, and so is any registration when that node cannot be read.
func registerServer(ctx context.Context, cluster agent.ClusterConfig, nodeID string, address netip.AddrPort, self func(context.Context) (string, error), out, errout io.Writer) int {
	own, err := self(ctx)
	if err != nil || own == "" {
		fmt.Fprintln(errout, "server-register: cannot read the agent's Swarm node")
		return 1
	}
	if own == nodeID {
		fmt.Fprintln(errout, "server-register: this is the agent's own node; it needs no kedgr node")
		return 1
	}
	token := make([]byte, 32)
	defer clear(token)
	if _, err := rand.Read(token); err != nil {
		fmt.Fprintln(errout, "server-register: cannot store the server")
		return 1
	}
	if err := agent.RegisterServer(ctx, cluster, nodeID, address, token); err != nil {
		fmt.Fprintln(errout, "server-register: cannot store the server")
		return 1
	}
	if _, err := fmt.Fprintf(out, "sha256:%s\n", nodeproto.TokenDigest(token)); err != nil {
		fmt.Fprintln(errout, "server-register: cannot write the digest")
		return 1
	}
	return 0
}

// unregisterServer removes the server's registration; an absent one is success.
func unregisterServer(ctx context.Context, cluster agent.ClusterConfig, nodeID string, _, errout io.Writer) int {
	if err := agent.UnregisterServer(ctx, cluster, nodeID); err != nil {
		fmt.Fprintln(errout, "server-unregister: cannot remove the server")
		return 1
	}
	return 0
}

// printServerDigest prints sha256:<digest> of the server's registered token, or none.
func printServerDigest(ctx context.Context, stateDir, nodeID string, out, errout io.Writer) int {
	digest, ok, err := state.ServerDigest(ctx, stateDir, nodeID)
	if err != nil {
		fmt.Fprintln(errout, "server-digest: cannot read the cluster state")
		return 1
	}
	answer := "none\n"
	if ok {
		answer = "sha256:" + digest + "\n"
	}
	if _, err := io.WriteString(out, answer); err != nil {
		fmt.Fprintln(errout, "server-digest: cannot write the answer")
		return 1
	}
	return 0
}

// printServerIDs emits identities only after the whole owner-checked read succeeds.
func printServerIDs(ctx context.Context, stateDir string, out, errout io.Writer) int {
	ids, err := state.RegisteredNodeIDs(ctx, stateDir)
	if err != nil {
		fmt.Fprintln(errout, "server-ids: cannot read the cluster state")
		return 1
	}
	if err := json.NewEncoder(out).Encode(ids); err != nil {
		fmt.Fprintln(errout, "server-ids: cannot write the answer")
		return 1
	}
	return 0
}
