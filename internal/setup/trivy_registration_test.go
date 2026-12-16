package setup

import (
	"errors"
	"strings"
	"testing"
)

func TestReadRegisteredNodeIDsRequiresCompleteResponse(t *testing.T) {
	t.Run("stderr diagnostic", func(t *testing.T) {
		ids, err := readRegisteredNodeIDs(t.Context(), &agentFake{registeredIDs: &Result{Stdout: []byte("[]\n"), Stderr: []byte("helper diagnostic\n")}})
		if err == nil || ids != nil {
			t.Error("accepted a diagnostic as a successful inventory")
		}
	})
	for _, raw := range []string{"", "null\n", "{}\n", "[]", "[]\nextra\n", "[]\n\n", "[\"bad\"]\n", "[\"zyxwvutsrqponmlkjihgfedcb\",\"abcdefghijklmnopqrstuvwxy\"]\n", "[\"abcdefghijklmnopqrstuvwxy\",\"abcdefghijklmnopqrstuvwxy\"]\n", strings.Repeat(" ", maxCaptured-3) + "[]\n"} {
		t.Run(raw[:min(len(raw), 32)], func(t *testing.T) {
			r := &agentFake{registeredIDs: &Result{Stdout: []byte(raw)}}
			ids, err := readRegisteredNodeIDs(t.Context(), r)
			if err == nil || ids != nil {
				t.Errorf("accepted incomplete registration response: IDs=%v error=%v", ids, err)
			}
		})
	}
	for _, raw := range []string{"[]\n", "[\"abcdefghijklmnopqrstuvwxy\",\"zyxwvutsrqponmlkjihgfedcb\"]\n"} {
		t.Run("valid "+raw, func(t *testing.T) {
			r := &agentFake{registeredIDs: &Result{Stdout: []byte(raw)}}
			ids, err := readRegisteredNodeIDs(t.Context(), r)
			want := 0
			if raw != "[]\n" {
				want = 2
			}
			if err != nil || len(ids) != want {
				t.Fatalf("valid IDs=%v,%v", ids, err)
			}
			if len(r.calls) != 1 || r.calls[0].script != "exec setpriv --reuid=kedgr --regid=kedgr --clear-groups '/usr/local/bin/kedgr' agent server-ids" || len(r.calls[0].stdin) != 0 {
				t.Fatalf("inventory did not use the installed read-only helper: %+v", r.calls)
			}
		})
	}
	transport := &SSHTransportError{Target: "fixture"}
	if _, err := readRegisteredNodeIDs(t.Context(), &agentFake{registeredIDsErr: transport}); !errors.Is(err, transport) {
		t.Errorf("SSH transport type lost: %v", err)
	}
}
