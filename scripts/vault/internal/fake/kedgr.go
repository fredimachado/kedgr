package fake

import (
	"encoding/json"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"slices"
	"strings"

	"kedgr/internal/keycopy"
	"kedgr/internal/state"
)

// Kedgr is the fake kedgr's part of the shared state.
type Kedgr struct {
	Project  string     `json:"project"`  // "" makes context current fail
	FailSet  bool       `json:"fail_set"` // secret set exits 1 after reading stdin
	Received []KedgrSet `json:"received"`
	Stored   []string   `json:"stored"`      // the names secret list prints
	FailList bool       `json:"fail_list"`   // secret list exits 1, printing FailText or as the real CLI does with the agent down
	FailText string     `json:"fail_text"`   // when set, the failing secret list prints this on stdout
	FailErr  string     `json:"fail_stderr"` // when set, the failing secret list prints this on stderr and nothing on stdout
	ListText string     `json:"list_output"` // when set, secret list prints this in place of Stored
	KeySave  *KeySave   `json:"key_save"`    // when set, key save answers this and saves nothing
}

// KeySave is the answer of a key save that does not reach the key folder.
type KeySave struct {
	Stdout string `json:"stdout"`
	Stderr string `json:"stderr"`
	Code   int    `json:"code"`
}

// KedgrSet is one secret set call.
type KedgrSet struct {
	Args  []string `json:"args"`
	Stdin string   `json:"stdin"` // raw, including any trailing newline
}

func runKedgr(args []string, stdin io.Reader, stdout, stderr io.Writer) int {
	fx, ok := openFixture("kedgr", args, stderr)
	if !ok {
		return 99
	}
	switch {
	case len(args) == 5 && slices.Equal(args[:3], []string{"context", "current", "-e"}) && args[4] == "--json":
		if fx.st.Kedgr.Project == "" {
			fmt.Fprintln(stderr, "no project for this environment")
			return 1
		}
		type choice struct {
			Value string `json:"value"`
			From  string `json:"from"`
		}
		// The real command prints agentclient.TargetDetails indented, over several lines.
		data, err := json.MarshalIndent(struct {
			Project     choice `json:"project"`
			Environment choice `json:"environment"`
			URL         choice `json:"url"`
			Config      choice `json:"config"`
		}{
			choice{fx.st.Kedgr.Project, "kedgr.yml#project"}, choice{args[3], "-e"},
			choice{"http://127.0.0.1:1", "x"}, choice{"x", "KEDGR_CONFIG"},
		}, "", "  ")
		if err != nil {
			fx.violate(err.Error())
			return 99
		}
		fmt.Fprintln(stdout, string(data))
		return 0
	case len(args) == 7 && args[0] == "secret" && args[1] == "list" && args[2] == "-e" && args[4] == "--project" && args[6] == "--json":
		if fx.st.Kedgr.FailList {
			switch {
			case fx.st.Kedgr.FailErr != "":
				// A configuration error, such as an unknown environment, goes to stderr.
				fmt.Fprint(stderr, fx.st.Kedgr.FailErr)
			case fx.st.Kedgr.FailText != "":
				fmt.Fprint(stdout, fx.st.Kedgr.FailText)
			default:
				// With --json the real CLI prints an agent failure as one object on stdout and
				// nothing on stderr.
				fmt.Fprintln(stdout, `{"code":"agent_connection_failed","reason":"agent connection failed at 127.0.0.1:1: connection refused"}`)
			}
			return 1
		}
		if fx.st.Kedgr.ListText != "" {
			fmt.Fprint(stdout, fx.st.Kedgr.ListText)
			return 0
		}
		// Without --manifest-dir the real command prints the agent's list, indented: one object per
		// secret with its name, and registry for a registry password.
		type row struct {
			Name string `json:"name"`
		}
		rows := make([]row, 0, len(fx.st.Kedgr.Stored))
		for _, name := range fx.st.Kedgr.Stored {
			rows = append(rows, row{name})
		}
		data, err := json.MarshalIndent(rows, "", "  ")
		if err != nil {
			fx.violate(err.Error())
			return 99
		}
		fmt.Fprintln(stdout, string(data))
		return 0
	case len(args) == 4 && args[0] == "key" && args[1] == "save" && args[3] == "--json":
		if answer := fx.st.Kedgr.KeySave; answer != nil {
			fmt.Fprint(stdout, answer.Stdout)
			fmt.Fprint(stderr, answer.Stderr)
			return answer.Code
		}
		path, created, err := keySave(fx, args[2])
		if err != nil {
			fmt.Fprintln(stderr, err)
			return 1
		}
		status := "already_saved"
		if created {
			status = "saved"
		}
		data, err := json.MarshalIndent(map[string]string{"status": status, "path": path}, "", "  ")
		if err != nil {
			fx.violate(err.Error())
			return 99
		}
		fmt.Fprintln(stdout, string(data))
		return 0
	case secretSetArgs(args):
		data, err := io.ReadAll(stdin)
		if err != nil {
			fx.violate("kedgr could not read stdin")
			return 99
		}
		if value := TrimLine(string(data)); value != "" {
			fx.checkEnvironment("kedgr", "the secret value", value)
		}
		fx.st.Kedgr.Received = append(fx.st.Kedgr.Received, KedgrSet{Args: args, Stdin: string(data)})
		if err := fx.st.write(fx.statePath()); err != nil {
			fx.violate(err.Error())
			return 99
		}
		if fx.st.Kedgr.FailSet {
			fmt.Fprintln(stderr, "agent connection failed at 127.0.0.1:1: connection refused")
			return 1
		}
		return 0
	}
	fx.violate("unsupported kedgr command")
	return 99
}

// keySave keeps file in the key folder of the test's home with the real keycopy, after the checks of the real command.
func keySave(fx *fixture, file string) (string, bool, error) {
	id, keyID, ok := keycopy.ParseFileName(filepath.Base(file))
	if !ok {
		fx.violate("key save needs the name of a key copy")
	}
	key, err := os.ReadFile(file)
	if err != nil {
		return "", false, err
	}
	fx.checkEnvironment("kedgr", "the key", string(key))
	holds, err := state.KeyIDOfBytes(key)
	if err != nil {
		return "", false, fmt.Errorf("%s is not a usable key file: key must contain exactly 32 bytes", file)
	}
	if holds != keyID {
		return "", false, fmt.Errorf("%s holds key %s, not key %s of its name", file, holds, keyID)
	}
	home, err := os.UserHomeDir()
	if err != nil {
		return "", false, err
	}
	return keycopy.Save(home, id, key)
}

// TrimLine drops one trailing LF or CRLF, as kedgr secret set does with piped input.
func TrimLine(s string) string {
	if t, ok := strings.CutSuffix(s, "\r\n"); ok {
		return t
	}
	return strings.TrimSuffix(s, "\n")
}

// secretSetArgs matches secret set NAME -e E --project P [--registry H].
func secretSetArgs(args []string) bool {
	if len(args) != 7 && (len(args) != 9 || args[7] != "--registry") {
		return false
	}
	return args[0] == "secret" && args[1] == "set" && args[3] == "-e" && args[5] == "--project"
}
