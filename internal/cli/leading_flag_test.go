package cli

import (
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync/atomic"
	"testing"

	"kedgr/internal/agentclient"
)

// A flag before the command is refused before an alias, the config or a target is looked at, and what is attached to it is not shown.
func TestAFlagBeforeTheCommandIsRefused(t *testing.T) {
	isolatedUserConfig(t)
	t.Chdir(t.TempDir())
	t.Setenv(agentclient.EnvironmentEnv, "")
	var requests atomic.Int32
	server := httptest.NewServer(http.HandlerFunc(func(http.ResponseWriter, *http.Request) { requests.Add(1) }))
	t.Cleanup(server.Close)
	broken := filepath.Join(t.TempDir(), "config.json")
	if err := os.WriteFile(broken, []byte("not a config"), 0600); err != nil {
		t.Fatal(err)
	}
	const context = "--context goes after the command: kedgr ps --context PROJECT/ENVIRONMENT"
	const attached = "--context=... goes after the command: kedgr ps --context PROJECT/ENVIRONMENT"
	other := func(flag string) string { return flag + " goes after the command: kedgr COMMAND " + flag }
	for _, tc := range []struct {
		args []string
		want string
	}{
		{[]string{"--context", "shop/prod", "ps"}, context},
		{[]string{"--context=shop/prod", "ps"}, attached},
		{[]string{"--context", "shop/prod", "ps", "-e", "dev"}, context},
		{[]string{"--context=shop/prod", "ps", "-e", "dev"}, attached},
		{[]string{"--context", "shop/prod", "ps", "--project", "demo", "-e", "dev"}, context},
		{[]string{"--context=shop/prod", "ps", "--project", "demo"}, attached},
		{[]string{"--context=shop/prod", "config", "validate"}, attached},
		{[]string{"--context shop/prod", "ps"}, context},
		{[]string{"-e", "dev", "ps"}, other("-e")},
		{[]string{"--project", "demo", "ps", "-e", "dev"}, other("--project")},
		{[]string{"--json", "ps", "-e", "dev"}, other("--json")},
		{[]string{"--token=hunter2", "ps", "-e", "dev"}, other("--token=...")},
		{[]string{"--version"}, other("--version")},
	} {
		for _, config := range []string{ingressCLIConfig(t, server.URL), broken} {
			t.Setenv("KEDGR_CONFIG", config)
			code, out, errs := runCLI(tc.args...)
			want := tc.want + "\n" + topLevelUsage() + "\n"
			if code != 2 || out != "" || errs != want {
				t.Errorf("%q: exit %d stdout %q stderr %q, want exit 2 with %q", strings.Join(tc.args, " "), code, out, errs, want)
			}
		}
	}
	if n := requests.Load(); n != 0 {
		t.Errorf("%d requests, want none", n)
	}
}
