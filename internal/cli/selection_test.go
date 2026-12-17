package cli

import (
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"kedgr/internal/agentclient"
)

func TestSelectionPrecedence(t *testing.T) {
	config := currentFixture(t)
	root := t.TempDir()
	t.Chdir(root)
	if err := os.Mkdir(".kedgr", 0700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(".kedgr", "kedgr.yml"), []byte("project: shop\n"), 0600); err != nil {
		t.Fatal(err)
	}
	linked := t.TempDir()
	if err := agentclient.WriteProjectLinks(config, agentclient.ProjectLinks{"shop": linked}); err != nil {
		t.Fatal(err)
	}
	for _, tc := range []struct {
		name, command, variable string
		in                      selectionInput
		project, env, dir, from string
		linked                  bool
		want                    string
	}{
		{name: "context beats invalid variable", command: "context current", variable: "bad/name", in: selectionInput{contexts: []string{"shop/prod"}}, project: "shop", env: "prod", from: "--context"},
		{name: "remote context", command: "ps", in: selectionInput{contexts: []string{"shop/prod"}}, project: "shop", env: "prod", from: "--context"},
		{name: "linked files", command: "deploy", in: selectionInput{contexts: []string{"shop/prod"}}, project: "shop", env: "prod", dir: linked, from: "--context", linked: true},
		{name: "exact override", command: "apply", in: selectionInput{contexts: []string{"shop/prod"}, dir: ".", dirGiven: true}, project: "shop", env: "prod", dir: root, from: "--context"},
		{name: "offline validation", command: "config validate", variable: "prod", env: "prod", dir: ".kedgr", from: "KEDGR_ENV"},
		{name: "explicit directory", command: "config validate", variable: "other", in: selectionInput{env: "prod", envGiven: true, dir: ".", dirGiven: true}, env: "prod", dir: ".", from: "-e"},
		{name: "ordinary target", command: "ps", variable: "prod", in: selectionInput{project: "shop", projectGiven: true}, project: "shop", env: "prod", dir: ".kedgr", from: "KEDGR_ENV"},
		{name: "alias directory", command: "ps", in: selectionInput{env: "prod", envGiven: true, aliasDir: linked, intent: &aliasIntent{env: "prod"}}, env: "prod", dir: linked, from: "-e"},
		{name: "empty environment", command: "ps", variable: "prod", in: selectionInput{envGiven: true}, want: "valid environment"},
		{name: "empty project", command: "ps", variable: "prod", in: selectionInput{projectGiven: true}, want: "valid environment and project"},
		{name: "invalid variable", command: "ps", variable: "bad/name", want: "KEDGR_ENV"},
		{name: "ordinary empty directory", command: "config validate", variable: "prod", in: selectionInput{dirGiven: true}, env: "prod", from: "KEDGR_ENV"},
		{name: "context empty directory", command: "config validate", in: selectionInput{contexts: []string{"shop/prod"}, dirGiven: true}, want: "manifest-dir"},
		{name: "repeated", command: "ps", in: selectionInput{contexts: []string{"shop/prod", "shop/prod"}}, want: "repeated"},
		{name: "mixed environment", command: "ps", in: selectionInput{contexts: []string{"shop/prod"}, envGiven: true}, want: "combined"},
		{name: "mixed project", command: "ps", in: selectionInput{contexts: []string{"shop/prod"}, projectGiven: true}, want: "combined"},
		{name: "invalid pair", command: "ps", in: selectionInput{contexts: []string{"shop"}}, want: "PROJECT/ENV"},
		{name: "extra slash", command: "ps", in: selectionInput{contexts: []string{"shop/prod/extra"}}, want: "PROJECT/ENV"},
		{name: "empty context", command: "ps", in: selectionInput{contexts: []string{""}}, want: "PROJECT/ENV"},
		{name: "combined length", command: "ps", in: selectionInput{contexts: []string{strings.Repeat("p", 40) + "/" + strings.Repeat("e", 20)}}, want: "PROJECT/ENV"},
		{name: "ordinary length", command: "ps", in: selectionInput{project: strings.Repeat("p", 40), projectGiven: true, env: strings.Repeat("e", 20), envGiven: true}, want: "longer than"},
		{name: "unsupported", command: "server remove", in: selectionInput{contexts: []string{"shop/prod"}}, want: "not a selector"},
		{name: "current refuses directory", command: "context current", in: selectionInput{contexts: []string{"shop/prod"}, dir: ".", dirGiven: true}, want: "manifest-dir"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Setenv("KEDGR_ENV", tc.variable)
			tc.in.config = config
			if tc.in.intent != nil {
				tc.in.intent.config = config
			}
			got, err := resolveSelection(tc.command, tc.in)
			if tc.want != "" {
				var usage agentclient.UsageError
				if !errors.As(err, &usage) || !strings.Contains(err.Error(), tc.want) {
					t.Fatalf("selection %+v error %v, want usage %q", got, err, tc.want)
				}
				return
			}
			want := agentclient.Selector{Project: tc.project, Environment: tc.env, ManifestDir: tc.dir}
			if err != nil || got.selector != want || got.envFrom != tc.from || got.linked != tc.linked {
				t.Fatalf("selection %+v error %v, want %+v source %s linked %t", got, err, want, tc.from, tc.linked)
			}
		})
	}
}

func TestSelectionOnlyOpensLinksForLinkedFiles(t *testing.T) {
	config := currentFixture(t)
	if err := os.WriteFile(filepath.Join(filepath.Dir(config), "config.links.json"), []byte("broken"), 0600); err != nil {
		t.Fatal(err)
	}
	t.Chdir(t.TempDir())
	t.Setenv("KEDGR_ENV", "prod")
	for _, command := range []string{"context current", "ps", "logs", "server list", "config validate", "deploy", "apply"} {
		t.Run(command, func(t *testing.T) {
			in := selectionInput{contexts: []string{"shop/prod"}, config: config}
			files := command == "config validate" || command == "deploy" || command == "apply"
			if _, err := resolveSelection(command, in); files {
				if err == nil || !strings.Contains(err.Error(), "invalid project links") {
					t.Fatalf("linked error %v", err)
				}
			} else if err != nil {
				t.Fatal(err)
			}
			in.dir = t.TempDir()
			in.dirGiven = true
			if files {
				if _, err := resolveSelection(command, in); err != nil {
					t.Fatalf("exact override: %v", err)
				}
			}
		})
	}
	if _, err := resolveSelection("config validate", selectionInput{config: config}); err != nil {
		t.Fatal(err)
	}
	for _, name := range []string{"APPDATA", "HOME", "XDG_CONFIG_HOME", "KEDGR_CONFIG"} {
		t.Setenv(name, "")
	}
	got, err := resolveSelection("config validate", selectionInput{})
	if err != nil || got.location.Value != "" {
		t.Fatalf("ordinary validation needs no config: %+v %v", got, err)
	}
}

func TestSelectionRequiresTheConfiguredPair(t *testing.T) {
	config := currentFixture(t)
	if err := agentclient.WriteProjectLinks(config, agentclient.ProjectLinks{"orphan": t.TempDir(), "shop": t.TempDir()}); err != nil {
		t.Fatal(err)
	}
	for _, pair := range []string{"orphan/prod", "shop/dev"} {
		for _, override := range []bool{false, true} {
			_, err := resolveSelection("deploy", selectionInput{contexts: []string{pair}, config: config, dir: t.TempDir(), dirGiven: override})
			if err == nil || !strings.Contains(err.Error(), "no environment") {
				t.Fatalf("%s override %t: %v", pair, override, err)
			}
		}
	}
	if err := agentclient.WriteProjectLinks(config, agentclient.ProjectLinks{}); err != nil {
		t.Fatal(err)
	}
	_, err := resolveSelection("deploy", selectionInput{contexts: []string{"shop/prod"}, config: config})
	if err == nil || err.Error() != "no manifest directory is linked for this project; use context link from its checkout" {
		t.Fatalf("missing link: %v", err)
	}
}
