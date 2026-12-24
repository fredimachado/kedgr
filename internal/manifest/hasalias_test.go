package manifest

import (
	"os"
	"path/filepath"
	"testing"
)

func TestHasAliasMergesTheOverlayAsLoadDoes(t *testing.T) {
	const (
		one  = "aliases:\n  version: history api\n"
		both = one + "  docs: history api\n"
	)
	for _, tc := range []struct{ name, base, overlay string }{
		{name: "base alone", base: one},
		{name: "overlay adds the map", overlay: one},
		{name: "overlay adds a name", base: "aliases:\n  docs: history api\n", overlay: one},
		{name: "overlay replaces a command", base: one, overlay: "aliases:\n  version: ps\n"},
		{name: "overlay removes a name", base: both, overlay: "aliases:\n  version: null\n"},
		{name: "overlay removes a name with ~", base: both, overlay: "aliases:\n  docs: ~\n"},
		{name: "overlay removes every alias", base: both, overlay: "aliases: null\n"},
		{name: "overlay removes a name the base lacks", overlay: "aliases:\n  version: null\n"},
		{name: "overlay without aliases", base: both, overlay: "network: other\n"},
		{name: "overlay with an empty map", base: both, overlay: "aliases: {}\n"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			dir := t.TempDir()
			files := map[string]string{"kedgr.yml": aliasBase + tc.base}
			if tc.overlay != "" {
				files["kedgr.dev.yml"] = tc.overlay
			}
			for name, text := range files {
				if err := os.WriteFile(filepath.Join(dir, name), []byte(text), 0o600); err != nil {
					t.Fatal(err)
				}
			}
			m, err := Load(dir, "dev")
			if err != nil {
				t.Fatal(err)
			}
			for _, name := range []string{"version", "docs"} {
				_, want := m.Aliases[name]
				if got := HasAlias(dir, "dev", name); got != want {
					t.Errorf("HasAlias %s = %v, Load has it: %v", name, got, want)
				}
			}
		})
	}
}
