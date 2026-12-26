package cli

import (
	"bytes"
	"encoding/json"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"kedgr/internal/agentclient"
	"kedgr/internal/api"
	"kedgr/internal/manifest"
)

func setupCloudflarePendingInstall(f *setupCloudflareReportFixture, uncertain bool, pending *atomic.Bool) {
	f.guide.agent.installHook = func(req api.SecretRequest, _ []byte) (int, []byte) {
		plan, _ := json.Marshal(api.SecretPlan{Name: *req.Name, Cloudflare: &api.CloudflareSecretPlan{Action: "install", AttemptID: req.Cloudflare.AttemptID, Candidate: req.Cloudflare.Candidate}})
		held := api.ApprovalHeld{ID: "0123456789abcdef0123456789abcdef", Expires: time.Date(2030, 1, 1, 0, 0, 0, 0, time.UTC), Plan: plan}
		f.guide.agent.mu.Lock()
		f.guide.agent.approvals = []api.ApprovalInfo{{ID: held.ID, Kind: "secret set", Status: "pending", Expires: held.Expires, Plan: plan}}
		f.guide.agent.mu.Unlock()
		pending.Store(true)
		if uncertain {
			// An invalid receipt leaves delivery uncertain; the approval inventory is authoritative on resume.
			return http.StatusOK, []byte(`{"ok":true}`)
		}
		data, _ := json.Marshal(held)
		return http.StatusAccepted, data
	}
}

func TestCloudflareGuideRecoveryUsesExplicitConfig(t *testing.T) {
	for _, entry := range []string{"setup", "missing", "named", "setup-implicit"} {
		for _, mode := range []string{"held", "uncertain"} {
			t.Run(entry+"/"+mode, func(t *testing.T) {
				f := newSetupCloudflareReportFixture(t, true)
				data, err := os.ReadFile(f.guide.cfg)
				if err != nil {
					t.Fatal(err)
				}
				custom := filepath.Join(t.TempDir(), "custom config.json")
				if err := os.WriteFile(custom, data, 0600); err != nil {
					t.Fatal(err)
				}
				f.flags.config, f.guide.cfg = custom, custom
				other := newFakeConnectAgent(t, "shop", "prod")
				var wrong atomic.Int32
				other.onRequest = func(string, string) { wrong.Add(1) }
				defaultConfig := writeCLIConfigEntries(t, map[string]map[string]string{"shop": {"prod": other.server.URL}})
				t.Setenv(agentclient.ConfigEnv, defaultConfig)
				if entry == "setup-implicit" {
					f.flags.config = ""
					t.Setenv(agentclient.ConfigEnv, custom)
				}
				var pending atomic.Bool
				setupCloudflarePendingInstall(f, mode == "uncertain", &pending)
				reads := fakeTerminalLines(t, "1", "must-not-be-read")
				var code int
				var out, errs string
				if strings.HasPrefix(entry, "setup") {
					code, out, errs = f.run()
				} else {
					var stdout, stderr bytes.Buffer
					args := []string{"secret", "set"}
					if entry == "named" {
						args = append(args, "CF_TOKEN")
					}
					args = append(args, "-e", "prod", "--project", "shop", "--config", custom, "--manifest-dir", f.guide.dir)
					code = Run(args, &stdout, &stderr)
					out, errs = stdout.String(), stderr.String()
				}
				wantCode := 0
				if entry == "missing" || entry == "named" {
					wantCode = exitHeld
					if mode == "uncertain" {
						wantCode = 1
					}
				}
				if code != wantCode || reads.Load() != 1 || !pending.Load() || wrong.Load() != 0 {
					t.Fatalf("guide did not stop at its outcome: exit %d reads %d pending %v wrong %d", code, reads.Load(), pending.Load(), wrong.Load())
				}
				command := "kedgr cloudflare connect --context shop/prod"
				if entry != "setup-implicit" {
					command += " --config " + shellDoubleQuote(custom)
				}
				command += " --resume"
				seen := 0
				for _, line := range strings.Split(out+errs, "\n") {
					if !strings.Contains(line, "kedgr cloudflare connect") {
						continue
					}
					seen++
					if !strings.Contains(line, command) || strings.Contains(line, "--manifest-dir") || entry == "setup-implicit" && strings.Contains(line, "--config") {
						t.Fatal("recovery command lost its explicit selection or included manifest input")
					}
				}
				if seen == 0 {
					t.Fatal("guide printed no recovery command")
				}
				// Follow the printed command, preserving the quoted config path as one argument.
				words := strings.Fields(strings.ReplaceAll(command, shellDoubleQuote(custom), "CONFIG_PATH"))
				for i := range words {
					if words[i] == "CONFIG_PATH" {
						words[i] = custom
					}
				}
				var resumed, resumeErr bytes.Buffer
				before := len(f.guide.fake.Calls())
				code = Run(append(words[1:], "--json"), &resumed, &resumeErr)
				var response struct {
					OutcomeState string `json:"outcome_state"`
					HeldID       string `json:"held_approval_id"`
				}
				if json.Unmarshal(resumed.Bytes(), &response) != nil || code != exitHeld || response.OutcomeState != "held" || response.HeldID != "0123456789abcdef0123456789abcdef" || wrong.Load() != 0 {
					t.Fatalf("printed recovery did not find the original pending attempt: exit %d wrong %d", code, wrong.Load())
				}
				for _, call := range f.guide.fake.Calls()[before:] {
					if call.Operation == "tokens_create" || call.Operation == "tokens_delete" {
						t.Fatal("pending recovery changed provider credentials")
					}
				}
			})
		}
	}
}

func TestSetupCloudflareRecoveryRetainsOrdinarySecrets(t *testing.T) {
	for _, mode := range []string{"held", "uncertain"} {
		t.Run(mode, func(t *testing.T) {
			f := newSetupCloudflareReportFixture(t, true)
			text := strings.Replace(connectBaseManifest, "    roles:", "    env:\n      secret: [A_SKIPPED, B_STORED, Z_AFTER]\n    roles:", 1)
			if err := os.WriteFile(filepath.Join(f.guide.dir, "kedgr.yml"), []byte(text), 0600); err != nil {
				t.Fatal(err)
			}
			m, err := manifest.Load(f.guide.dir, "prod")
			if err != nil {
				t.Fatal(err)
			}
			f.from.manifest = m
			var pending, lateWrite, wrongName atomic.Bool
			var ordinaryPosts atomic.Int32
			f.guide.manualHook = func(req api.SecretRequest) (int, string) {
				ordinaryPosts.Add(1)
				if pending.Load() {
					lateWrite.Store(true)
				}
				if req.Name == nil || *req.Name != "B_STORED" {
					wrongName.Store(true)
				}
				return 200, `{"ok":true}`
			}
			setupCloudflarePendingInstall(f, mode == "uncertain", &pending)
			reads := fakeTerminalLines(t, "", "unit-private-value", "1", "must-not-be-read")
			code, out, _ := f.run()
			if code != 0 || reads.Load() != 3 || ordinaryPosts.Load() != 1 || lateWrite.Load() || wrongName.Load() || !pending.Load() {
				t.Fatalf("guide continued after the Cloudflare outcome: exit %d reads %d writes %d late %v", code, reads.Load(), ordinaryPosts.Load(), lateWrite.Load())
			}
			recovery := strings.Index(out, "finish Cloudflare credential configuration:")
			missing := strings.Index(out, "set the secrets still missing (A_SKIPPED, Z_AFTER):")
			ingress := strings.Index(out, "apply the managed ingress:")
			if recovery < 0 || missing <= recovery || ingress <= missing {
				t.Fatal("recovery dropped skipped or unvisited secrets, or placed them after ingress")
			}
			if strings.Contains(out, "set the secrets the manifest names:") || strings.Contains(out, "still missing (B_STORED") {
				t.Fatal("completed or pending Cloudflare work was reported as ordinary missing secrets")
			}
		})
	}
}
