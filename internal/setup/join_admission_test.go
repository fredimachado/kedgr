package setup

import (
	"context"
	"io"
	"strings"
	"testing"

	"kedgr/internal/manifest"
)

func TestJoinAdmissionBuildReasons(t *testing.T) {
	ctx := context.Background()
	full := DockerBuild{Version: "29.9.3", Commit: "6a43e3d", Platform: "Docker Engine - Community"}
	// Compile-time check that setup.DockerBuild converts directly to manifest.DockerBuild.
	_ = manifest.DockerBuild(full)

	factsWith := func(b DockerBuild, readable, activeSwarm, dockerRunning bool) *Facts {
		return &Facts{
			Docker:          dockerRunning,
			DockerActive:    dockerRunning,
			SwarmState:      map[bool]string{true: "active", false: "inactive"}[activeSwarm],
			DockerVersion:   b.Version,
			DockerCommit:    b.Commit,
			DockerPlatform:  b.Platform,
			DockerBuildRead: readable,
		}
	}
	newSession := func(own, agent *Facts, dryRun bool) *Session {
		return &Session{
			DryRun:     dryRun,
			Opts:       Options{AgentServer: "pg"},
			F:          own,
			agentR:     nopRunner{},
			agentFacts: agent,
		}
	}

	for _, tc := range []struct {
		name         string
		own          *Facts
		agent        *Facts
		dryRun       bool
		wantNote     string
		wantErr      string
		wantMismatch bool
	}{
		{
			name:  "equal full builds",
			own:   factsWith(full, true, false, true),
			agent: factsWith(full, true, true, true),
		},
		{
			name:  "equal builds with empty optional parts",
			own:   factsWith(DockerBuild{Version: "29.9.3"}, true, false, true),
			agent: factsWith(DockerBuild{Version: "29.9.3"}, true, true, true),
		},
		{
			name:    "different version refuses new member",
			own:     factsWith(DockerBuild{Version: "29.8.0", Commit: full.Commit, Platform: full.Platform}, true, false, true),
			agent:   factsWith(full, true, true, true),
			wantErr: "this server runs Docker 29.8.0 (6a43e3d, Docker Engine - Community) and pg runs Docker 29.9.3 (6a43e3d, Docker Engine - Community): install the same Docker build on both, then run setup again",
		},
		{
			name:    "different commit refuses new member",
			own:     factsWith(DockerBuild{Version: full.Version, Commit: "other123", Platform: full.Platform}, true, false, true),
			agent:   factsWith(full, true, true, true),
			wantErr: "this server runs Docker 29.9.3 (other123, Docker Engine - Community) and pg runs Docker 29.9.3 (6a43e3d, Docker Engine - Community): install the same Docker build on both, then run setup again",
		},
		{
			name:    "different platform refuses new member",
			own:     factsWith(DockerBuild{Version: full.Version, Commit: full.Commit, Platform: "Other Platform"}, true, false, true),
			agent:   factsWith(full, true, true, true),
			wantErr: "this server runs Docker 29.9.3 (6a43e3d, Other Platform) and pg runs Docker 29.9.3 (6a43e3d, Docker Engine - Community): install the same Docker build on both, then run setup again",
		},
		{
			name:    "own unreadable refuses new member",
			own:     factsWith(DockerBuild{Version: "29.9.3;bad"}, false, false, true),
			agent:   factsWith(full, true, true, true),
			wantErr: "could not read this server's Docker build",
		},
		{
			name:    "agent unreadable refuses new member",
			own:     factsWith(full, true, false, true),
			agent:   factsWith(DockerBuild{Version: "29.9.3;bad"}, false, true, true),
			wantErr: "could not read the Docker build of pg",
		},
		{
			name:    "both unreadable prefers own unreadable",
			own:     factsWith(DockerBuild{}, false, false, true),
			agent:   factsWith(DockerBuild{}, false, true, true),
			wantErr: "could not read this server's Docker build",
		},
		{
			name:   "dry run without installed running Docker skips comparison",
			own:    factsWith(DockerBuild{}, false, false, false),
			agent:  factsWith(DockerBuild{}, false, true, true),
			dryRun: true,
		},
		{
			name:         "active member with different build notes mismatch and records buildMismatch",
			own:          factsWith(DockerBuild{Version: full.Version, Commit: "other123"}, true, true, true),
			agent:        factsWith(full, true, true, true),
			wantNote:     "; Docker differs from pg's (29.9.3 (other123) here, 29.9.3 (6a43e3d, Docker Engine - Community) there)",
			wantMismatch: true,
		},
		{
			name:     "active member with own unreadable notes without buildMismatch",
			own:      factsWith(DockerBuild{}, false, true, true),
			agent:    factsWith(full, true, true, true),
			wantNote: "; this server's Docker build could not be read",
		},
		{
			name:     "active member with agent unreadable notes without buildMismatch",
			own:      factsWith(full, true, true, true),
			agent:    factsWith(DockerBuild{}, false, true, true),
			wantNote: "; the Docker build of pg could not be read",
		},
		{
			name:     "active member with both unreadable prefers own unreadable",
			own:      factsWith(DockerBuild{}, false, true, true),
			agent:    factsWith(DockerBuild{}, false, true, true),
			wantNote: "; this server's Docker build could not be read",
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			s := newSession(tc.own, tc.agent, tc.dryRun)
			// Pre-populate stale buildMismatch to verify every path clears it first.
			s.buildMismatch = &struct{ own, agent DockerBuild }{
				own:   DockerBuild{Version: "stale-own"},
				agent: DockerBuild{Version: "stale-agent"},
			}
			note, err := s.checkSameDockerBuild(ctx)
			if tc.wantErr != "" {
				if err == nil || err.Error() != tc.wantErr {
					t.Fatalf("err = %v, want %q", err, tc.wantErr)
				}
				if strings.Contains(err.Error(), ";bad") {
					t.Fatalf("err leaked raw rejected build: %q", err.Error())
				}
				if note != "" || s.buildMismatch != nil {
					t.Fatalf("note=%q buildMismatch=%+v, want empty/nil", note, s.buildMismatch)
				}
				return
			}
			if err != nil {
				t.Fatalf("unexpected err: %v", err)
			}
			if note != tc.wantNote {
				t.Fatalf("note = %q, want %q", note, tc.wantNote)
			}
			if tc.wantMismatch {
				if s.buildMismatch == nil || s.buildMismatch.own.Version == "stale-own" {
					t.Fatalf("buildMismatch = %+v, want fresh mismatch pair", s.buildMismatch)
				}
			} else if s.buildMismatch != nil {
				t.Fatalf("stale buildMismatch remained: %+v", s.buildMismatch)
			}
		})
	}
}

type nopRunner struct{}

func (nopRunner) Target() string { return "ops@pg" }
func (nopRunner) Run(context.Context, string, io.Reader) (Result, error) {
	return Result{}, nil
}
