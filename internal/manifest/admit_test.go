package manifest

import (
	"maps"
	"slices"
	"strings"
	"testing"
)

type unknownRequirement struct{}

func (unknownRequirement) requirement() {}

func TestAdmitWhere(t *testing.T) {
	literalVal := `prod:eu-1_a.b*c(d)?e+f[g]\h^i$j|k/l`
	for _, tc := range []struct {
		name string
		want Where
		have ServerFacts
		res  Reason
	}{
		{
			name: "anywhere with empty facts",
			want: Anywhere{},
			have: ServerFacts{},
			res:  nil,
		},
		{
			name: "anywhere with labels",
			want: Anywhere{},
			have: ServerFacts{Name: "a", Labels: map[string]string{"tier": "api"}},
			res:  nil,
		},
		{
			name: "exact pin matches",
			want: OnServer{Server: "a"},
			have: ServerFacts{Name: "a", Labels: map[string]string{"kedgr.server": "a"}},
			res:  nil,
		},
		{
			name: "exact pin with differently cased server label value matches",
			want: OnServer{Server: "a"},
			have: ServerFacts{Name: "a", Labels: map[string]string{"kedgr.server": "A"}},
			res:  nil,
		},
		{
			name: "differently cased pin name is refused",
			want: OnServer{Server: "a"},
			have: ServerFacts{Name: "A", Labels: map[string]string{"kedgr.server": "A"}},
			res:  WrongServer,
		},
		{
			name: "differently cased pin name with exact server label is still refused",
			want: OnServer{Server: "a"},
			have: ServerFacts{Name: "A", Labels: map[string]string{"kedgr.server": "a"}},
			res:  WrongServer,
		},
		{
			name: "other server name is refused",
			want: OnServer{Server: "a"},
			have: ServerFacts{Name: "b", Labels: map[string]string{"kedgr.server": "a"}},
			res:  WrongServer,
		},
		{
			name: "kernel hostname observed name is refused as WrongServer not invalid",
			want: OnServer{Server: "a"},
			have: ServerFacts{Name: "Host.Example.COM", Labels: map[string]string{"kedgr.server": "a"}},
			res:  WrongServer,
		},
		{
			name: "empty OnLabels admits node",
			want: OnLabels{},
			have: ServerFacts{},
			res:  nil,
		},
		{
			name: "correct name without server label reports missing label",
			want: OnServer{Server: "a"},
			have: ServerFacts{Name: "a"},
			res:  MissingLabels{{Key: "kedgr.server", Value: "a"}},
		},
		{
			name: "correct name with wrong server label reports missing label",
			want: OnServer{Server: "a"},
			have: ServerFacts{Name: "a", Labels: map[string]string{"kedgr.server": "b"}},
			res:  MissingLabels{{Key: "kedgr.server", Value: "a"}},
		},
		{
			name: "differently cased label value matches",
			want: OnLabels{Labels: LabelsFromMap(map[string]string{"tier": "api"})},
			have: ServerFacts{Labels: map[string]string{"tier": "API"}},
			res:  nil,
		},
		{
			name: "differently cased label key does not match",
			want: OnLabels{Labels: LabelsFromMap(map[string]string{"tier": "api"})},
			have: ServerFacts{Labels: map[string]string{"Tier": "api"}},
			res:  MissingLabels{{Key: "tier", Value: "api"}},
		},
		{
			name: "absent labels on node",
			want: OnLabels{Labels: LabelsFromMap(map[string]string{"tier": "api"})},
			have: ServerFacts{},
			res:  MissingLabels{{Key: "tier", Value: "api"}},
		},
		{
			name: "several mismatches are reported in sorted key order",
			want: OnLabels{Labels: LabelsFromMap(map[string]string{"zone": "eu", "tier": "api", "rack": "r1"})},
			have: ServerFacts{Labels: map[string]string{"rack": "r1", "zone": "us"}},
			res: MissingLabels{
				{Key: "tier", Value: "api"},
				{Key: "zone", Value: "eu"},
			},
		},
		{
			name: "empty every_server admits empty node",
			want: EveryServer{},
			have: ServerFacts{},
			res:  nil,
		},
		{
			name: "empty every_server admits labelled node",
			want: EveryServer{},
			have: ServerFacts{Labels: map[string]string{"tier": "edge"}},
			res:  nil,
		},
		{
			name: "filtered every_server matches",
			want: EveryServer{Labels: LabelsFromMap(map[string]string{"tier": "edge", "zone": "eu"})},
			have: ServerFacts{Labels: map[string]string{"tier": "EDGE", "zone": "eu", "extra": "ok"}},
			res:  nil,
		},
		{
			name: "filtered every_server reports all missing pairs in order",
			want: EveryServer{Labels: LabelsFromMap(map[string]string{"zone": "eu", "tier": "edge"})},
			have: ServerFacts{Labels: map[string]string{"other": "1"}},
			res: MissingLabels{
				{Key: "tier", Value: "edge"},
				{Key: "zone", Value: "eu"},
			},
		},
		{
			name: "literal punctuation accepted by Swarm matches literally",
			want: OnLabels{Labels: LabelsFromMap(map[string]string{"spec": literalVal})},
			have: ServerFacts{Labels: map[string]string{"spec": strings.ToUpper(literalVal)}},
			res:  nil,
		},
		{
			name: "literal punctuation is not treated as regex",
			want: OnLabels{Labels: LabelsFromMap(map[string]string{"spec": "a*b|c"})},
			have: ServerFacts{Labels: map[string]string{"spec": "c"}},
			res:  MissingLabels{{Key: "spec", Value: "a*b|c"}},
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			got := Admit(tc.want, tc.have)
			assertReasonEqual(t, got, tc.res)
		})
	}
}

func TestAdmitDataPlacement(t *testing.T) {
	for _, tc := range []struct {
		name string
		want Requirement
		have ServerFacts
		res  Reason
	}{
		{"no data unpinned single", DataPlacement{HasData: false, Pinned: false}, ServerFacts{Several: false}, nil},
		{"no data unpinned several", DataPlacement{HasData: false, Pinned: false}, ServerFacts{Several: true}, nil},
		{"no data pinned single", DataPlacement{HasData: false, Pinned: true}, ServerFacts{Several: false}, nil},
		{"no data pinned several", DataPlacement{HasData: false, Pinned: true}, ServerFacts{Several: true}, nil},
		{"data unpinned single", DataPlacement{HasData: true, Pinned: false}, ServerFacts{Several: false}, nil},
		{"data unpinned several", DataPlacement{HasData: true, Pinned: false}, ServerFacts{Several: true}, DataNeedsServer},
		{"data pinned single", DataPlacement{HasData: true, Pinned: true}, ServerFacts{Several: false}, nil},
		{"data pinned several", DataPlacement{HasData: true, Pinned: true}, ServerFacts{Several: true}, nil},
		{"data on same server", DataOn{Server: "a"}, ServerFacts{Name: "a"}, nil},
		{"data on different server", DataOn{Server: "a"}, ServerFacts{Name: "b"}, DataElsewhere},
		{"data on differently cased server", DataOn{Server: "a"}, ServerFacts{Name: "A"}, DataElsewhere},
		{"data on empty proposed server", DataOn{Server: "a"}, ServerFacts{Name: ""}, DataElsewhere},
	} {
		t.Run(tc.name, func(t *testing.T) {
			got := Admit(tc.want, tc.have)
			assertReasonEqual(t, got, tc.res)
		})
	}
}

func TestAdmitCopyVolume(t *testing.T) {
	for _, tc := range []struct {
		name string
		want CopyVolume
		have ServerFacts
		res  Reason
	}{
		{
			name: "absent with nil held",
			want: CopyVolume{Name: "data", DiscardAttempt: "att-1"},
			have: ServerFacts{},
			res:  nil,
		},
		{
			name: "absent with empty held",
			want: CopyVolume{Name: "data", DiscardAttempt: ""},
			have: ServerFacts{Held: map[string]string{}},
			res:  nil,
		},
		{
			name: "absent when other volume held",
			want: CopyVolume{Name: "data", DiscardAttempt: "att-1"},
			have: ServerFacts{Held: map[string]string{"other": "att-2"}},
			res:  nil,
		},
		{
			name: "unclaimed held volume",
			want: CopyVolume{Name: "data", DiscardAttempt: ""},
			have: ServerFacts{Held: map[string]string{"data": "att-1"}},
			res:  VolumeInTheWay,
		},
		{
			name: "correctly claimed held volume",
			want: CopyVolume{Name: "data", DiscardAttempt: "att-1"},
			have: ServerFacts{Held: map[string]string{"data": "att-1"}},
			res:  nil,
		},
		{
			name: "relabelled held volume",
			want: CopyVolume{Name: "data", DiscardAttempt: "att-1"},
			have: ServerFacts{Held: map[string]string{"data": "att-2"}},
			res:  VolumeInTheWay,
		},
		{
			name: "unlabelled held volume with claim",
			want: CopyVolume{Name: "data", DiscardAttempt: "att-1"},
			have: ServerFacts{Held: map[string]string{"data": ""}},
			res:  VolumeInTheWay,
		},
		{
			name: "two empty attempt strings",
			want: CopyVolume{Name: "data", DiscardAttempt: ""},
			have: ServerFacts{Held: map[string]string{"data": ""}},
			res:  VolumeInTheWay,
		},
		{
			name: "differently cased attempt does not match",
			want: CopyVolume{Name: "data", DiscardAttempt: "att-1"},
			have: ServerFacts{Held: map[string]string{"data": "ATT-1"}},
			res:  VolumeInTheWay,
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			got := Admit(tc.want, tc.have)
			assertReasonEqual(t, got, tc.res)
		})
	}
}

func TestAdmitSupportedCPU(t *testing.T) {
	for _, tc := range []struct {
		arch string
		res  Reason
	}{
		{"amd64", nil},
		{"arm64", nil},
		{"", UnsupportedCPU},
		{"x86_64", UnsupportedCPU},
		{"aarch64", UnsupportedCPU},
		{"AMD64", UnsupportedCPU},
		{"386", UnsupportedCPU},
		{"riscv64", UnsupportedCPU},
	} {
		t.Run("arch="+tc.arch, func(t *testing.T) {
			got := Admit(SupportedCPU{}, ServerFacts{Arch: tc.arch})
			assertReasonEqual(t, got, tc.res)
		})
	}
}

func TestAdmitDockerBuild(t *testing.T) {
	full := DockerBuild{Version: "28.5.2", Commit: "abc123", Platform: "Docker Engine - Community"}
	for _, tc := range []struct {
		name  string
		agent DockerBuild
		own   DockerBuild
		res   Reason
	}{
		{
			name:  "identical full builds",
			agent: full,
			own:   full,
			res:   nil,
		},
		{
			name:  "identical builds with empty optional parts",
			agent: DockerBuild{Version: "28.5.2"},
			own:   DockerBuild{Version: "28.5.2"},
			res:   nil,
		},
		{
			name:  "different version",
			agent: full,
			own:   DockerBuild{Version: "28.5.1", Commit: full.Commit, Platform: full.Platform},
			res:   DockerMismatch,
		},
		{
			name:  "different commit",
			agent: full,
			own:   DockerBuild{Version: full.Version, Commit: "def456", Platform: full.Platform},
			res:   DockerMismatch,
		},
		{
			name:  "different platform",
			agent: full,
			own:   DockerBuild{Version: full.Version, Commit: full.Commit, Platform: "Other"},
			res:   DockerMismatch,
		},
		{
			name:  "own unreadable",
			agent: full,
			own:   DockerBuild{Commit: "abc123"},
			res:   DockerUnreadable,
		},
		{
			name:  "agent unreadable",
			agent: DockerBuild{Commit: "abc123"},
			own:   full,
			res:   AgentDockerUnreadable,
		},
		{
			name:  "both unreadable prefers own unreadable",
			agent: DockerBuild{},
			own:   DockerBuild{},
			res:   DockerUnreadable,
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			got := Admit(SameDocker{Agent: tc.agent}, ServerFacts{Docker: tc.own})
			assertReasonEqual(t, got, tc.res)
		})
	}
}

func TestAdmitInvalidRequirement(t *testing.T) {
	v128 := strings.Repeat("a", 128)
	v129 := strings.Repeat("a", 129)
	for _, tc := range []struct {
		name string
		want Requirement
		have ServerFacts
	}{
		{
			name: "nil requirement",
			want: nil,
			have: ServerFacts{Name: "a"},
		},
		{
			name: "unknown requirement",
			want: unknownRequirement{},
			have: ServerFacts{Name: "a"},
		},
		{
			name: "pointer requirement is rejected",
			want: &OnServer{Server: "a"},
			have: ServerFacts{Name: "a", Labels: map[string]string{"kedgr.server": "a"}},
		},
		{
			name: "typed nil pointer requirement is rejected",
			want: (*OnServer)(nil),
			have: ServerFacts{Name: "a"},
		},
		{
			name: "invalid key uppercase against identical node label",
			want: OnLabels{Labels: LabelsFromMap(map[string]string{"Tier": "api"})},
			have: ServerFacts{Labels: map[string]string{"Tier": "api"}},
		},
		{
			name: "invalid key uppercase against valid counterpart",
			want: OnLabels{Labels: LabelsFromMap(map[string]string{"Tier": "api"})},
			have: ServerFacts{Labels: map[string]string{"tier": "api"}},
		},
		{
			name: "invalid empty key against identical node label",
			want: OnLabels{Labels: LabelsFromMap(map[string]string{"": "api"})},
			have: ServerFacts{Labels: map[string]string{"": "api"}},
		},
		{
			name: "invalid empty key against valid counterpart",
			want: OnLabels{Labels: LabelsFromMap(map[string]string{"": "api"})},
			have: ServerFacts{Labels: map[string]string{"tier": "api"}},
		},
		{
			name: "invalid key punctuation against identical node label",
			want: OnLabels{Labels: LabelsFromMap(map[string]string{"tier!": "api"})},
			have: ServerFacts{Labels: map[string]string{"tier!": "api"}},
		},
		{
			name: "invalid key punctuation against valid counterpart",
			want: OnLabels{Labels: LabelsFromMap(map[string]string{"tier!": "api"})},
			have: ServerFacts{Labels: map[string]string{"tier": "api"}},
		},
		{
			name: "leading whitespace against identical node value",
			want: OnLabels{Labels: LabelsFromMap(map[string]string{"tier": " api"})},
			have: ServerFacts{Labels: map[string]string{"tier": " api"}},
		},
		{
			name: "leading whitespace against trimmed node value",
			want: OnLabels{Labels: LabelsFromMap(map[string]string{"tier": " api"})},
			have: ServerFacts{Labels: map[string]string{"tier": "api"}},
		},
		{
			name: "trailing whitespace against identical node value",
			want: OnLabels{Labels: LabelsFromMap(map[string]string{"tier": "api "})},
			have: ServerFacts{Labels: map[string]string{"tier": "api "}},
		},
		{
			name: "trailing whitespace against trimmed node value",
			want: OnLabels{Labels: LabelsFromMap(map[string]string{"tier": "api "})},
			have: ServerFacts{Labels: map[string]string{"tier": "api"}},
		},
		{
			name: "empty required value against identical node value",
			want: OnLabels{Labels: LabelsFromMap(map[string]string{"tier": ""})},
			have: ServerFacts{Labels: map[string]string{"tier": ""}},
		},
		{
			name: "empty required value against valid counterpart",
			want: OnLabels{Labels: LabelsFromMap(map[string]string{"tier": ""})},
			have: ServerFacts{Labels: map[string]string{"tier": "api"}},
		},
		{
			name: "129-char value against identical node value",
			want: OnLabels{Labels: LabelsFromMap(map[string]string{"tier": v129})},
			have: ServerFacts{Labels: map[string]string{"tier": v129}},
		},
		{
			name: "129-char value against 128-char counterpart",
			want: OnLabels{Labels: LabelsFromMap(map[string]string{"tier": v129})},
			have: ServerFacts{Labels: map[string]string{"tier": v128}},
		},
		{
			name: "mixed selection with valid missing pair before invalid pair",
			want: OnLabels{Labels: LabelsFromMap(map[string]string{"a": "valid", "z": "api "})},
			have: ServerFacts{Labels: map[string]string{"z": "api"}},
		},
		{
			name: "mixed selection with invalid pair before valid missing pair",
			want: OnLabels{Labels: LabelsFromMap(map[string]string{"a": "api ", "z": "valid"})},
			have: ServerFacts{Labels: map[string]string{"a": "api"}},
		},
		{
			name: "invalid every_server pair against identical node value",
			want: EveryServer{Labels: LabelsFromMap(map[string]string{"tier": "api "})},
			have: ServerFacts{Labels: map[string]string{"tier": "api "}},
		},
		{
			name: "invalid every_server pair against trimmed node value",
			want: EveryServer{Labels: LabelsFromMap(map[string]string{"tier": "api "})},
			have: ServerFacts{Labels: map[string]string{"tier": "api"}},
		},
		{
			name: "invalid generated pin empty against identical",
			want: OnServer{Server: ""},
			have: ServerFacts{Name: "", Labels: map[string]string{"kedgr.server": ""}},
		},
		{
			name: "invalid generated pin empty against valid counterpart",
			want: OnServer{Server: ""},
			have: ServerFacts{Name: "a", Labels: map[string]string{"kedgr.server": "a"}},
		},
		{
			name: "invalid generated pin trailing space against identical",
			want: OnServer{Server: "a "},
			have: ServerFacts{Name: "a ", Labels: map[string]string{"kedgr.server": "a "}},
		},
		{
			name: "invalid generated pin trailing space against valid counterpart",
			want: OnServer{Server: "a "},
			have: ServerFacts{Name: "a", Labels: map[string]string{"kedgr.server": "a"}},
		},
		{
			name: "invalid generated pin 129 chars against identical",
			want: OnServer{Server: v129},
			have: ServerFacts{Name: v129, Labels: map[string]string{"kedgr.server": v129}},
		},
		{
			name: "invalid generated pin 129 chars against 128-char counterpart",
			want: OnServer{Server: v129},
			have: ServerFacts{Name: v128, Labels: map[string]string{"kedgr.server": v128}},
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			got := Admit(tc.want, tc.have)
			assertReasonEqual(t, got, InvalidRequirement)
		})
	}
}

func TestServerPinIsValidNodeLabel(t *testing.T) {
	maxName := "a" + strings.Repeat("b", 62)
	mixedMax := "0" + strings.Repeat("a_b-", 15) + "9_"
	if len(maxName) != 63 || len(mixedMax) != 63 {
		t.Fatalf("boundary lengths = %d, %d; want 63", len(maxName), len(mixedMax))
	}
	for _, name := range []string{
		"a",
		"0",
		"api_1",
		"a_",
		"api-",
		"a-",
		"s0_a-b-",
		maxName,
		mixedMax,
	} {
		if !ValidServerName(name) {
			t.Errorf("ValidServerName(%q) = false, want true", name)
		}
		if !ValidNodeLabel("kedgr.server", name) {
			t.Errorf("ValidNodeLabel(kedgr.server, %q) = false, want true", name)
		}
		got := Admit(
			OnServer{Server: name},
			ServerFacts{Name: name, Labels: map[string]string{"kedgr.server": name}},
		)
		assertReasonEqual(t, got, nil)
	}

	v128 := strings.Repeat("x", 128)
	if !ValidNodeLabel("tier", v128) {
		t.Fatalf("ValidNodeLabel(tier, 128 chars) = false, want true")
	}
	got := Admit(
		OnLabels{Labels: LabelsFromMap(map[string]string{"tier": v128})},
		ServerFacts{Labels: map[string]string{"tier": v128}},
	)
	assertReasonEqual(t, got, nil)
}

func TestAdmissionUsesOrderedNodeLabels(t *testing.T) {
	reverseInput := map[string]string{
		"h": "8",
		"g": "7",
		"f": "6",
		"e": "5",
		"d": "4",
		"c": "3",
		"b": "2",
		"a": "1",
	}
	reverseBefore := maps.Clone(reverseInput)
	orderedLabels := LabelsFromMap(reverseInput)
	// Mutating the caller's map after LabelsFromMap must not change the projection.
	reverseInput["a"] = "mutated"
	reverseInput["z"] = "added"

	filterInput := map[string]string{"zone": "eu", "tier": "edge"}
	filterLabels := LabelsFromMap(filterInput)

	cases := []struct {
		name            string
		where           Where
		serverName      string
		wantPairs       []LabelPair
		wantConstraints []string
	}{
		{
			name:            "anywhere empty projection",
			where:           Anywhere{},
			wantPairs:       nil,
			wantConstraints: nil,
		},
		{
			name:            "unfiltered every_server empty projection",
			where:           EveryServer{},
			wantPairs:       nil,
			wantConstraints: nil,
		},
		{
			name:            "pin projection",
			where:           OnServer{Server: "api1"},
			serverName:      "api1",
			wantPairs:       []LabelPair{{Key: "kedgr.server", Value: "api1"}},
			wantConstraints: []string{"node.labels.kedgr.server==api1"},
		},
		{
			name:      "labels supplied in reverse map order",
			where:     OnLabels{Labels: orderedLabels},
			wantPairs: []LabelPair{{"a", "1"}, {"b", "2"}, {"c", "3"}, {"d", "4"}, {"e", "5"}, {"f", "6"}, {"g", "7"}, {"h", "8"}},
			wantConstraints: []string{
				"node.labels.a==1",
				"node.labels.b==2",
				"node.labels.c==3",
				"node.labels.d==4",
				"node.labels.e==5",
				"node.labels.f==6",
				"node.labels.g==7",
				"node.labels.h==8",
			},
		},
		{
			name:      "filtered every_server projection",
			where:     EveryServer{Labels: filterLabels},
			wantPairs: []LabelPair{{Key: "tier", Value: "edge"}, {Key: "zone", Value: "eu"}},
			wantConstraints: []string{
				"node.labels.tier==edge",
				"node.labels.zone==eu",
			},
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			gotPairs := tc.where.NodeLabels().Pairs()
			if !slices.Equal(gotPairs, tc.wantPairs) || (gotPairs == nil) != (tc.wantPairs == nil) {
				t.Fatalf("NodeLabels().Pairs() = %#v, want %#v", gotPairs, tc.wantPairs)
			}
			for range 10 {
				gotConstraints := Constraints(tc.where)
				if !slices.Equal(gotConstraints, tc.wantConstraints) || (gotConstraints == nil) != (tc.wantConstraints == nil) {
					t.Fatalf("Constraints() = %#v, want %#v", gotConstraints, tc.wantConstraints)
				}
			}

			// Full matching facts must admit and remain unmutated.
			fullLabels := make(map[string]string, len(tc.wantPairs)+1)
			fullLabels["unrelated"] = "keep"
			for _, p := range tc.wantPairs {
				fullLabels[p.Key] = p.Value
			}
			held := map[string]string{"vol": "att-1"}
			labelsBefore := maps.Clone(fullLabels)
			heldBefore := maps.Clone(held)

			facts := ServerFacts{Name: tc.serverName, Labels: fullLabels, Held: held}
			assertReasonEqual(t, Admit(tc.where, facts), nil)
			if !maps.Equal(fullLabels, labelsBefore) {
				t.Errorf("Admit mutated Labels: got %v, want %v", fullLabels, labelsBefore)
			}
			if !maps.Equal(held, heldBefore) {
				t.Errorf("Admit mutated Held: got %v, want %v", held, heldBefore)
			}

			if len(tc.wantPairs) == 0 {
				return
			}

			// Omitting all required pairs reports every projected pair in order.
			assertReasonEqual(
				t,
				Admit(tc.where, ServerFacts{Name: tc.serverName, Labels: map[string]string{"unrelated": "keep"}}),
				MissingLabels(tc.wantPairs),
			)

			// Omitting or changing each projected pair individually reports exactly that pair.
			for _, p := range tc.wantPairs {
				omitted := maps.Clone(fullLabels)
				delete(omitted, p.Key)
				omittedBefore := maps.Clone(omitted)
				assertReasonEqual(
					t,
					Admit(tc.where, ServerFacts{Name: tc.serverName, Labels: omitted}),
					MissingLabels{p},
				)
				if !maps.Equal(omitted, omittedBefore) {
					t.Errorf("Admit mutated Labels on omit: got %v, want %v", omitted, omittedBefore)
				}

				changed := maps.Clone(fullLabels)
				changed[p.Key] = p.Value + "-other"
				assertReasonEqual(
					t,
					Admit(tc.where, ServerFacts{Name: tc.serverName, Labels: changed}),
					MissingLabels{p},
				)
			}
		})
	}

	// Verify caller's original map keys were preserved in the snapshot before our deliberate mutation.
	if len(reverseBefore) != 8 {
		t.Fatalf("unexpected snapshot size %d", len(reverseBefore))
	}
}

func assertReasonEqual(t *testing.T, got, want Reason) {
	t.Helper()
	if want == nil {
		if got != nil {
			t.Errorf("Admit() = %#v (%T), want nil", got, got)
		}
		return
	}
	switch w := want.(type) {
	case MissingLabels:
		g, ok := got.(MissingLabels)
		if !ok || !slices.Equal(g, w) {
			t.Errorf("Admit() = %#v (%T), want %#v", got, got, w)
		}
	default:
		if got != want {
			t.Errorf("Admit() = %#v (%T), want %#v (%T)", got, got, want, want)
		}
	}
}
