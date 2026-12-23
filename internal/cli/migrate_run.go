package cli

import (
	"context"
	"encoding/base64"
	"errors"
	"fmt"
	"maps"
	"net/http"
	"slices"
	"strings"
	"time"

	"kedgr/internal/agentclient"
	"kedgr/internal/api"
	"kedgr/internal/manifest"
	"kedgr/internal/scope"
	"kedgr/internal/setup"
	"kedgr/internal/state"
)

// maxMovedState is the largest state snapshot kedgr migrate downloads (plan-39 slice 8, step 6).
const maxMovedState = 512 << 20

// The fixed texts of kedgr migrate.
const (
	migrateAgentTooOld  = "the agent on the current server is too old to move environments: upgrade it with kedgr setup"
	migrateNeedsAdmin   = "kedgr migrate needs the environment's admin token, not an agent token"
	migrateSourceUnread = "the configured server's answer did not show whether it holds a move, so nothing was changed: check that the CLI configuration names this environment's agent, then run kedgr migrate again"
	migrateNeedsIP      = "migrate needs the CLI entry to name its agent by IP address"
	migrateNoKeyCopy    = "this machine has no saved copy of the environment's key: run kedgr migrate where kedgr setup saved it"
	migrateBadSelected  = "the selected server's agent address cannot be used for a move"
	migrateTargetWrong  = "the selected server does not hold this move's copy"
	migrateStateKey     = "the state snapshot is not sealed with the environment's key"
	migrateNextSteps    = "The environment runs on the new server. The old server keeps a stopped copy and its volumes; remove them with kedgr migrate --cleanup when you no longer need them."
	migrateStatefulLine = "if kedgr doctor reports drift for a stateful Compose app after the move, deploy it once with --allow-recreate"
	// migrateRowZeroLine is row 0's line only: a new move cannot know whether an earlier move's source was told (A8-22 superseded by #470).
	migrateRowZeroLine   = "the move finished on this server; the old server was not told, so its stopped copy stays there until you remove it by hand"
	migrateRowZeroAgain  = "the earlier move is finished: run kedgr migrate again to start the new move"
	migrateRestored      = "the move stopped; the environment runs on the old server again"
	migrateRestoreFailed = "the source is restoring: run kedgr migrate --abort to finish"
	migrateResumeFailed  = "the old server may not have received or accepted the request to give up the move: run kedgr migrate --abort"
	migrateParkWait      = "restore: waiting for the park on the old server to end"
	// migrateRecoveryUnconfirmed is a read in restore that failed before any resume was sent (review S8-F15).
	migrateRecoveryUnconfirmed = "recovery could not confirm the source's state and sent nothing: run kedgr migrate --abort"
	migrateRunAgain            = "run kedgr migrate again to finish"
	migrateTokenLeft           = "the token saved for the old server's address could not be removed from the credential store"
	migrateNotThisRun          = "the old server holds a move this run did not start; nothing was restored: run kedgr migrate --abort to restore it"
	migrateVolumeInTheWay      = "the new server already has a volume this move would copy"
	// migrateForeignVolume ends the line naming each such volume: "volume " + name + migrateForeignVolume.
	migrateForeignVolume = " exists on the new server and was not created by this move: remove it by hand if it holds nothing you need"
	// migrateVolumesLater ends a dry run's line for a setup.VolumesUnchecked answer.
	migrateVolumesLater = "; the move checks them before it stops the apps"
	// migratePlacementMismatch is the decide failure detail when an app's placement does not match the new server.
	migratePlacementMismatch = "an app's placement does not match the new server"
	// migratePinsUnchecked is a dry run's line when the old server's agent is too old to report placement pins or labels.
	migratePinsUnchecked = "the agent on the old server cannot report placement pins or labels, so they could not be checked"
)

// migrateRowZeroPreview is row 0's dry run with a selector: what it previews is the earlier move, on the configured server
// (A8-23, review S8-F8).
const migrateRowZeroPreview = "the preview finishes the earlier move on the configured server; the new move needs its own run once that move is finished"

// migrateServer is the selected server's setup session, which a run keeps from its first probe to the install, so the
// probe's facts are judged against the source's network (plan-39 R6-4, C39-7). Each method reports its own steps and
// returns false when one failed.
type migrateServer interface {
	// probe runs ProbeSteps and ProbeTarget: the address the server's agent listens on, and what it holds of the environment.
	// Once its probe steps pass, it starts the destination step before it reads what the server holds. The caller reports that step.
	probe(ctx context.Context) (selected string, copy setup.TargetCopy, ok bool)
	// provision runs ProvisionSteps.
	provision(ctx context.Context) bool
	// serverName returns the name the new server's agent will have (setup.ProbeServerName).
	serverName(ctx context.Context) (string, error)
	// nodeLabels returns the new server's current Swarm node labels (setup.ProbeNodeLabels).
	nodeLabels(ctx context.Context) (map[string]string, error)
	// heldVolumes reads which of names the server's Docker holds, with each one's move label (setup.ProbeVolumes).
	heldVolumes(ctx context.Context, names []string) (map[string]string, error)
	// install puts the moved state on the server with the key copy, then checks the agent with token.
	install(ctx context.Context, moved movedState, token string) bool
}

// migrateProgress starts a step and labels the work it is doing.
type migrateProgress interface {
	Start(step string)
	Label(label string)
}

// movedState is the parked source's state snapshot as step 6 downloaded and checked it.
type movedState struct {
	body                []byte
	attempt, sha, keyID string
}

// migrateRun is one run of kedgr migrate: a move, an abort, or a dry run of either.
type migrateRun struct {
	id       scope.ID
	source   handoffAgent // the configured agent
	srcAddr  string       // its ADDRESS:PORT, "" when the CLI entry names it by host name
	selector string       // the destination flag the operator passed, "--host" or "--server", or ""
	abort    bool
	dry      bool
	keyCopy  func(keyID string) (path string, ok bool, err error)
	// destination resolves the selected server once the run needs it; a *migrateUsageError when it cannot (review S8-F2).
	destination func() error
	// server makes the selected server's session once a run needs it, for the environment c describes: its network and
	// whether it is protected, which the install writes into the agent's configuration there.
	server   func(c api.HandoffStatus, keyFile string) (migrateServer, error)
	dial     func(addr string) handoffAgent // the selected agent, with the entry's token
	download func(ctx context.Context, a handoffAgent) (movedState, error)
	copyVol  func(ctx context.Context, src, dst handoffAgent, volume, attempt string) error
	config   func(ctx context.Context, newAddr string, dry bool) (status, detail, warning string, err error)
	newID    func() (string, error)
	// pause waits, within ctx, before recovery reads the source again while a park still runs there; nil waits
	// operationPoll.
	pause    func(ctx context.Context) error
	show     func(setup.StepResult)
	progress migrateProgress

	// What the run found, filled as it goes.
	c api.HandoffStatus
	// attempt is this run's move: the attempt the park answered with, or the configured source's when the run continues the
	// move it holds. It is "" while unknown, as when the park's answer was lost. A sealed arrival's attempt is an earlier
	// move's and never this run's (review S8-F1, third round).
	attempt   string
	srv       migrateServer
	selected  string
	target    handoffAgent
	hasTarget bool
	stateful  []string
	stoppedAt string
	lines     []string
	usage     *migrateUsageError // the destination the run needs cannot be resolved: a usage mistake, exit 2
	// volumeReport is a dry run's volume section; nil when the run planned no move.
	volumeReport *migrateVolumeReport
	// parkedLeft is set once this run confirmed the selected server holds a parked copy of its move, and stays set.
	parkedLeft bool
}

// migrateUsageError is a command-line mistake found only once the run knows it needs a destination: with no --host or
// --server, only row 0 can run (A8-23). A --server the manifest does not list is refused earlier, while the command line
// is checked (review r2 F8).
type migrateUsageError struct{ text string }

func (e *migrateUsageError) Error() string { return e.text }

func (m *migrateRun) begin(step string) {
	if m.progress != nil {
		m.progress.Start(step)
	}
}

func (m *migrateRun) working(label string) {
	if m.progress != nil {
		m.progress.Label(redactSecretText(label, m.source.t.Token))
	}
}

func (m *migrateRun) report(step, status, detail string) {
	m.show(setup.StepResult{Step: step, Status: status, Detail: detail})
}

// fail reports step failed with detail, records where the run stopped, and returns false.
func (m *migrateRun) fail(step, detail string) bool {
	m.report(step, setup.StatusFailed, detail)
	if m.stoppedAt == "" {
		m.stoppedAt = step
	}
	return false
}

// errText is the text a step shows for err: the agent's refusal, or the error's own text, with the token redacted.
func (m *migrateRun) errText(err error) string {
	var refusal *handoffRefusal
	switch {
	case err == nil:
		return "the answer was not what this move expects"
	case errors.As(err, &refusal):
		return refusal.text
	case errors.Is(err, context.Canceled):
		return "interrupted"
	}
	return safeSecretText(err.Error(), m.source.t.Token)
}

// run is kedgr migrate after its command line and its configuration entry are settled. It returns whether the run
// succeeded.
func (m *migrateRun) run(ctx context.Context) bool {
	m.begin("source")
	c, err := m.source.status(ctx, false)
	switch {
	case refusedWith(err, http.StatusNotFound):
		return m.fail("source", migrateAgentTooOld)
	case err != nil:
		return m.fail("source", m.errText(err))
	case c.Caller.Scope != "admin" || c.Caller.Agent:
		return m.fail("source", migrateNeedsAdmin)
	}
	// The answer is parsed once, as a whole. An abort goes on without one it can read, and then discards nothing.
	move, parsed := parseSourceMove(c)
	if !parsed && !m.abort {
		return m.fail("source", migrateSourceUnread)
	}
	m.c = c
	v := migrationView{Configured: c, ConfiguredAddr: m.srcAddr, Abort: m.abort}
	if v.isSource("stopping") {
		if v.ParkRunning, err = m.source.parkRunning(ctx); err != nil {
			return m.fail("source", m.errText(err))
		}
	}
	step, reason, decided := sourceMigrationRows(v)
	newMove := !move.row || c.Phase == "arrived" && c.Side == "target" && c.Completed
	if !decided && newMove && m.srcAddr == "" {
		step, reason, decided = migrateRefuse, migrateNeedsIP, true
	}
	if decided && step == migrateRefuse {
		return m.fail("source", reason)
	}
	m.report("source", setup.StatusOK, sourceDetail(c))
	switch {
	case decided && step == migrateFinish:
		return m.finishHere(ctx)
	}
	m.begin("destination")
	if err := m.destination(); err != nil {
		var usage *migrateUsageError
		if errors.As(err, &usage) {
			m.usage = usage
			return false
		}
		return m.fail("destination", m.errText(err))
	}
	if m.abort {
		return m.runAbort(ctx, step, move, parsed)
	}
	keyFile, ok := m.keyStep()
	if !ok {
		return false
	}
	// 3a: the read-only probe of the selected server, then the rows that need it, before anything is installed (R5-5).
	if !m.probe(ctx, &v, keyFile) {
		return false
	}
	if step, reason, decided = selectedMigrationRows(v); decided {
		if step == migrateRefuse {
			m.begin("destination")
			return m.fail("destination", reason)
		}
		m.begin("cli_config")
		m.report("cli_config", setup.StatusOK, "the CLI configuration names the new server")
		m.lines = append(m.lines, reason)
		return true
	}
	if !m.srv.provision(ctx) {
		m.stoppedAt = "provision"
		return false
	}
	m.begin("decide")
	step, reason = nextMigrationStep(v)
	if step == migratePark || step == migrateDiscardPark {
		reason = m.preParkRefusal(ctx, discardedClaims(step, v))
	}
	if step == migrateRefuse || reason != "" {
		return m.fail("decide", reason)
	}
	m.report("decide", setup.StatusOK, "next: "+string(step))
	if m.dry {
		return m.dryRest(step, v.TargetLive)
	}
	return m.forward(ctx, step, v)
}

// preParkRefusal is the fixed reason a new move cannot park, or "": an app the target could not start again, a Compose app
// whose images it could not reproduce, or a volume in the way on the selected server (volumeRefusal). The app texts are the
// agent's fixed reasons. claims are the volumes the run's discard removes first (discardedClaims).
func (m *migrateRun) preParkRefusal(ctx context.Context, claims map[string]string) string {
	if m.c.Phase != "" && m.c.Phase != "arrived" {
		return "" // a stopping source: the park the re-run completes recorded its apps already
	}
	for _, a := range m.c.Apps {
		if !a.Startable {
			return "app " + a.Name + ": " + a.Reason
		}
	}
	images, err := m.source.images(ctx)
	if err != nil {
		return m.errText(err)
	}
	for _, a := range images.Apps {
		if !a.Reproducible {
			return "app " + a.Name + ": " + a.Reason
		}
	}
	if reason := m.placementRefusal(ctx); reason != "" {
		return reason
	}
	return m.volumeRefusal(ctx, claims)
}

// placementRefusal refuses a new move before park when any app's target release pins placement.server to a server other
// than the name the new server's agent will have, or requires placement.labels the new server's node lacks or
// mismatches (with kedgr.server=<new agent name> added as LabelOwnNode sets it on start). Each mismatched app (for
// placement.server) or app role / connector (for placement.labels) gets one line in m.lines. When the old server's
// agent is too old to report pins (PinsChecked is false), a move is not refused, and a dry run adds a line that they
// could not be checked.
func (m *migrateRun) placementRefusal(ctx context.Context) string {
	if !m.c.PinsChecked {
		if m.dry {
			m.lines = append(m.lines, migratePinsUnchecked)
		}
		return ""
	}
	var hasServers, hasLabels bool
	for _, a := range m.c.Apps {
		if len(a.Servers) > 0 {
			hasServers = true
		}
		for _, r := range a.Labels {
			if len(r.Labels) > 0 {
				hasLabels = true
				break
			}
		}
	}
	if !hasServers && !hasLabels {
		return ""
	}
	target, err := m.srv.serverName(ctx)
	if err != nil {
		return m.errText(err)
	}
	if target == "" {
		return "could not read the new server's name"
	}
	nodeLabels := map[string]string{"kedgr.server": target}
	labelsChecked := false
	if hasLabels {
		probed, err := m.srv.nodeLabels(ctx)
		var unchecked *setup.LabelsUnchecked
		switch {
		case errors.As(err, &unchecked) && m.dry:
			m.lines = append(m.lines, unchecked.Error()+migrateVolumesLater)
		case err != nil:
			return m.errText(err)
		default:
			nodeLabels = make(map[string]string, len(probed)+1)
			maps.Copy(nodeLabels, probed)
			nodeLabels["kedgr.server"] = target
			labelsChecked = true
		}
	}
	facts := manifest.ServerFacts{
		Name:   target,
		Labels: nodeLabels,
	}
	var mismatches []string
	for _, a := range m.c.Apps {
		var wrong []string
		for _, srv := range a.Servers {
			switch manifest.Admit(manifest.OnServer{Server: srv}, facts) {
			case nil:
			case manifest.WrongServer:
				if !manifest.ValidServerName(srv) {
					return migratePlacementMismatch
				}
				wrong = append(wrong, srv)
			default:
				return migratePlacementMismatch
			}
		}
		if len(wrong) > 0 {
			mismatches = append(mismatches, placementMismatchLine(a.Name, wrong, target))
		}
		if !labelsChecked {
			continue
		}
		for _, r := range a.Labels {
			if len(r.Labels) == 0 {
				continue
			}
			want := manifest.OnLabels{
				Labels: manifest.LabelsFromMap(r.Labels),
			}
			switch reason := manifest.Admit(want, facts).(type) {
			case nil:
			case manifest.MissingLabels:
				mismatches = append(mismatches, placementLabelsMismatchLine(a.Name, r.Role, reason))
			default:
				mismatches = append(mismatches, placementLabelsMismatchLine(a.Name, r.Role, nil))
			}
		}
	}
	if len(mismatches) == 0 {
		return ""
	}
	m.lines = append(m.lines, mismatches...)
	return migratePlacementMismatch
}

func placementMismatchLine(app string, servers []string, target string) string {
	noun := "server " + servers[0]
	if len(servers) > 1 {
		noun = "servers " + strings.Join(servers, ", ")
	}
	remedy := "deploy the app without placement.server before the move"
	if app == manifest.ConnectorAppName {
		remedy = "remove ingress.cloudflare.placement.server and run kedgr ingress apply before the move"
	}
	return "app " + app + ": its placement names " + noun + ", but the new server's agent is named " + target + ": " + remedy
}

func placementLabelsMismatchLine(app, role string, missing []manifest.LabelPair) string {
	appOK := manifest.ValidAppName(app)
	roleOK := role == "" || manifest.ValidAppName(role)
	pairs := make([]string, 0, len(missing))
	labelsOK := len(missing) > 0
	for _, p := range missing {
		if !manifest.ValidNodeLabel(p.Key, p.Value) {
			labelsOK = false
			break
		}
		pairs = append(pairs, p.Key+"="+p.Value)
	}
	connector := app == manifest.ConnectorAppName && role == ""
	remedy := "label the new server's node with docker node update --label-add, or deploy the role without placement.labels, before the move"
	if connector {
		remedy = "label the new server's node with docker node update --label-add, or remove ingress.cloudflare.placement.labels and run kedgr ingress apply, before the move"
	} else if role == "" {
		remedy = "label the new server's node with docker node update --label-add, or deploy the app without placement.labels, before the move"
	}
	subject := "an app"
	if appOK {
		subject = "app " + app
		if !connector && role != "" && roleOK {
			subject += " role " + role
		}
	}
	if !labelsOK || (!connector && role != "" && !roleOK) {
		return subject + ": its placement needs labels that the new server's node lacks: " + remedy
	}
	return subject + ": its placement needs labels " + strings.Join(pairs, ", ") + ", which the new server's node lacks: " + remedy
}

// volumeRefusal is the fixed reason a new move cannot park because the selected server holds a volume of a name the move
// would copy that its discard does not remove, or "". Each such volume gets its own line. An answer that leaves the
// volumes unchecked lets a dry run go on with a line that says so, and stops a real run (plan-471 A7, A8).
func (m *migrateRun) volumeRefusal(ctx context.Context, claims map[string]string) string {
	var names []string
	for _, v := range m.c.Volumes {
		if v.Movable {
			names = append(names, v.Name)
		}
	}
	if len(names) == 0 {
		return ""
	}
	held, err := m.srv.heldVolumes(ctx, names)
	var unchecked *setup.VolumesUnchecked
	switch {
	case errors.As(err, &unchecked) && m.dry:
		m.lines = append(m.lines, unchecked.Error()+migrateVolumesLater)
		return ""
	case err != nil:
		return m.errText(err)
	}
	facts := manifest.ServerFacts{Held: held}
	blocked := false
	for _, name := range names {
		want := manifest.CopyVolume{
			Name: name, DiscardAttempt: claims[name],
		}
		if manifest.Admit(want, facts) != nil {
			m.lines = append(m.lines, "volume "+name+migrateForeignVolume)
			blocked = true
		}
	}
	if blocked {
		return migrateVolumeInTheWay
	}
	return ""
}

// downloadMovedState is step 6's download of the parked source's state snapshot, checked against its SHA-256.
func downloadMovedState(ctx context.Context, a handoffAgent) (movedState, error) {
	body, keyID, sha, err := agentclient.DownloadHandoffState(ctx, a.t, maxMovedState)
	if err != nil {
		return movedState{}, err
	}
	return movedState{body: body, sha: sha, keyID: keyID}, nil
}

func sourceDetail(c api.HandoffStatus) string {
	if c.Phase == "" {
		return "no move under way"
	}
	return c.Phase + " (" + c.Side + ")"
}

// keyStep checks that this machine holds the copy of the environment's key that setup saved: the install needs it.
func (m *migrateRun) keyStep() (keyFile string, ok bool) {
	m.begin("key_copy")
	keyFile, ok, err := m.keyCopy(m.c.KeyID)
	if err != nil || !ok {
		return "", m.fail("key_copy", migrateNoKeyCopy)
	}
	m.report("key_copy", setup.StatusOK, "the key copy is on this machine")
	return keyFile, true
}

// probe is step 3a: the selected server's probe steps and ProbeTarget, then GET handoff on its agent when it hosts the
// environment and its service runs.
func (m *migrateRun) probe(ctx context.Context, v *migrationView, keyFile string) bool {
	m.begin("connect")
	var err error
	if m.srv, err = m.server(m.c, keyFile); err != nil {
		return m.fail("connect", m.errText(err))
	}
	selected, held, ok := m.srv.probe(ctx)
	if !ok {
		m.stoppedAt = "destination"
		return false
	}
	if !api.ValidAgentAddr(selected) {
		return m.fail("destination", migrateBadSelected)
	}
	m.selected, m.target, m.hasTarget = selected, m.dial(selected), true
	v.Selected, v.Target = selected, held
	if held.Hosted && held.ServiceActive {
		if live, err := m.target.status(ctx, false); err == nil {
			v.TargetLive = &live
		}
	}
	m.report("destination", setup.StatusOK, "the agent at "+selected)
	return true
}

// forward runs a move from step onward to its end (plan-39 slice 8, steps 4 to 16).
func (m *migrateRun) forward(ctx context.Context, step migrationStep, v migrationView) bool {
	if m.c.Side == "source" {
		m.attempt = m.c.Attempt
	}
	attempt := m.attempt
	order := []migrationStep{migratePark, migrateState, migratePull, migrateVolumes, migrateInventory, migrateActivate, migrateStart,
		migrateComplete, migrateConfig}
	switch step {
	case migrateDiscardPark, migrateDiscardState:
		m.begin("discard")
		if err := m.target.discard(ctx, v.Target.Probe.Handoff.Attempt); err != nil {
			return m.fail("discard", m.errText(err))
		}
		m.report("discard", setup.StatusChanged, "discarded what an earlier attempt imported on the new server")
		step = map[migrationStep]migrationStep{migrateDiscardPark: migratePark, migrateDiscardState: migrateState}[step]
	}
	var receipt []byte
	for _, s := range order[slices.Index(order, step):] {
		var ok bool
		switch s {
		case migratePark:
			ok = m.park(ctx)
			attempt = m.attempt
		case migrateState:
			ok = m.installCopy(ctx, attempt)
		case migratePull:
			ok = m.pull(ctx, attempt)
		case migrateVolumes:
			ok = m.volumes(ctx, attempt)
		case migrateInventory:
			if receipt, ok = m.retire(ctx, attempt); !ok {
				return false // retire restored the source, or said how to go on
			}
		case migrateActivate:
			ok = m.activate(ctx, attempt, receipt)
		case migrateStart:
			ok = m.startTarget(ctx, attempt)
		case migrateComplete:
			ok = m.complete(ctx, attempt)
		case migrateConfig:
			ok = m.switchConfig(ctx)
		}
		if !ok {
			return m.afterFailure(ctx, s, attempt)
		}
	}
	m.lines = append(m.lines, migrateNextSteps)
	m.statefulLine()
	return true
}

// park is step 5: POST handoff/park, then the operation.
func (m *migrateRun) park(ctx context.Context) bool {
	m.begin("park")
	id, err := m.newID()
	if err != nil {
		return m.fail("park", m.errText(err))
	}
	op, err := m.source.park(ctx, m.srcAddr, m.selected, id)
	if err == nil {
		err = m.source.wait(ctx, op)
	}
	if err != nil {
		return m.fail("park", m.errText(err))
	}
	c, err := m.source.status(ctx, false)
	if err != nil || c.Phase != "parked" || c.Side != "source" || c.To != m.selected || c.From != m.srcAddr {
		return m.fail("park", "the old server did not park the environment for this move")
	}
	m.c, m.attempt = c, c.Attempt
	m.report("park", setup.StatusChanged, "stopped the environment on the old server")
	return true
}

// installCopy is steps 6 and 7: download the state snapshot, install it on the selected server, and check that its agent
// holds this move's parked copy.
func (m *migrateRun) installCopy(ctx context.Context, attempt string) bool {
	m.begin("state")
	moved, err := m.download(ctx, m.source)
	if err != nil {
		return m.fail("state", m.errText(err))
	}
	if moved.keyID != m.c.KeyID {
		return m.fail("state", migrateStateKey)
	}
	moved.attempt = attempt
	m.report("state", setup.StatusOK, "downloaded the state of the old server")
	if !m.srv.install(ctx, moved, m.source.t.Token) {
		m.stoppedAt = "install"
		return false
	}
	m.begin("install")
	live, err := m.target.status(ctx, false)
	if err != nil || live.Phase != "parked" || live.Side != "target" || live.Attempt != attempt || live.From != m.c.From || live.To != m.c.To {
		return m.fail("install", migrateTargetWrong)
	}
	m.parkedLeft = true
	return true
}

// pull is step 8.
func (m *migrateRun) pull(ctx context.Context, attempt string) bool {
	m.begin("pull")
	id, err := m.newID()
	if err != nil {
		return m.fail("pull", m.errText(err))
	}
	op, err := m.target.pull(ctx, attempt, id)
	if err == nil {
		err = m.target.wait(ctx, op)
	}
	if err != nil {
		return m.fail("pull", m.errText(err))
	}
	m.report("pull", setup.StatusChanged, "pulled the images on the new server")
	return true
}

// volumes is step 9: each movable volume the target has not imported, from the source's archive into the target's import.
func (m *migrateRun) volumes(ctx context.Context, attempt string) bool {
	m.begin("volumes")
	live, err := m.target.status(ctx, false)
	if err != nil {
		return m.fail("volumes", m.errText(err))
	}
	var todo []string
	for _, vol := range live.Volumes {
		if vol.Movable && vol.Status != "done" {
			todo = append(todo, vol.Name)
		}
	}
	for i, name := range todo {
		m.working(fmt.Sprintf("volumes: copying %s (%d of %d)", name, i+1, len(todo)))
		if err := m.copyVol(ctx, m.source, m.target, name, attempt); err != nil {
			return m.fail("volumes", name+": "+m.errText(err))
		}
	}
	m.report("volumes", setup.StatusChanged, fmt.Sprintf("copied %d volumes", len(todo)))
	return true
}

// retire is steps 10 and 11: the target's inventory, then the source's fence. A retire whose answer is lost is judged from
// the source: moved goes forward on a re-run, parked restores (plan-39 slice 8).
func (m *migrateRun) retire(ctx context.Context, attempt string) ([]byte, bool) {
	m.begin("inventory")
	inventory, err := m.target.inventory(ctx)
	if err != nil {
		m.fail("inventory", m.errText(err))
		m.restore(ctx, attempt)
		return nil, false
	}
	m.report("inventory", setup.StatusOK, "the new server holds every image and volume")
	m.begin("retire")
	receipt, err := m.source.retire(ctx, attempt, inventory)
	if err == nil {
		m.report("retire", setup.StatusChanged, "the old server handed the environment over")
		return receipt, true
	}
	m.fail("retire", m.errText(err))
	c, readErr := m.sourceNow(ctx)
	if readErr == nil && c.Phase == "parked" && c.Side == "source" && c.Attempt == attempt {
		m.restore(ctx, attempt)
		return nil, false
	}
	m.lines = append(m.lines, "stopped at: retire; "+migrateRunAgain)
	return nil, false
}

// activate is step 12, with the receipt retire answered, or the one a moved source holds.
func (m *migrateRun) activate(ctx context.Context, attempt string, receipt []byte) bool {
	m.begin("activate")
	if receipt == nil {
		c, err := m.source.status(ctx, false)
		if err != nil || c.Phase != "moved" || c.Attempt != attempt {
			return m.fail("activate", m.errText(err))
		}
		if receipt, err = decodeReceipt(c.Receipt); err != nil {
			return m.fail("activate", "the old server's receipt cannot be read")
		}
	}
	if err := m.target.activate(ctx, attempt, receipt); err != nil {
		// A lost answer: the target may have taken over already.
		if live, readErr := m.target.status(ctx, false); readErr != nil || live.Phase != "arrived" || live.Attempt != attempt {
			return m.fail("activate", m.errText(err))
		}
	}
	m.report("activate", setup.StatusChanged, "the new server took over the environment")
	return true
}

// decodeReceipt reads the receipt a moved source reports in GET handoff.
func decodeReceipt(s string) ([]byte, error) {
	b, err := base64.StdEncoding.DecodeString(s)
	if err == nil && len(b) == 0 {
		err = errors.New("empty receipt")
	}
	return b, err
}

// startTarget is step 13, unless the target stored its seal already (A8-1).
func (m *migrateRun) startTarget(ctx context.Context, attempt string) bool {
	m.begin("start")
	live, err := m.target.status(ctx, false)
	if err != nil {
		return m.fail("start", m.errText(err))
	}
	if live.Completed {
		m.report("start", setup.StatusOK, "the new server sealed the move already")
		return true
	}
	if m.stateful, err = startApps(ctx, m.target, attempt, m.newID); err != nil {
		return m.fail("start", m.errText(err))
	}
	m.report("start", setup.StatusChanged, "started the apps on the new server")
	return true
}

// complete is step 14: the target's seal, read when it is stored and made otherwise, posted to the source (N39-7, A8-1,
// A8-6).
func (m *migrateRun) complete(ctx context.Context, attempt string) bool {
	m.begin("complete")
	seal, err := m.targetSeal(ctx, attempt)
	if err == nil {
		err = m.source.complete(ctx, attempt, seal)
	}
	if err != nil {
		return m.fail("complete", m.errText(err))
	}
	m.report("complete", setup.StatusChanged, "the old server recorded that the move finished")
	return true
}

// targetSeal is the target's seal of attempt: the stored one, or a new one once every app is done and running. A target
// that is not ready, or refuses the seal, gets one more pass of the start loop first. Before sealing, the stateful list is
// the one the target recorded.
func (m *migrateRun) targetSeal(ctx context.Context, attempt string) ([]byte, error) {
	for pass := 0; ; pass++ {
		live, err := m.target.status(ctx, true)
		if err != nil {
			return nil, err
		}
		if live.Completed {
			return m.target.completion(ctx)
		}
		// The unsealed target records which stateful apps its starts restarted; that list replaces any earlier one, so a
		// retry that comes straight here keeps it and a second pass does not repeat it (review S8-F4).
		m.stateful = restartedStateful(live, "", "")
		ready := true
		for _, a := range live.Apps {
			ready = ready && a.Done && a.Running
		}
		if ready {
			seal, err := m.target.seal(ctx, attempt)
			if err == nil || !refusedWith(err, http.StatusConflict) || pass > 0 {
				return seal, err
			}
		} else if pass > 0 {
			return nil, errors.New("an app on the new server is not running")
		}
		// The next pass reads the list the target recorded for these starts.
		if _, err := startApps(ctx, m.target, attempt, m.newID); err != nil {
			return nil, err
		}
	}
}

// switchConfig is step 15.
func (m *migrateRun) switchConfig(ctx context.Context) bool {
	m.begin("cli_config")
	status, detail, warning, err := m.config(ctx, m.selected, false)
	if err != nil {
		return m.fail("cli_config", m.errText(err))
	}
	m.report("cli_config", status, detail)
	if warning != "" {
		m.lines = append(m.lines, warning)
	}
	return true
}

// afterFailure is the automatic restore range: before the fence the source's move of attempt is restored; after it the
// move only goes forward on a re-run. Where retire failed, retire decided already.
func (m *migrateRun) afterFailure(ctx context.Context, step migrationStep, attempt string) bool {
	switch step {
	case migratePark, migrateState, migratePull, migrateVolumes:
		m.restore(ctx, attempt)
	default:
		m.lines = append(m.lines, "stopped at: "+m.stoppedAt+"; "+migrateRunAgain)
	}
	return false
}

// migrateRecoveryBudget bounds the restore after a failure before the fence: the source's apps start again within it, or
// the run stops and --abort finishes the restore.
const migrateRecoveryBudget = 10 * time.Minute

// recoveryContext is the restore's context: ctx's values without its cancellation, so an interrupt that stopped the move
// still lets the source start again, and a deadline of its own (review S8-F1).
func recoveryContext(ctx context.Context) (context.Context, context.CancelFunc) {
	return context.WithTimeout(context.WithoutCancel(ctx), migrateRecoveryBudget)
}

// sourceNow reads the source's row on a context of its own, so a retire whose answer an interrupt cut is still judged
// (review S8-F1).
func (m *migrateRun) sourceNow(ctx context.Context) (api.HandoffStatus, error) {
	ctx, cancel := recoveryContext(ctx)
	defer cancel()
	return m.source.status(ctx, false)
}

// restore runs the abort sequence after a failure before the fence, from what the source says now, on a context of its
// own whatever ctx is (review S8-F1). It resumes only this run's move of attempt. With attempt empty, when the park this
// run asked for did not answer, it resumes the move the source holds only when that move goes from this run's source to
// its target; another is left as it is (review S8-F1, third round). While a park still runs on the source, it waits within
// the budget for the park to end: the park holds the deploy lock, and the source refuses resume until it is free (review
// S8-F12).
func (m *migrateRun) restore(ctx context.Context, attempt string) {
	ctx, cancel := recoveryContext(ctx)
	defer cancel()
	m.recoverSource(ctx, attempt)
}

// pauseFor waits operationPoll, or what m.pause waits, unless ctx ends first.
func (m *migrateRun) pauseFor(ctx context.Context) error {
	if m.pause != nil {
		return m.pause(ctx)
	}
	select {
	case <-ctx.Done():
		return context.Cause(ctx)
	case <-time.After(operationPoll):
		return nil
	}
}

// resumeAndRestore gives up a stopping or parked move on the source and starts its apps again, then discards what the
// target imported, best effort. It returns the step that failed, or "".
func (m *migrateRun) resumeAndRestore(ctx context.Context) (failed string) {
	if !m.resumeSource(ctx) {
		return "resume"
	}
	return m.restoreSource(ctx)
}

// restoreFailedLine says what is known of the source after failed, a step resumeAndRestore or restoreSource returned: a
// resume request that failed may not have reached it.
func restoreFailedLine(failed string) string {
	if failed == "resume" {
		return "stopped at: resume; " + migrateResumeFailed
	}
	return "stopped at: restore; " + migrateRestoreFailed
}

// resumeSource gives up the stopping or parked move in m.c on the source.
func (m *migrateRun) resumeSource(ctx context.Context) bool {
	m.begin("resume")
	if err := m.source.resume(ctx, m.c.Attempt); err != nil {
		m.report("resume", setup.StatusFailed, m.errText(err))
		return false
	}
	m.report("resume", setup.StatusChanged, "gave up the move on the old server")
	return true
}

// restoreSource is the work after the source restores the move in m.c: it starts the apps again, then discards what the
// target imported. The caller's step decided whether a resume came first (review BC-F5). It returns "restore" when it
// failed, or "".
func (m *migrateRun) restoreSource(ctx context.Context) (failed string) {
	m.begin("restore")
	attempt := m.c.Attempt
	stateful, err := startApps(ctx, m.source, attempt, m.newID)
	if err != nil {
		m.report("restore", setup.StatusFailed, m.errText(err))
		return "restore"
	}
	m.stateful = stateful
	m.report("restore", setup.StatusChanged, "started the apps on the old server again")
	m.discardTarget(ctx, attempt)
	return ""
}

// discardTarget removes, best effort, what the target imported for attempt.
func (m *migrateRun) discardTarget(ctx context.Context, attempt string) {
	if !m.hasTarget {
		return
	}
	live, err := m.target.status(ctx, false)
	if err != nil || live.Phase != "parked" || live.Side != "target" || live.Attempt != attempt {
		return
	}
	m.parkedLeft = true
	m.begin("discard")
	if err := m.target.discard(ctx, attempt); err != nil {
		m.report("discard", setup.StatusFailed, m.errText(err))
		return
	}
	m.report("discard", setup.StatusChanged, "discarded what the move imported on the new server")
}

// runAbort is kedgr migrate --abort, which the configured agent's row decides alone (the abort table). The selected server
// is reached only to discard, best effort, a copy it holds of a move from the configured agent. move and parsed are that
// agent's answer as parseSourceMove read it: the discard is tied to the move it names (R472-F2, R472-F6).
func (m *migrateRun) runAbort(ctx context.Context, step migrationStep, move sourceMove, parsed bool) bool {
	switch step {
	case migrateAbortDiscard:
		m.begin("restore")
		m.report("restore", setup.StatusOK, "no move to abort")
		m.abortDiscardFor(ctx, move, parsed)
		return true
	case migrateResume, migrateRestore:
		var failed string
		if step == migrateResume {
			failed = m.resumeAndRestore(ctx)
		} else {
			failed = m.restoreSource(ctx)
		}
		if failed != "" {
			m.stoppedAt = failed
			m.lines = append(m.lines, restoreFailedLine(failed))
			return false
		}
		m.abortDiscardFor(ctx, move, parsed)
		m.statefulLine()
		return true
	}
	m.begin("source")
	return m.fail("source", "no move to abort")
}

// abortDiscardFor discards, best effort, the selected server's copy of the move the configured agent's answer names, and
// says the copy stays once it found one. An answer parseSourceMove refused names no move, so nothing is discarded.
func (m *migrateRun) abortDiscardFor(ctx context.Context, move sourceMove, parsed bool) {
	if !parsed {
		m.begin("discard")
		m.report("discard", setup.StatusSkipped, migrateAbortMoveUnconfirmed)
		return
	}
	m.abortDiscard(ctx, move)
	m.parkedLeftLine()
}

// abortDiscard discards, best effort, the selected server's parked copy of a move from the configured agent: of the
// attempt the agent's row names, or of any attempt when it holds no row. A failure is reported and does not fail the abort.
func (m *migrateRun) abortDiscard(ctx context.Context, move sourceMove) {
	m.begin("discard")
	keyFile, _, _ := m.keyCopy(m.c.KeyID) //nolint:errcheck // Without a key copy the probe runs without it; it only reads.
	srv, err := m.server(m.c, keyFile)
	if err != nil {
		m.report("discard", setup.StatusSkipped, "the selected server could not be reached: "+m.errText(err))
		return
	}
	m.srv = srv
	selected, held, ok := srv.probe(ctx)
	// The probe takes over the progress line for its own steps and the destination read.
	m.begin("discard")
	h := held.Probe.Handoff
	switch {
	case !ok:
		m.report("discard", setup.StatusSkipped, "the selected server could not be read")
		return
	case !held.Hosted || !held.ServiceActive || !held.Probe.HasRow || h.Side != state.HandoffTarget || h.Phase != state.HandoffParked ||
		m.srcAddr == "" || !api.ValidAgentAddr(selected):
		m.report("discard", setup.StatusOK, "the selected server holds no copy of this move")
		return
	}
	// The SSH probe does not say where the copy came from: only the selected server's agent does.
	a := m.dial(selected)
	live, err := a.status(ctx, false)
	switch {
	case err != nil:
		m.report("discard", setup.StatusSkipped, "the copy on the selected server could not be read: "+m.errText(err))
		return
	case live.Side != "target" || live.Phase != "parked" || live.From != m.srcAddr || live.Attempt != h.Attempt ||
		move.row && live.Attempt != move.attempt:
		m.report("discard", setup.StatusOK, "the selected server holds no copy of this move")
		return
	}
	m.parkedLeft = true
	if err := a.discard(ctx, live.Attempt); err != nil {
		m.report("discard", setup.StatusSkipped, "the copy on the selected server was not discarded: "+m.errText(err))
		return
	}
	m.report("discard", setup.StatusChanged, "discarded what the move imported on the selected server")
}

// finishHere is row 0: the configured agent holds an arrival whose seal is not stored. It is finished on that agent alone,
// and the old server, which the CLI never dials, is not told (A8-16, A8-20, A8-23).
func (m *migrateRun) finishHere(ctx context.Context) bool {
	if m.dry {
		m.report("start", setup.StatusWouldChange, "would start the apps on this server")
		m.report("seal", setup.StatusWouldChange, "would seal the move on this server")
		if m.selector != "" {
			m.lines = append(m.lines, m.selector+" was not used: "+migrateRowZeroPreview)
		}
		return true
	}
	m.begin("start")
	stateful, err := startApps(ctx, m.source, m.c.Attempt, m.newID)
	if err != nil {
		return m.fail("start", m.errText(err))
	}
	m.stateful = stateful
	m.report("start", setup.StatusChanged, "started the apps on this server")
	m.begin("seal")
	if _, err := m.source.seal(ctx, m.c.Attempt); err != nil {
		return m.fail("seal", m.errText(err))
	}
	m.report("seal", setup.StatusChanged, "sealed the move on this server")
	m.lines = append(m.lines, migrateRowZeroLine)
	if m.selector != "" {
		m.lines = append(m.lines, m.selector+" was not used: "+migrateRowZeroAgain)
	}
	m.statefulLine()
	return true
}

// dryRest reports, without a request that changes anything, the steps a real run would take from step, and the volume
// section of the move. live is the selected agent's GET handoff, nil when it was not read.
func (m *migrateRun) dryRest(step migrationStep, live *api.HandoffStatus) bool {
	m.volumeReport = m.dryVolumeReport(step, live)
	// The steps of a move as the output names them: the migrationStep values, and the two steps that only follow another.
	const install, retire migrationStep = "install", "retire"
	order := []migrationStep{migrateAbortDiscard, migratePark, migrateState, install, migratePull, migrateVolumes, migrateInventory, retire,
		migrateActivate, migrateStart, migrateComplete, migrateConfig}
	first := step
	if step == migrateDiscardPark || step == migrateDiscardState {
		first = migrateAbortDiscard
	}
	for _, s := range order[slices.Index(order, first):] {
		if s == migratePark && step == migrateDiscardState {
			continue
		}
		detail := "would run"
		if s == migrateVolumes && m.volumeReport != nil {
			detail = "no volume to copy"
			if len(m.volumeReport.Copy) > 0 {
				detail = "would copy " + strings.Join(m.volumeReport.Copy, ", ")
			}
		}
		m.report(string(s), setup.StatusWouldChange, detail)
	}
	return true
}

// dryVolumeReport is the dry run's volume section, from the move's phase (A9-1, review S8-F3). The volumes that stay come
// from the source's inventory, with the reason it gives. Before the retire fence the volumes already copied are those the
// selected server's copy of this attempt reports done; a copy the run would discard first holds none, and the rest of the
// movable ones the run would copy. Once the source has moved, the fence proves every movable volume copied: a sealed
// target lists its live volumes without import statuses. With only the CLI configuration left there is no section.
func (m *migrateRun) dryVolumeReport(step migrationStep, live *api.HandoffStatus) *migrateVolumeReport {
	if step == migrateConfig {
		return nil
	}
	r := &migrateVolumeReport{Copy: []string{}, Copied: []string{}, Stay: []migrateVolumeStay{}}
	moved := m.c.Side == "source" && m.c.Phase == "moved"
	done := map[string]bool{}
	discards := step == migrateDiscardPark || step == migrateDiscardState
	if live != nil && !discards && live.Side == "target" && m.c.Attempt != "" && live.Attempt == m.c.Attempt {
		for _, v := range live.Volumes {
			done[v.Name] = v.Movable && v.Status == "done"
		}
	}
	for _, v := range m.c.Volumes {
		switch {
		case !v.Movable:
			r.Stay = append(r.Stay, migrateVolumeStay{Name: v.Name, Reason: v.Reason})
		case moved || done[v.Name]:
			r.Copied = append(r.Copied, v.Name)
		default:
			r.Copy = append(r.Copy, v.Name)
		}
	}
	return r
}

// statefulLine adds fixed drift guidance when a handoff start restarted a stateful Compose app (R5-3, #587).
func (m *migrateRun) statefulLine() {
	if len(m.stateful) > 0 {
		m.lines = append(m.lines, migrateStatefulLine)
	}
}
