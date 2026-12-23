package agent

import (
	"cmp"
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"log/slog"
	"path/filepath"
	"reflect"
	"slices"
	"sync"
	"time"

	"kedgr/internal/engine"
	"kedgr/internal/logctx"
	"kedgr/internal/manifest"
	"kedgr/internal/scope"
	"kedgr/internal/trivy"
	"kedgr/internal/trivyscan"
)

const (
	trivyCollectInterval     = time.Minute
	trivyRemoteBudget        = 5 * time.Second
	trivyCollectionBudget    = 30 * time.Second
	trivyMaxConcurrentRemote = 4
	trivyStoreTimeout        = 5 * time.Second
)

type trivyCollector struct {
	host *Host
	cfg  trivy.Config

	localInitMu         sync.Mutex
	mu                  sync.RWMutex
	local               *trivyscan.Worker
	localUnavailable    bool
	workerCtx           context.Context
	workerDone          chan struct{}
	current             trivy.Checkpoint
	hasCurrent          bool
	storageFail         bool
	initialScheduleRead bool
	requireAfter        time.Time
	wake                chan struct{}

	collectEvery time.Duration
	remoteBudget time.Duration
	totalBudget  time.Duration
	maxConc      int
	putCheck     func(context.Context, []byte) error
	onCollect    func()
}

func trivyValidationNow(now time.Time) time.Time {
	return now.Add(trivy.ClockSkew)
}

func trivyDataDir(clusterStateDir string) string {
	cleaned := filepath.Clean(clusterStateDir)
	parent := filepath.Dir(cleaned)
	if filepath.Base(cleaned) == "state" && filepath.Base(parent) == "cluster" {
		return filepath.Join(filepath.Dir(parent), "trivy")
	}
	return filepath.Join(parent, "trivy")
}

func cloneTrivyConfig(cfg *trivy.Config) *trivy.Config {
	if cfg == nil {
		return nil
	}
	cp := *cfg
	return &cp
}

func (h *Host) trivySnapshot() trivy.Checkpoint {
	if h == nil || h.trivyCol == nil {
		return trivy.Checkpoint{}
	}
	return h.trivyCol.snapshot()
}

func emptyTrivyCheckpoint() trivy.Checkpoint {
	return trivy.Checkpoint{Version: 1, Contributions: []trivy.Contribution{}, Assessments: []trivy.Assessment{}, Coverage: []trivy.Coverage{}}
}

func (h *Host) clearDisabledTrivyCheckpoint(ctx context.Context) {
	if h == nil || h.cluster == nil || h.cluster.store == nil {
		return
	}
	for range 2 {
		if ctx.Err() != nil {
			return
		}
		dctx, cancel := context.WithTimeout(ctx, trivyStoreTimeout)
		var err error
		if h.trivyDeleteCheck != nil {
			err = h.trivyDeleteCheck(dctx)
		}
		if err == nil {
			err = h.cluster.store.DeleteTrivyCheckpoint(dctx)
		}
		cancel()
		if err == nil {
			return
		}
	}
	if ctx.Err() != nil {
		return
	}
	encoded, err := json.Marshal(emptyTrivyCheckpoint())
	if err == nil {
		_, err = trivy.DecodeCheckpoint(encoded, trivyValidationNow(trivy.Now()))
	}
	if err == nil {
		wctx, cancel := context.WithTimeout(ctx, trivyStoreTimeout)
		err = h.cluster.store.PutTrivyCheckpoint(wctx, encoded)
		cancel()
	}
	if err != nil && h.log != nil {
		h.log.WarnContext(ctx, "cannot clear trivy checkpoint")
	}
}

func (h *Host) initTrivy(ctx context.Context) {
	if h == nil || h.trivyCfg == nil || h.trivyCol != nil {
		return
	}
	col := &trivyCollector{
		host:         h,
		cfg:          *h.trivyCfg,
		wake:         make(chan struct{}, 1),
		collectEvery: trivyCollectInterval,
		remoteBudget: trivyRemoteBudget,
		totalBudget:  trivyCollectionBudget,
		maxConc:      trivyMaxConcurrentRemote,
		onCollect:    h.trivyOnCollect,
	}

	now := trivy.Now().UTC()
	if h.cluster != nil && h.cluster.store != nil {
		lctx, cancelLoad := context.WithTimeout(ctx, trivyStoreTimeout)
		data, err := h.cluster.store.TrivyCheckpoint(lctx)
		cancelLoad()
		switch {
		case err == nil:
			cp, decErr := trivy.DecodeCheckpoint(data, trivyValidationNow(now))
			if decErr == nil {
				if len(cp.Coverage) == 0 && len(cp.Contributions) == 0 && len(cp.Assessments) == 0 {
					col.requireAfter = now
				} else {
					col.current = cloneCheckpoint(cp)
					col.hasCurrent = true
					col.initialScheduleRead = true
				}
			} else {
				col.storageFail = true
				col.requireAfter = now
				col.logWarn(ctx, "trivy checkpoint unreadable: unavailable storage")
			}
		case errors.Is(err, sql.ErrNoRows):
			col.requireAfter = now
		default:
			col.storageFail = true
			col.requireAfter = now
			col.logWarn(ctx, "trivy checkpoint storage unavailable")
		}
	} else {
		col.requireAfter = now
	}

	col.ensureLocalWorker(ctx)
	h.trivyCol = col
}

func (c *trivyCollector) localWorker() *trivyscan.Worker {
	c.mu.RLock()
	defer c.mu.RUnlock()
	return c.local
}

func (c *trivyCollector) agentServerName() string {
	if c.host == nil || c.host.cluster == nil || c.host.cluster.shared.Engine == nil {
		return ""
	}
	hs := c.host.cluster.shared.Engine.Hosts()
	if hs == nil {
		return ""
	}
	return hs.AgentServer()
}

func (c *trivyCollector) ensureLocalWorker(ctx context.Context) *trivyscan.Worker {
	if w := c.localWorker(); w != nil {
		return w
	}
	c.localInitMu.Lock()
	defer c.localInitMu.Unlock()
	if w := c.localWorker(); w != nil {
		return w
	}
	if ctx.Err() != nil || c.host == nil || c.host.cluster == nil || c.host.cluster.shared.Engine == nil {
		return nil
	}
	hs := c.host.cluster.shared.Engine.Hosts()
	localDocker, hostErr := agentHost(c.host.cluster.shared.Engine)
	if hs == nil || hostErr != nil {
		return nil
	}
	agentServer := hs.AgentServer()
	if !manifest.ValidServerName(agentServer) {
		return nil
	}
	idCtx, cancelID := context.WithTimeout(ctx, trivyStoreTimeout)
	agentNodeID, idErr := hs.NodeIDOf(idCtx, agentServer)
	cancelID()
	if idErr != nil || agentNodeID == "" {
		return nil
	}
	loc := c.host.trivyLocation
	if loc == nil {
		loc = time.Local
	}
	scanner := c.host.trivyScanner
	if scanner == nil {
		scanner = trivy.Runner{Socket: c.host.dockerSocket, Dir: c.host.trivyDir}
	}
	worker := &trivyscan.Worker{
		Config:   c.cfg,
		Server:   agentServer,
		NodeID:   agentNodeID,
		Location: loc,
		Inventory: trivyscan.Inventory{
			Docker: localDocker,
			Ownership: func(ctx context.Context) (trivy.Ownership, error) {
				read := c.host.trivyOwnership(ctx)
				entry, ok := read.Servers[agentNodeID]
				if !ok || entry.Err != nil {
					return trivy.Ownership{}, errServerOwnershipUnavailable
				}
				return entry.Ownership, nil
			},
		},
		Scanner:    scanner,
		Dir:        c.host.trivyDir,
		OnComplete: c.notifyLocalComplete,
	}
	if err := worker.Load(trivy.Now().UTC()); err != nil {
		c.logWarn(ctx, "trivy worker initialization failed")
		return nil
	}
	var (
		runCtx context.Context
		done   chan struct{}
	)
	c.mu.Lock()
	c.local = worker
	c.localUnavailable = false
	if c.workerCtx != nil && c.workerCtx.Err() == nil && c.workerDone == nil {
		runCtx = c.workerCtx
		done = make(chan struct{})
		c.workerDone = done
		c.host.trivyWorkerDone = done
	}
	c.mu.Unlock()
	if done != nil {
		go func() {
			defer close(done)
			worker.Run(runCtx)
		}()
	}
	return worker
}

func (c *trivyCollector) startLocal(ctx context.Context) {
	c.localInitMu.Lock()
	defer c.localInitMu.Unlock()
	var (
		worker *trivyscan.Worker
		done   chan struct{}
	)
	c.mu.Lock()
	c.workerCtx = ctx
	if c.local != nil && c.workerDone == nil && ctx.Err() == nil {
		worker = c.local
		done = make(chan struct{})
		c.workerDone = done
		c.host.trivyWorkerDone = done
	}
	c.mu.Unlock()
	if done != nil {
		go func() {
			defer close(done)
			worker.Run(ctx)
		}()
	}
}

func (h *Host) startTrivy(ctx context.Context) {
	if h == nil || h.trivyCfg == nil {
		return
	}
	if h.trivyCollectorDone != nil {
		return
	}
	h.initTrivy(ctx)
	if h.trivyCol == nil {
		return
	}
	trivyCtx, cancel := context.WithCancel(logctx.With(ctx, h.log))
	h.trivyCancel = cancel
	h.trivyCol.startLocal(trivyCtx)
	h.trivyCollectorDone = make(chan struct{})
	go func() {
		defer close(h.trivyCollectorDone)
		h.trivyCol.run(trivyCtx)
	}()
}

func (h *Host) stopTrivy() {
	if h == nil {
		return
	}
	if h.trivyCancel != nil {
		h.trivyCancel()
	}
	awaitWorker(h.trivyCollectorDone)
	workerDone := h.trivyWorkerDone
	if h.trivyCol != nil {
		h.trivyCol.mu.RLock()
		if h.trivyCol.workerDone != nil {
			workerDone = h.trivyCol.workerDone
		}
		h.trivyCol.mu.RUnlock()
	}
	awaitWorker(workerDone)
	if h.trivyCol != nil {
		h.trivyCol.mu.Lock()
		h.trivyCol.workerCtx = nil
		h.trivyCol.workerDone = nil
		h.trivyCol.mu.Unlock()
	}
	h.trivyCancel, h.trivyCollectorDone, h.trivyWorkerDone = nil, nil, nil
}

func (c *trivyCollector) notifyLocalComplete() {
	select {
	case c.wake <- struct{}{}:
	default:
	}
}

func (c *trivyCollector) run(ctx context.Context) {
	every := c.collectEvery
	if every <= 0 {
		every = trivyCollectInterval
	}
	c.collect(ctx)
	for {
		if ctx.Err() != nil {
			return
		}
		if !c.waitNext(ctx, trivy.Now().Add(every)) {
			return
		}
		c.collect(ctx)
	}
}

func (c *trivyCollector) waitNext(ctx context.Context, until time.Time) bool {
	waitCtx, cancel := context.WithCancel(ctx)
	timerDone := make(chan error, 1)
	go func() {
		timerDone <- trivy.WaitUntil(waitCtx, until)
	}()
	select {
	case <-ctx.Done():
		cancel()
		<-timerDone
		return false
	case <-c.wake:
		cancel()
		<-timerDone
		return ctx.Err() == nil
	case err := <-timerDone:
		cancel()
		return err == nil && ctx.Err() == nil
	}
}

func (c *trivyCollector) snapshot() trivy.Checkpoint {
	c.mu.RLock()
	defer c.mu.RUnlock()
	return c.effectiveSnapshotLocked()
}

func (c *trivyCollector) effectiveSnapshotLocked() trivy.Checkpoint {
	cp := cloneCheckpoint(c.current)
	if !c.hasCurrent {
		cp = trivy.Checkpoint{
			Version:       1,
			Contributions: []trivy.Contribution{},
			Assessments:   []trivy.Assessment{},
			Coverage:      []trivy.Coverage{},
		}
	}
	if c.initialScheduleRead {
		withheld := false
		for i := range cp.Coverage {
			cov := &cp.Coverage[i]
			if cov.Status != trivy.Failed && cov.RequireAfter.IsZero() && !cov.Next.IsZero() && trivy.Now().After(cov.Next.Add(trivy.RunBudget)) {
				cov.Status, cov.Next = trivy.Pending, time.Time{}
				withheld = true
			}
		}
		if withheld {
			for i := range cp.Assessments {
				cp.Assessments[i].Complete = false
			}
		}
	}
	localNodeID, localServer := c.localIdentityLocked()
	if localServer == "" {
		localServer = c.agentServerName()
	}
	if c.local == nil && c.localUnavailable && manifest.ValidServerName(localServer) {
		hasLocal := false
		for _, cov := range cp.Coverage {
			if cov.Server == localServer {
				hasLocal = true
				break
			}
		}
		if !hasLocal {
			cp.Coverage = append(cp.Coverage, trivy.Coverage{
				Server:       localServer,
				Status:       trivy.Failed,
				Reason:       trivyscan.ReasonInventory,
				RequireAfter: c.requireAfter,
			})
		}
	}
	if c.storageFail && manifest.ValidServerName(localServer) {
		updated := false
		for i := range cp.Coverage {
			if (localNodeID != "" && cp.Coverage[i].NodeID == localNodeID) || (localNodeID == "" && cp.Coverage[i].Server == localServer) {
				cp.Coverage[i].Status = trivy.Failed
				cp.Coverage[i].Reason = trivyscan.ReasonUnavailableStorage
				updated = true
				break
			}
		}
		if !updated {
			cp.Coverage = append(cp.Coverage, trivy.Coverage{
				Server:       localServer,
				NodeID:       localNodeID,
				Status:       trivy.Failed,
				Reason:       trivyscan.ReasonUnavailableStorage,
				RequireAfter: c.requireAfter,
			})
		}
	}
	return cp
}

func (c *trivyCollector) localIdentityLocked() (string, string) {
	if c.local != nil {
		return c.local.NodeID, c.local.Server
	}
	return "", ""
}

func (c *trivyCollector) collect(ctx context.Context) {
	defer func() {
		if c.onCollect != nil {
			c.onCollect()
		}
	}()
	if ctx.Err() != nil || c.host == nil || c.host.cluster == nil || c.host.cluster.shared.Engine == nil {
		return
	}
	defer func() {
		c.mu.Lock()
		if !c.initialScheduleRead {
			c.mu.Unlock()
			return
		}
		old := c.effectiveSnapshotLocked()
		c.initialScheduleRead = false
		next := c.effectiveSnapshotLocked()
		c.mu.Unlock()
		c.kickChanged(old, next)
	}()
	totalBudget := c.totalBudget
	if totalBudget <= 0 {
		totalBudget = trivyCollectionBudget
	}
	remoteBudget := c.remoteBudget
	if remoteBudget <= 0 {
		remoteBudget = trivyRemoteBudget
	}
	maxConc := c.maxConc
	if maxConc <= 0 {
		maxConc = trivyMaxConcurrentRemote
	}

	colCtx, cancelCol := context.WithTimeout(ctx, totalBudget)
	defer cancelCol()

	localWorker := c.ensureLocalWorker(colCtx)
	if ctx.Err() != nil {
		return
	}

	before := c.host.trivyOwnership(colCtx)
	if ctx.Err() != nil {
		return
	}

	c.mu.RLock()
	prev := cloneCheckpoint(c.current)
	hasPrev := c.hasCurrent
	reqAfter := c.requireAfter
	c.mu.RUnlock()

	prevServerNames := make(map[string]string, len(prev.Coverage)+len(prev.Contributions))
	for _, contrib := range prev.Contributions {
		if manifest.ValidServerName(contrib.Server) {
			prevServerNames[contrib.NodeID] = contrib.Server
		}
	}
	for _, cov := range prev.Coverage {
		if manifest.ValidServerName(cov.Server) {
			prevServerNames[cov.NodeID] = cov.Server
		}
	}

	eng := c.host.cluster.shared.Engine
	hs := eng.Hosts()
	var localNodeID, localServer string
	if localWorker != nil {
		localNodeID, localServer = localWorker.NodeID, localWorker.Server
	}
	if localServer == "" && hs != nil {
		localServer = hs.AgentServer()
	}
	registeredSet := map[string]bool{}
	if hs != nil {
		for _, id := range hs.RegisteredNodeIDs() {
			registeredSet[id] = true
		}
	}
	if localNodeID == "" && localServer != "" {
		for id, entry := range before.Servers {
			if entry.Ownership.Server == localServer {
				localNodeID = id
				break
			}
		}
	}
	if localNodeID == "" && localServer != "" {
		for id, name := range prevServerNames {
			if name == localServer && !registeredSet[id] {
				localNodeID = id
				break
			}
		}
	}

	expectedSet := map[string]bool{}
	if localNodeID != "" {
		expectedSet[localNodeID] = true
	}
	for id := range before.Servers {
		expectedSet[id] = true
	}
	for id := range registeredSet {
		expectedSet[id] = true
	}
	expectedIDs := make([]string, 0, len(expectedSet))
	for id := range expectedSet {
		expectedIDs = append(expectedIDs, id)
	}
	slices.Sort(expectedIDs)

	serverNameFor := func(nodeID string, entry serverOwnership) string {
		if manifest.ValidServerName(entry.Ownership.Server) {
			return entry.Ownership.Server
		}
		if nodeID == localNodeID && manifest.ValidServerName(localServer) {
			return localServer
		}
		if prevName, ok := prevServerNames[nodeID]; ok {
			return prevName
		}
		if manifest.ValidServerName(nodeID) {
			return nodeID
		}
		return ""
	}

	obsByNode := make(map[string]trivy.Observation, len(expectedIDs))
	type remoteTask struct {
		nodeID    string
		server    string
		ownership trivy.Ownership
	}
	var remotes []remoteTask

	for _, nodeID := range expectedIDs {
		entry, hasEntry := before.Servers[nodeID]
		srvName := serverNameFor(nodeID, entry)
		if srvName == "" {
			continue
		}
		if (localNodeID != "" && nodeID == localNodeID) || (localServer != "" && srvName == localServer) {
			obsByNode[nodeID] = c.collectLocal(colCtx, localWorker, srvName, nodeID, entry, hasEntry)
			continue
		}
		if !hasEntry || entry.Err != nil {
			obsByNode[nodeID] = trivy.Observation{
				Server: srvName,
				NodeID: nodeID,
				Reason: trivyscan.ReasonOwnershipUnavailable,
			}
			continue
		}
		remotes = append(remotes, remoteTask{
			nodeID:    nodeID,
			server:    srvName,
			ownership: entry.Ownership,
		})
	}

	if len(remotes) > 0 && hs != nil {
		var remoteMu sync.Mutex
		sem := make(chan struct{}, maxConc)
		var wg sync.WaitGroup
		for _, task := range remotes {
			wg.Add(1)
			go func(t remoteTask) {
				defer wg.Done()
				select {
				case sem <- struct{}{}:
					defer func() { <-sem }()
				case <-colCtx.Done():
					reason := "timeout"
					if ctx.Err() != nil {
						reason = "disconnected"
					}
					remoteMu.Lock()
					obsByNode[t.nodeID] = trivy.Observation{
						Server: t.server,
						NodeID: t.nodeID,
						Reason: reason,
					}
					remoteMu.Unlock()
					return
				}
				if colCtx.Err() != nil {
					reason := "timeout"
					if ctx.Err() != nil {
						reason = "disconnected"
					}
					remoteMu.Lock()
					obsByNode[t.nodeID] = trivy.Observation{
						Server: t.server,
						NodeID: t.nodeID,
						Reason: reason,
					}
					remoteMu.Unlock()
					return
				}
				reqCtx, cancelReq := context.WithTimeout(colCtx, remoteBudget)
				rep, inv, err := hs.TrivyReport(reqCtx, t.nodeID, t.ownership)
				cancelReq()

				var obs trivy.Observation
				if err != nil {
					obs = trivy.Observation{
						Server:              t.server,
						NodeID:              t.nodeID,
						Reason:              trivyRemoteReason(reqCtx, err),
						AwaitingFirstReport: awaitingFirstTrivyReport(prev, t.nodeID, err),
					}
				} else {
					repCopy, invCopy := rep, inv
					obs = trivy.Observation{
						Server:    t.server,
						NodeID:    t.nodeID,
						Report:    &repCopy,
						Inventory: &invCopy,
					}
				}
				remoteMu.Lock()
				obsByNode[t.nodeID] = obs
				remoteMu.Unlock()
			}(task)
		}
		wg.Wait()
	}

	if ctx.Err() != nil {
		return
	}

	after := c.host.trivyOwnership(colCtx)
	if ctx.Err() != nil {
		return
	}
	complete := before.Complete && after.Complete
	for nodeID := range after.Servers {
		if _, observed := obsByNode[nodeID]; !observed {
			complete = false
		}
	}

	observations := make([]trivy.Observation, 0, len(obsByNode))
	for _, nodeID := range expectedIDs {
		if obs, ok := obsByNode[nodeID]; ok {
			observations = append(observations, obs)
		}
	}

	owners := mergeOwners(after.Servers)
	gaps := append(slices.Clone(before.Gaps), after.Gaps...)
	gaps = append(gaps, changedTrivyOwnership(before, after)...)
	gaps = append(gaps, trivyTaskGaps(colCtx, eng.Cluster(), owners, after.Servers)...)
	retirement := c.retirementEvidence(colCtx, prev, owners, after)
	prevForMerge := prev
	if !hasPrev {
		prevForMerge = trivy.Checkpoint{}
	}
	if !reqAfter.IsZero() {
		prevForMerge = seedRequireAfter(prevForMerge, observations, reqAfter)
	}

	now := trivy.Now().UTC()
	validNow := trivyValidationNow(now)
	next, err := trivy.Merge(prevForMerge, trivy.Evidence{
		Retirement:        retirement,
		Servers:           observations,
		Owners:            owners,
		DepartedOwners:    slices.DeleteFunc(mergeOwners(before.Servers), func(o trivy.Owner) bool { return slices.Contains(owners, o) }),
		Gaps:              gaps,
		OwnershipComplete: complete && colCtx.Err() == nil,
	}, now)
	if err != nil {
		c.logWarn(ctx, "trivy merge failed")
		return
	}
	encoded, err := json.Marshal(next)
	if err != nil || len(encoded) > trivy.MaxCheckpointBytes {
		c.logWarn(ctx, "trivy checkpoint invalid")
		return
	}
	if _, err := trivy.DecodeCheckpoint(encoded, validNow); err != nil {
		c.logWarn(ctx, "trivy checkpoint invalid")
		return
	}
	if ctx.Err() != nil {
		return
	}

	writeCtx, cancelWrite := context.WithTimeout(ctx, trivyStoreTimeout)
	putErr := c.putCheckpoint(writeCtx, encoded)
	cancelWrite()
	if putErr != nil {
		c.mu.Lock()
		wasStorageFail := c.storageFail
		c.storageFail = true
		c.mu.Unlock()
		c.logWarn(ctx, "trivy checkpoint storage unavailable")
		if !wasStorageFail {
			c.host.cluster.kickTrivy()
		}
		return
	}

	c.mu.Lock()
	oldSnap := c.effectiveSnapshotLocked()
	c.current = cloneCheckpoint(next)
	c.hasCurrent = true
	c.storageFail = false
	c.localUnavailable = localWorker == nil
	newSnap := c.effectiveSnapshotLocked()
	c.mu.Unlock()

	c.kickChanged(oldSnap, newSnap)
}

func (c *trivyCollector) collectLocal(ctx context.Context, local *trivyscan.Worker, server, nodeID string, entry serverOwnership, hasEntry bool) trivy.Observation {
	if local == nil {
		return trivy.Observation{
			Server: server,
			NodeID: nodeID,
			Reason: trivyscan.ReasonInventory,
		}
	}
	if !hasEntry || entry.Err != nil {
		return trivy.Observation{
			Server: server,
			NodeID: nodeID,
			Reason: trivyscan.ReasonOwnershipUnavailable,
		}
	}
	report := local.Snapshot()
	// Always perform a fresh Inventory.Current read against the local Docker
	// engine at collection time rather than reusing the worker's last inventory.
	ownership := entry.Ownership
	current, err := (trivyscan.Inventory{
		Docker: local.Inventory.Docker,
		Ownership: func(ctx context.Context) (trivy.Ownership, error) {
			if err := ctx.Err(); err != nil {
				return trivy.Ownership{}, err
			}
			out := ownership
			out.Owners = slices.Clone(ownership.Owners)
			return out, nil
		},
	}).Current(ctx)
	if err != nil {
		return trivy.Observation{
			Server: server,
			NodeID: nodeID,
			Reason: trivyscan.ReasonInventory,
		}
	}
	return trivy.Observation{
		Server:    server,
		NodeID:    nodeID,
		Report:    &report,
		Inventory: &current,
	}
}

func (c *trivyCollector) putCheckpoint(ctx context.Context, data []byte) error {
	if c.putCheck != nil {
		return c.putCheck(ctx, data)
	}
	if c.host == nil || c.host.cluster == nil || c.host.cluster.store == nil {
		return errors.New("cluster state unavailable")
	}
	return c.host.cluster.store.PutTrivyCheckpoint(ctx, data)
}

func (c *trivyCollector) kickChanged(oldSnap, newSnap trivy.Checkpoint) {
	if !reflect.DeepEqual(oldSnap.Coverage, newSnap.Coverage) {
		c.host.cluster.kickTrivy()
	}
	oldByEnv := assessmentsByScope(oldSnap.Assessments)
	newByEnv := assessmentsByScope(newSnap.Assessments)
	changed := map[scope.ID]bool{}
	for id, oldList := range oldByEnv {
		if !reflect.DeepEqual(oldList, newByEnv[id]) {
			changed[id] = true
		}
	}
	for id, newList := range newByEnv {
		if !reflect.DeepEqual(oldByEnv[id], newList) {
			changed[id] = true
		}
	}
	for id := range changed {
		if rt := c.host.runtimes[id]; rt != nil && rt.monitoring != nil {
			rt.monitoring.kickTrivy()
		}
	}
}

func (c *trivyCollector) logWarn(ctx context.Context, msg string) {
	var logger *slog.Logger
	if c.host != nil {
		logger = c.host.log
	}
	if l := logctx.From(ctx, logger); l != nil {
		l.WarnContext(ctx, msg)
	}
}

func assessmentsByScope(list []trivy.Assessment) map[scope.ID][]trivy.Assessment {
	out := map[scope.ID][]trivy.Assessment{}
	for _, a := range list {
		id := scope.ID{Project: a.Workload.Project, Environment: a.Workload.Environment}
		out[id] = append(out[id], a)
	}
	return out
}

func mergeOwners(servers map[string]serverOwnership) []trivy.Owner {
	seen := map[trivy.Owner]bool{}
	var out []trivy.Owner
	for _, entry := range servers {
		if entry.Err != nil {
			continue
		}
		for _, o := range entry.Ownership.Owners {
			if !seen[o] {
				seen[o] = true
				out = append(out, o)
			}
		}
	}
	slices.SortFunc(out, compareOwner)
	return out
}

func seedRequireAfter(prev trivy.Checkpoint, observations []trivy.Observation, reqAfter time.Time) trivy.Checkpoint {
	out := cloneCheckpoint(prev)
	if out.Version == 0 {
		out.Version = 1
	}
	if out.Contributions == nil {
		out.Contributions = []trivy.Contribution{}
	}
	if out.Assessments == nil {
		out.Assessments = []trivy.Assessment{}
	}
	if out.Coverage == nil {
		out.Coverage = []trivy.Coverage{}
	}
	seen := make(map[string]bool, len(out.Coverage))
	for _, cov := range out.Coverage {
		seen[cov.NodeID] = true
	}
	for _, obs := range observations {
		if seen[obs.NodeID] {
			continue
		}
		seen[obs.NodeID] = true
		out.Coverage = append(out.Coverage, trivy.Coverage{
			Server:       obs.Server,
			NodeID:       obs.NodeID,
			Status:       trivy.Pending,
			RequireAfter: reqAfter,
		})
	}
	slices.SortFunc(out.Coverage, func(a, b trivy.Coverage) int {
		return cmp.Or(cmp.Compare(a.NodeID, b.NodeID), cmp.Compare(a.Server, b.Server))
	})
	return out
}

func trivyRemoteReason(ctx context.Context, err error) string {
	switch {
	case errors.Is(err, engine.ErrTrivyUnsupported):
		return "incompatible node"
	case errors.Is(err, context.DeadlineExceeded) || errors.Is(ctx.Err(), context.DeadlineExceeded):
		return "timeout"
	}
	var serverErr *engine.ServerError
	if errors.As(err, &serverErr) {
		switch serverErr.Fault {
		case engine.ServerRefused:
			return "refused"
		case engine.ServerMismatch:
			return "mismatch"
		case engine.ServerUnsupported:
			return "incompatible node"
		case engine.ServerUnregistered:
			return "unregistered"
		}
	}
	return "disconnected"
}

func cloneCheckpoint(cp trivy.Checkpoint) trivy.Checkpoint {
	out := trivy.Checkpoint{
		Version: cp.Version,
	}
	if cp.Contributions != nil {
		out.Contributions = make([]trivy.Contribution, len(cp.Contributions))
		for i, c := range cp.Contributions {
			c.Report = cloneTrivyReport(c.Report)
			out.Contributions[i] = c
		}
	}
	if cp.Assessments != nil {
		out.Assessments = make([]trivy.Assessment, len(cp.Assessments))
		for i, a := range cp.Assessments {
			cpA := a
			if a.Findings != nil {
				cpA.Findings = make([]trivy.Affected, len(a.Findings))
				for j, af := range a.Findings {
					af.Servers = slices.Clone(af.Servers)
					cpA.Findings[j] = af
				}
			}
			cpA.PendingIDs = slices.Clone(a.PendingIDs)
			cpA.LastOwners = slices.Clone(a.LastOwners)
			if a.Retained != nil {
				cpA.Retained = &trivy.RetainedIncident{
					Severity: a.Retained.Severity,
					ImageIDs: slices.Clone(a.Retained.ImageIDs),
				}
			}
			out.Assessments[i] = cpA
		}
	}
	out.Coverage = slices.Clone(cp.Coverage)
	return out
}

func cloneTrivyReport(r trivy.Report) trivy.Report {
	out := r
	if r.Images != nil {
		out.Images = make([]trivy.Image, len(r.Images))
		for i, im := range r.Images {
			im.Owners = slices.Clone(im.Owners)
			im.Findings = slices.Clone(im.Findings)
			out.Images[i] = im
		}
	}
	return out
}

func awaitingFirstTrivyReport(previous trivy.Checkpoint, nodeID string, err error) bool {
	var noAnswer *engine.TrivyNoAnswerError
	if !errors.As(err, &noAnswer) {
		return false
	}
	for _, contribution := range previous.Contributions {
		if contribution.NodeID == nodeID {
			return false
		}
	}
	for _, cov := range previous.Coverage {
		if cov.NodeID == nodeID && (!cov.Next.IsZero() || !cov.Slot.IsZero() || !cov.LastSuccess.IsZero() || cov.ObservedStatus != "" || cov.ReportHash != "") {
			return false
		}
	}
	return true
}
