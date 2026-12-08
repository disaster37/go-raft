package raft

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"time"

	hraft "github.com/hashicorp/raft"

	"github.com/disaster37/go-raft/discovery"
	"github.com/disaster37/go-raft/internal/fileutil"
	"github.com/disaster37/go-raft/keyring"
	"github.com/disaster37/go-raft/observ"
	"github.com/disaster37/go-raft/pki"
	"github.com/disaster37/go-raft/storage"
)

// ShutdownMode describes why a node drained.
type ShutdownMode string

const (
	// ShutdownRestart means this ordinal remains desired.
	ShutdownRestart ShutdownMode = "restart"
	// ShutdownScaleDown means this ordinal is no longer desired and has been
	// removed from the committed configuration.
	ShutdownScaleDown ShutdownMode = "scale-down"
	// ShutdownObservedRemoval means the node observed a committed removal.
	ShutdownObservedRemoval ShutdownMode = "observed-removal"
)

const tombstoneFileName = "removed.json"

type tombstone struct {
	ClusterID    string    `json:"cluster_id"`
	NodeID       string    `json:"node_id"`
	RemovalIndex uint64    `json:"removal_index"`
	RemovedAt    time.Time `json:"removed_at"`
}

const (
	drainPollInterval           = 100 * time.Millisecond
	drainTransferRetryInterval  = time.Second
	drainDefaultTransferTimeout = 10 * time.Second
)

// DrainForShutdown performs lifecycle-aware shutdown. Ordinary Close remains
// membership-neutral. Drain never mutates membership: an undesired node exits
// successfully only after its own retained log proves committed absence.
func (n *Node) DrainForShutdown(ctx context.Context) (mode ShutdownMode, err error) {
	start := time.Now()
	defer func() {
		label := string(mode)
		if err != nil {
			label = "error"
			if errors.Is(err, context.DeadlineExceeded) || errors.Is(ctx.Err(), context.DeadlineExceeded) {
				label = "timeout"
			}
		}
		if label == "" {
			label = "error"
		}
		if extended, ok := n.metrics.(observ.ExtendedMetricsCollector); ok {
			extended.SetDrainMode(label, time.Since(start).Seconds())
		}
	}()
	if n.closed.Load() {
		return "", ErrAlreadyClosed
	}
	// Drain is terminal until Close. It must never be reset, otherwise
	// readiness and membership/rotation transitions can resume after timeout.
	n.draining.Store(true)
	n.publishReadiness(false)

	desired, _, err := n.refreshDesiredPeers(ctx)
	if err != nil {
		// Never choose a transfer target or mutate membership from an unknown
		// desired set.
		return "", fmt.Errorf("drain: refresh desired peers: %w", err)
	}
	if n.selfInPeers(desired) {
		if _, removed, available := n.committedSelfRemoval(); available && removed {
			return ShutdownObservedRemoval, nil
		}
		if n.IsLeader() {
			n.transferLeadershipToDesiredBounded(ctx, desired)
		}
		return ShutdownRestart, nil
	}

	// Scale-down is observation-only. The live desired leader commits the
	// removal; this process never calls RemoveServer, RemoveServerAt, or
	// LeaveCluster. A mid-drain election is handled on the next tick.
	ticker := time.NewTicker(drainPollInterval)
	defer ticker.Stop()
	var nextTransfer time.Time
	for {
		configurationIndex, removed, available := n.committedSelfRemoval()
		if available && removed {
			if err := n.persistTombstone(configurationIndex); err != nil {
				return "", fmt.Errorf("drain: persist removal tombstone: %w", err)
			}
			n.logger.Info("drained for scale-down", map[string]any{"node_id": n.nodeID, "configuration_index": configurationIndex})
			return ShutdownScaleDown, nil
		}
		if n.IsLeader() && !time.Now().Before(nextTransfer) {
			nextTransfer = time.Now().Add(drainTransferRetryInterval)
			freshDesired, _, refreshErr := n.refreshDesiredPeers(ctx)
			if refreshErr != nil {
				n.logger.Warn("drain: refresh desired peers for transfer failed", map[string]any{"error": refreshErr.Error()})
			} else if target, ok := n.healthyDesiredTransferTarget(freshDesired); ok {
				n.transferLeadershipToTarget(ctx, target)
			}
		}
		select {
		case <-ctx.Done():
			return "", fmt.Errorf("drain: wait for committed self removal: %w", ctx.Err())
		case <-ticker.C:
		}
	}
}

func (n *Node) drainTransferTimeout() time.Duration {
	timeout := drainDefaultTransferTimeout
	if n.cfg != nil && n.cfg.Join.ReconcileTimeout > 0 {
		timeout = n.cfg.Join.ReconcileTimeout
	}
	grace := 60 * time.Second
	if n.cfg != nil && n.cfg.TerminationGracePeriod > 0 {
		grace = n.cfg.TerminationGracePeriod
	}
	floor := grace / 4
	if floor < time.Second {
		floor = time.Second
	}
	if floor < timeout {
		timeout = floor
	}
	return timeout
}

func (n *Node) healthyDesiredTransferTarget(desired []discovery.Peer) (discovery.Peer, bool) {
	configuration, _, available := n.CommittedConfiguration()
	if !available {
		return discovery.Peer{}, false
	}
	ap := n.autopilotPtr.Load()
	if ap == nil {
		return discovery.Peer{}, false
	}
	maxContact := 15 * time.Second
	if n.cfg != nil && n.cfg.FollowerLastContactMax > 0 {
		maxContact = n.cfg.FollowerLastContactMax
	}
	ordered := append([]discovery.Peer(nil), desired...)
	sortPeersByOrdinal(ordered)
	committedByID := make(map[string]hraft.Server, len(configuration.Servers))
	for _, server := range configuration.Servers {
		committedByID[string(server.ID)] = server
	}
	for _, peer := range ordered {
		if peer.ID == n.nodeID {
			continue
		}
		server, present := committedByID[peer.ID]
		if !present || server.Suffrage != hraft.Voter {
			continue
		}
		state, ok := ap.GetFollowerState(hraft.ServerID(peer.ID))
		if !ok || state == nil || !state.Healthy || state.LastHeartbeat.IsZero() {
			continue
		}
		age := time.Since(state.LastHeartbeat)
		if age < 0 || age > maxContact {
			continue
		}
		return peer, true
	}
	return discovery.Peer{}, false
}

func (n *Node) transferLeadershipToDesiredBounded(ctx context.Context, desired []discovery.Peer) {
	target, ok := n.healthyDesiredTransferTarget(desired)
	if !ok {
		return
	}
	n.transferLeadershipToTarget(ctx, target)
}

func (n *Node) transferLeadershipToTarget(ctx context.Context, target discovery.Peer) {
	timeout := n.drainTransferTimeout()
	transferCtx, cancel := context.WithTimeout(ctx, timeout)
	defer cancel()
	n.logger.Info("drain: transferring leadership to desired voter", map[string]any{
		"node_id": n.nodeID,
		"target":  target.ID,
		"timeout": timeout.String(),
	})
	done := make(chan error, 1)
	go func() {
		done <- n.TransferLeadershipTo(transferCtx, target.ID, target.Address)
	}()
	select {
	case err := <-done:
		switch {
		case err == nil && n.IsLeader():
			n.logger.Debug("drain: leadership transfer did not move leadership", map[string]any{"target": target.ID})
		case err == nil:
			n.logger.Info("drain: leadership transferred", map[string]any{"target": target.ID})
		case errors.Is(err, hraft.ErrNotLeader), errors.Is(err, hraft.ErrLeadershipLost), errors.Is(err, context.Canceled), errors.Is(err, context.DeadlineExceeded):
			n.logger.Debug("drain: leadership transfer expected interruption", map[string]any{"target": target.ID, "error": err.Error()})
		default:
			n.logger.Warn("drain: leadership transfer failed", map[string]any{"target": target.ID, "error": err.Error()})
		}
	case <-transferCtx.Done():
		n.logger.Debug("drain: leadership transfer bounded by deadline", map[string]any{"target": target.ID})
	}
}

func (n *Node) refreshDesiredPeers(ctx context.Context) ([]discovery.Peer, int64, error) {
	var (
		peers      []discovery.Peer
		generation int64
		err        error
	)
	switch {
	case n.desired != nil:
		peers, generation, err = n.desired.ResolveDesiredPeers(ctx)
	case n.resolver != nil:
		peers, err = n.resolver.Resolve()
	default:
		return nil, 0, fmt.Errorf("no desired peer source configured")
	}
	if err != nil {
		return nil, 0, err
	}
	canonical, err := discovery.CanonicalPeers(peers)
	if err != nil {
		return nil, 0, err
	}
	if len(canonical) == 0 {
		return nil, 0, fmt.Errorf("desired peer set is empty")
	}
	return canonical, generation, nil
}

func (n *Node) selfInPeers(peers []discovery.Peer) bool {
	return n.peerInPeers(peers, n.nodeID)
}

func (n *Node) peerInPeers(peers []discovery.Peer, id string) bool {
	for _, peer := range peers {
		if peer.ID == id {
			return true
		}
	}
	return false
}

func (n *Node) tombstonePath() string {
	return filepath.Join(n.cfg.Dir, tombstoneFileName)
}

func (n *Node) persistTombstone(configurationIndex uint64) error {
	t := tombstone{
		ClusterID:    n.clusterID,
		NodeID:       n.nodeID,
		RemovalIndex: configurationIndex,
		RemovedAt:    time.Now().UTC(),
	}
	raw, err := json.Marshal(t)
	if err != nil {
		return fmt.Errorf("marshal removal tombstone: %w", err)
	}
	if err := fileutil.AtomicWriteFile0600(n.tombstonePath(), raw); err != nil {
		return fmt.Errorf("write removal tombstone: %w", err)
	}
	return nil
}

func (n *Node) readTombstone() (*tombstone, error) {
	raw, err := os.ReadFile(n.tombstonePath()) // #nosec G304
	if err != nil {
		if os.IsNotExist(err) {
			return nil, nil
		}
		return nil, fmt.Errorf("read removal tombstone: %w", err)
	}
	var t tombstone
	if err := json.Unmarshal(raw, &t); err != nil {
		return nil, fmt.Errorf("decode removal tombstone: %w", err)
	}
	if t.NodeID == "" {
		return nil, fmt.Errorf("removal tombstone has no node id")
	}
	return &t, nil
}

func (n *Node) clearTombstone() error {
	if err := os.Remove(n.tombstonePath()); err != nil && !os.IsNotExist(err) {
		return fmt.Errorf("remove tombstone: %w", err)
	}
	return nil
}

func (n *Node) hasMatchingTombstone() bool {
	t, err := n.readTombstone()
	if err != nil || t == nil {
		return false
	}
	clusterID := n.clusterID
	if clusterID == "" {
		if local, ok := n.readLocalClusterID(); ok {
			clusterID = local
		}
	}
	return clusterID != "" && t.ClusterID == clusterID && t.NodeID == n.nodeID
}

// cleanRejoinIfTombstoned wipes a removed node's local state and reloads the
// versioned Secret before TLS/Raft startup. It only acts on a tombstone whose
// cluster and node identity match and whose ordinal is desired again.
func (n *Node) cleanRejoinIfTombstoned(ctx context.Context, _ bool) error {
	t, err := n.readTombstone()
	if err != nil {
		return err
	}
	if t == nil {
		return nil
	}
	clusterID := n.clusterID
	if clusterID == "" {
		if local, ok := n.readLocalClusterID(); ok {
			clusterID = local
		}
	}
	if clusterID == "" || t.ClusterID != clusterID || t.NodeID != n.nodeID {
		// An unrelated or tampered tombstone must never wipe data.
		n.logger.Warn("ignoring unrelated removal tombstone", map[string]any{"tombstone_node": t.NodeID})
		return nil
	}
	desired, _, err := n.refreshDesiredPeers(ctx)
	if err != nil {
		return fmt.Errorf("clean rejoin: refresh desired peers: %w", err)
	}
	if !n.selfInPeers(desired) {
		return nil
	}

	n.logger.Warn("performing automatic clean rejoin", map[string]any{"node_id": n.nodeID, "removal_index": t.RemovalIndex})
	if _, err := storage.ClearRaftState(n.cfg.Dir, n.nodeID); err != nil {
		return fmt.Errorf("clean rejoin: clear raft state: %w", err)
	}
	if err := keyring.DeleteCache(n.cachePath()); err != nil {
		return fmt.Errorf("clean rejoin: delete keyring cache: %w", err)
	}
	for _, name := range []string{pki.LeafFileName, pki.LegacyCertFileName, pki.LegacyKeyFileName} {
		if err := os.Remove(filepath.Join(n.tlsDirPath(), name)); err != nil && !os.IsNotExist(err) {
			return fmt.Errorf("clean rejoin: remove %s: %w", name, err)
		}
	}
	n.preloadedKeyring = nil
	if n.keyringStore != nil {
		kr, identity, loadErr := n.keyringStore.LoadKeyring(ctx)
		if loadErr != nil {
			return fmt.Errorf("clean rejoin: reload recovery source: %w", loadErr)
		}
		if identity.ClusterID != "" && identity.ClusterID != clusterID {
			return fmt.Errorf("clean rejoin: recovery source cluster identity changed")
		}
		n.preloadedKeyring = kr
		n.preloadSource = "clean-rejoin"
	}
	if err := n.clearTombstone(); err != nil {
		return err
	}
	n.cleanRejoined = true
	return nil
}

// KeyringInstalled implements keyring.TransitionGate. It requires the exact
// durable (Term, AppliedIndex, Digest) on the leader and every configured
// server. Untracked remote servers block the gate.
func (n *Node) KeyringInstalled(ctx context.Context, kr *keyring.TLSKeyring, digest string) (bool, error) {
	if kr == nil || n.keyringManager == nil {
		return false, nil
	}
	extended, _ := n.metrics.(observ.ExtendedMetricsCollector)
	blockers := 0
	defer func() {
		// Expose how many servers currently hold the transition back, even
		// on early returns, so operators can see a stuck gate (plan Task 10).
		if extended != nil {
			extended.SetRotationGateBlockers(blockers)
		}
	}()
	current := n.keyringManager.CurrentKeyring()
	if current == nil {
		blockers++
		return false, nil
	}
	if current.Term != kr.Term || current.AppliedIndex != kr.AppliedIndex {
		blockers++
		return false, nil
	}
	if n.keyringManager.InstalledDigest() != digest {
		blockers++
		return false, nil
	}
	if n.effectiveKeyringInstallError() != "" || n.recoveryBlocked() {
		blockers++
		return false, nil
	}
	configuration, err := n.GetConfiguration()
	if err != nil {
		return false, err
	}
	remote := 0
	for _, server := range configuration.Servers {
		if string(server.ID) == n.nodeID {
			continue
		}
		remote++
	}
	if remote == 0 {
		// A true single-server cluster: the local durable installation is the
		// acknowledgement.
		return true, nil
	}
	ap := n.autopilotPtr.Load()
	if ap == nil {
		blockers += remote
		return false, nil
	}
	for _, server := range configuration.Servers {
		id := string(server.ID)
		if id == n.nodeID {
			continue
		}
		echo, ok := ap.InstalledState(id)
		if !ok {
			blockers++
			continue
		}
		if echo.KeyringInstallError != "" {
			blockers++
			continue
		}
		if echo.InstalledTerm != kr.Term || echo.InstalledLogIndex != kr.AppliedIndex || echo.InstalledDigest != digest {
			blockers++
			continue
		}
	}
	return blockers == 0, nil
}
