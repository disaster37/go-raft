package raft

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"time"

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

// DrainForShutdown performs lifecycle-aware shutdown. Ordinary Close remains
// membership-neutral.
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
		// Never remove membership based on an API/DNS failure. Perform only a
		// bounded ordinary leadership transfer so a restart is less disruptive.
		if n.IsLeader() {
			n.transferLeadershipBounded(ctx, n.cfg.TerminationGracePeriod/3)
		}
		return "", fmt.Errorf("drain: refresh desired peers: %w", err)
	}
	selfDesired := n.selfInPeers(desired)
	if selfDesired {
		if n.IsRemoved() {
			return ShutdownObservedRemoval, nil
		}
		if n.IsLeader() {
			n.transferLeadershipBounded(ctx, n.cfg.TerminationGracePeriod/2)
		}
		return ShutdownRestart, nil
	}

	// Scale-down: never transfer first. If leader, remove self while still
	// leader; if follower, wait for the live leader reconciler.
	timeout := n.cfg.Join.ReconcileTimeout
	if timeout <= 0 {
		timeout = 10 * time.Second
	}
	if n.IsLeader() {
		if err := n.RemoveServer(n.nodeID, timeout); err != nil {
			n.logger.Warn("drain: remove self while leader failed; waiting for leader", map[string]any{"error": err.Error()})
		}
	}
	ticker := time.NewTicker(100 * time.Millisecond)
	defer ticker.Stop()
	for !n.IsRemoved() {
		select {
		case <-ctx.Done():
			return "", fmt.Errorf("drain: wait for self removal: %w", ctx.Err())
		case <-ticker.C:
		}
	}
	if err := n.persistTombstone(); err != nil {
		return "", err
	}
	n.logger.Info("drained for scale-down", map[string]any{"node_id": n.nodeID})
	return ShutdownScaleDown, nil
}

func (n *Node) transferLeadershipBounded(ctx context.Context, timeout time.Duration) {
	if timeout <= 0 {
		return
	}
	transferCtx, cancel := context.WithTimeout(ctx, timeout)
	defer cancel()
	done := make(chan error, 1)
	go func() { done <- n.TransferLeadership(transferCtx, timeout) }()
	select {
	case <-transferCtx.Done():
	case <-done:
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
	for _, peer := range peers {
		if peer.ID == n.nodeID {
			return true
		}
	}
	return false
}

func (n *Node) tombstonePath() string {
	return filepath.Join(n.cfg.Dir, tombstoneFileName)
}

func (n *Node) persistTombstone() error {
	t := tombstone{
		ClusterID:    n.clusterID,
		NodeID:       n.nodeID,
		RemovalIndex: n.CommittedIndex(),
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
