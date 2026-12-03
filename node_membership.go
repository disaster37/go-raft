package raft

import (
	"context"
	"errors"
	"fmt"
	"net"
	"sort"
	"strconv"
	"strings"
	"time"

	hraft "github.com/hashicorp/raft"

	"github.com/disaster37/go-raft/discovery"
	"github.com/disaster37/go-raft/keyring"
	"github.com/disaster37/go-raft/observ"
)

// AddVoter adds a voting member. Leader-only.
func (n *Node) AddVoter(id, address string, timeout time.Duration) error {
	if n.raft == nil {
		return ErrAlreadyClosed
	}
	if err := n.raft.AddVoter(hraft.ServerID(id), hraft.ServerAddress(address), 0, timeout).Error(); err != nil {
		return fmt.Errorf("add voter %s: %w", id, err)
	}
	return nil
}

// AddNonvoter adds a non-voting member. Leader-only.
func (n *Node) AddNonvoter(id, address string, timeout time.Duration) error {
	if n.raft == nil {
		return ErrAlreadyClosed
	}
	if err := n.raft.AddNonvoter(hraft.ServerID(id), hraft.ServerAddress(address), 0, timeout).Error(); err != nil {
		return fmt.Errorf("add nonvoter %s: %w", id, err)
	}
	return nil
}

// RemoveServer removes a member. Leader-only.
func (n *Node) RemoveServer(id string, timeout time.Duration) error {
	if n.raft == nil {
		return ErrAlreadyClosed
	}
	if err := n.raft.RemoveServer(hraft.ServerID(id), 0, timeout).Error(); err != nil {
		return fmt.Errorf("remove server %s: %w", id, err)
	}
	return nil
}

// ReconcileMembership makes the cluster configuration match desired. It
// performs at most one mutation per call so the caller always re-reads both the
// desired set and the committed configuration before the next step.
func (n *Node) ReconcileMembership(desired []discovery.Peer, timeout time.Duration) (added, updated, removed []string, err error) {
	if !n.IsLeader() {
		return nil, nil, nil, ErrNotLeader
	}
	desired, err = discovery.CanonicalPeers(desired)
	if err != nil {
		return nil, nil, nil, err
	}
	if err := validateOrdinalPrefix(desired); err != nil {
		return nil, nil, nil, err
	}
	sortPeersByOrdinal(desired)
	n.clusterTransitionMu.Lock()
	defer n.clusterTransitionMu.Unlock()

	current, err := n.GetConfiguration()
	if err != nil {
		return nil, nil, nil, err
	}
	currentByID := make(map[string]hraft.Server, len(current.Servers))
	for _, srv := range current.Servers {
		currentByID[string(srv.ID)] = srv
	}
	desiredByID := make(map[string]discovery.Peer, len(desired))
	for _, p := range desired {
		desiredByID[p.ID] = p
	}

	// 1. Address or suffrage changes use native AddVoter/AddNonvoter updates;
	//    never remove+add for an address change.
	for _, p := range desired {
		srv, ok := currentByID[p.ID]
		if !ok {
			continue
		}
		wantSuffrage := hraft.Voter
		if p.NonVoter {
			wantSuffrage = hraft.Nonvoter
		}
		if string(srv.Address) == p.Address && srv.Suffrage == wantSuffrage {
			continue
		}
		if n.cfg.Join.CheckPeerResolvable && !n.peerResolvable(p.Address) {
			n.logger.Warn("skipping unresolvable peer update", map[string]any{"peer_id": p.ID, "address": p.Address})
			return nil, nil, nil, nil
		}
		if p.NonVoter {
			err = n.AddNonvoter(p.ID, p.Address, timeout)
		} else {
			err = n.AddVoter(p.ID, p.Address, timeout)
		}
		if err != nil {
			return nil, nil, nil, err
		}
		return nil, []string{p.ID}, nil, nil
	}

	// 2. Add missing desired servers in ascending ordinal/ID order.
	for _, p := range desired {
		if _, ok := currentByID[p.ID]; ok {
			continue
		}
		if n.cfg.Join.CheckPeerResolvable && !n.peerResolvable(p.Address) {
			n.logger.Warn("skipping unresolvable peer add", map[string]any{"peer_id": p.ID, "address": p.Address})
			return nil, nil, nil, nil
		}
		if p.NonVoter {
			err = n.AddNonvoter(p.ID, p.Address, timeout)
		} else {
			err = n.AddVoter(p.ID, p.Address, timeout)
		}
		if err != nil {
			return nil, nil, nil, err
		}
		return []string{p.ID}, nil, nil, nil
	}

	// 3. Remove undesired servers in descending order, one committed removal
	//    per pass, only when the remaining configuration can commit it.
	var undesired []string
	for id := range currentByID {
		if _, ok := desiredByID[id]; ok {
			continue
		}
		undesired = append(undesired, id)
	}
	if len(undesired) == 0 {
		return nil, nil, nil, nil
	}
	sort.Slice(undesired, func(i, j int) bool {
		return peerOrdinalGreater(undesired[i], undesired[j])
	})
	id := undesired[0]
	if err := n.ensureRemovalSafe(current, currentByID[id]); err != nil {
		return nil, nil, nil, err
	}
	if err := n.RemoveServer(id, timeout); err != nil {
		return nil, nil, nil, err
	}
	return nil, nil, []string{id}, nil
}

func teamIDOrdinal(id string) (string, int, bool) {
	idx := strings.LastIndex(id, "-")
	if idx <= 0 {
		return "", 0, false
	}
	ordinal, err := strconv.Atoi(id[idx+1:])
	if err != nil || ordinal < 0 {
		return "", 0, false
	}
	return id[:idx], ordinal, true
}

func sortPeersByOrdinal(peers []discovery.Peer) {
	sort.SliceStable(peers, func(i, j int) bool {
		prefixI, ordinalI, okI := teamIDOrdinal(peers[i].ID)
		prefixJ, ordinalJ, okJ := teamIDOrdinal(peers[j].ID)
		if okI && okJ {
			if prefixI != prefixJ {
				return prefixI < prefixJ
			}
			return ordinalI < ordinalJ
		}
		if okI != okJ {
			return okI
		}
		return peers[i].ID < peers[j].ID
	})
}

func peerOrdinalGreater(a, b string) bool {
	prefixA, ordinalA, okA := teamIDOrdinal(a)
	prefixB, ordinalB, okB := teamIDOrdinal(b)
	if okA && okB && prefixA == prefixB {
		return ordinalA > ordinalB
	}
	return a > b
}

func validateOrdinalPrefix(peers []discovery.Peer) error {
	if len(peers) == 0 {
		return fmt.Errorf("desired peer set is empty")
	}
	prefix := ""
	allOrdinal := true
	seen := make(map[int]struct{}, len(peers))
	for _, peer := range peers {
		idx := strings.LastIndex(peer.ID, "-")
		if idx <= 0 {
			allOrdinal = false
			break
		}
		n, err := strconv.Atoi(peer.ID[idx+1:])
		if err != nil || n < 0 {
			allOrdinal = false
			break
		}
		currentPrefix := peer.ID[:idx]
		if prefix == "" {
			prefix = currentPrefix
		} else if prefix != currentPrefix {
			allOrdinal = false
			break
		}
		seen[n] = struct{}{}
	}
	if !allOrdinal {
		return nil
	}
	for i := 0; i < len(peers); i++ {
		if _, ok := seen[i]; !ok {
			return fmt.Errorf("desired peer set is not a contiguous ordinal prefix: missing %s-%d", prefix, i)
		}
	}
	return nil
}

func (n *Node) ensureRemovalSafe(configuration hraft.Configuration, target hraft.Server) error {
	if target.Suffrage != hraft.Voter {
		return nil
	}
	remainingVoters := 0
	for _, srv := range configuration.Servers {
		if srv.Suffrage == hraft.Voter && srv.ID != target.ID {
			remainingVoters++
		}
	}
	if remainingVoters == 0 {
		return fmt.Errorf("refusing to remove the last voter %s", target.ID)
	}
	quorum := remainingVoters/2 + 1
	healthy := 0
	for _, srv := range configuration.Servers {
		if srv.Suffrage != hraft.Voter || srv.ID == target.ID {
			continue
		}
		if string(srv.ID) == n.nodeID {
			healthy++
			continue
		}
		ap := n.autopilotPtr.Load()
		if ap == nil {
			healthy++
			continue
		}
		state, ok := ap.GetFollowerState(srv.ID)
		if ok && state.Healthy {
			healthy++
		}
	}
	if healthy < quorum {
		return fmt.Errorf("refusing to remove voter %s: %d healthy retained voters, quorum %d", target.ID, healthy, quorum)
	}
	return nil
}

func (n *Node) peerResolvable(address string) bool {
	host, _, err := net.SplitHostPort(address)
	if err != nil {
		return false
	}
	if net.ParseIP(host) != nil {
		return true
	}
	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
	defer cancel()
	ips, err := net.DefaultResolver.LookupHost(ctx, host)
	return err == nil && len(ips) > 0
}

// StartJoinLoop starts the membership reconciliation loop.
func (n *Node) StartJoinLoop(ctx context.Context) {
	n.wg.Add(1)
	go func() {
		defer n.wg.Done()
		n.startJoinLoop(ctx)
	}()
}

func (n *Node) startJoinLoop(ctx context.Context) {
	ticker := time.NewTicker(n.cfg.Join.Interval)
	defer ticker.Stop()
	wasLeader := false
	for {
		select {
		case <-ctx.Done():
			return
		case <-ticker.C:
			leader := n.IsLeader()
			if leader != wasLeader {
				n.requestReadinessUpdate()
			}
			acquired := leader && !wasLeader
			wasLeader = leader
			if !leader || n.draining.Load() {
				continue
			}
			if acquired {
				n.logger.Info("leadership acquired; refreshing desired membership", map[string]any{"node_id": n.nodeID})
				if n.rotator != nil {
					if _, err := n.rotator.RotateOnce(ctx); err != nil {
						n.logger.Warn("initial keyring seed failed", map[string]any{"error": err.Error()})
					}
					if _, err := n.rotator.CheckCommitted(ctx); err != nil {
						n.logger.Warn("keyring commit check failed", map[string]any{"error": err.Error()})
					}
				}
			}
			desired, generation, err := n.refreshDesiredPeers(ctx)
			if err != nil {
				n.metrics.IncJoinFailures()
				n.logger.Warn("resolve desired peers failed", map[string]any{"error": err.Error()})
				continue
			}
			n.metrics.IncJoinAttempts()
			if obs, ok := n.metrics.(interface {
				SetDesiredPeers(generation int64, replicas int)
			}); ok {
				obs.SetDesiredPeers(generation, len(desired))
			}
			added, updated, removed, err := n.ReconcileMembership(desired, n.cfg.Join.ReconcileTimeout)
			if err != nil && !errors.Is(err, ErrNotLeader) {
				n.metrics.IncJoinFailures()
				n.logger.Warn("reconcile membership failed", map[string]any{"error": err.Error()})
				continue
			}
			if len(added)+len(updated)+len(removed) > 0 {
				if obs, ok := n.metrics.(interface {
					ObserveMembershipTransition(action string, count int)
				}); ok {
					if len(added) > 0 {
						obs.ObserveMembershipTransition("add", len(added))
					}
					if len(updated) > 0 {
						obs.ObserveMembershipTransition("update", len(updated))
					}
					if len(removed) > 0 {
						obs.ObserveMembershipTransition("remove", len(removed))
					}
				}
				n.logger.Info("membership reconciled", map[string]any{"added": added, "updated": updated, "removed": removed})
			}
		}
	}
}

func (n *Node) seedKeyring(context.Context) (*keyring.TLSKeyring, error) {
	if n.bootstrap == nil || len(n.bootstrap.CAKeyPEM) == 0 {
		return nil, nil
	}
	return keyring.KeyringFromBootstrapCA(n.cfg.TLS.PKIMode, n.bootstrap, n.opts.Sealer, time.Now())
}

func (n *Node) startRemovedChecker(ctx context.Context) {
	ticker := time.NewTicker(time.Second)
	defer ticker.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-ticker.C:
			if n.IsVoter() || n.IsNonVoter() {
				n.wasMember.Store(true)
				continue
			}
			if n.wasMember.Load() && n.IsRemoved() && !n.removed.Swap(true) {
				if extended, ok := n.metrics.(observ.ExtendedMetricsCollector); ok && !n.draining.Load() {
					extended.SetDrainMode(string(ShutdownObservedRemoval), 0)
				}
				n.logger.Warn("node removed from cluster", map[string]any{"node_id": n.nodeID})
				if err := n.persistTombstone(); err != nil {
					n.logger.Warn("persist removal tombstone failed", map[string]any{"error": err.Error()})
				}
				if n.opts.RemovedCallback != nil {
					n.opts.RemovedCallback()
				}
			}
		}
	}
}

// StepDown transfers leadership when possible.
func (n *Node) StepDown(ctx context.Context) error {
	if !n.IsLeader() {
		return nil
	}
	cfg, err := n.GetConfiguration()
	if err != nil {
		return err
	}
	otherVoters := 0
	for _, srv := range cfg.Servers {
		if srv.Suffrage == hraft.Voter && string(srv.ID) != n.nodeID {
			otherVoters++
		}
	}
	if otherVoters == 0 {
		return nil
	}
	if err := n.raft.LeadershipTransfer().Error(); err != nil {
		if errors.Is(err, hraft.ErrNotLeader) {
			return nil
		}
		return fmt.Errorf("step down: %w", err)
	}
	return nil
}

// TransferLeadership transfers leadership to another voter.
func (n *Node) TransferLeadership(ctx context.Context, timeout time.Duration) error {
	if !n.IsLeader() {
		return nil
	}
	cfg, err := n.GetConfiguration()
	if err != nil {
		return err
	}
	otherVoters := 0
	for _, srv := range cfg.Servers {
		if srv.Suffrage == hraft.Voter && string(srv.ID) != n.nodeID {
			otherVoters++
		}
	}
	if otherVoters == 0 {
		return nil
	}
	if err := n.raft.LeadershipTransfer().Error(); err != nil {
		if errors.Is(err, hraft.ErrNotLeader) {
			return nil
		}
		return fmt.Errorf("transfer leadership: %w", err)
	}
	n.metrics.IncLeadershipTransfers()
	return nil
}

// LeaveCluster removes this node from the voter configuration. The node must
// be the leader: removing the leader causes Raft to elect a new leader from
// the remaining voters. Transferring leadership first would leave this node
// unable to remove itself (RemoveServer is leader-only).
func (n *Node) LeaveCluster(ctx context.Context, timeout time.Duration) error {
	if !n.IsLeader() {
		return ErrNotLeader
	}
	cfg, err := n.GetConfiguration()
	if err != nil {
		return err
	}
	otherVoters := 0
	for _, srv := range cfg.Servers {
		if srv.Suffrage == hraft.Voter && string(srv.ID) != n.nodeID {
			otherVoters++
		}
	}
	if otherVoters == 0 {
		return nil
	}
	n.wasMember.Store(true)
	if err := n.RemoveServer(n.nodeID, timeout); err != nil {
		return fmt.Errorf("leave cluster: %w", err)
	}
	n.logger.Info("left raft cluster", map[string]any{"node_id": n.nodeID})
	return nil
}
