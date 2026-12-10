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

	"github.com/disaster37/go-raft/autopilot"
	"github.com/disaster37/go-raft/config"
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

// RemoveServer removes a member. Leader-only. It does not wait for committed
// evidence of the removal; managed code should use RemoveServerAt.
func (n *Node) RemoveServer(id string, timeout time.Duration) error {
	if n.raft == nil {
		return ErrAlreadyClosed
	}
	if err := n.raft.RemoveServer(hraft.ServerID(id), 0, timeout).Error(); err != nil {
		return fmt.Errorf("remove server %s: %w", id, err)
	}
	return nil
}

// RemoveServerAt removes id using HashiCorp's previous-configuration-index
// guard and returns success only after a log-derived committed configuration at
// or after the removal index excludes id. Self-removal, undesired leaders,
// draining writers, and currently desired targets are rejected.
func (n *Node) RemoveServerAt(ctx context.Context, id string, previousConfigurationIndex uint64) (uint64, error) {
	if n.raft == nil {
		return 0, ErrAlreadyClosed
	}
	if n.draining.Load() {
		return 0, fmt.Errorf("remove server %s: node is draining", id)
	}
	if !n.IsLeader() {
		return 0, ErrNotLeader
	}
	if id == n.nodeID {
		return 0, ErrSelfRemovalForbidden
	}
	if n.desired != nil {
		desired, _, err := n.refreshDesiredPeers(ctx)
		if err != nil {
			return 0, fmt.Errorf("remove server %s: refresh desired peers: %w", id, err)
		}
		if !n.selfInPeers(desired) {
			return 0, ErrNotDesiredLeader
		}
		if n.peerInPeers(desired, id) {
			return 0, ErrDesiredServerRemoval
		}
	}
	configuration, _, available := n.CommittedConfiguration()
	if !available {
		if err := n.appendConfigurationCheckpoint(ctx); err != nil {
			return 0, fmt.Errorf("%w: %v", ErrCommittedConfigurationUnavailable, err)
		}
		configuration, _, available = n.CommittedConfiguration()
		if !available {
			return 0, ErrCommittedConfigurationUnavailable
		}
	}
	targetAddress := ""
	for _, server := range configuration.Servers {
		if string(server.ID) == id {
			targetAddress = string(server.Address)
			break
		}
	}

	timeout := 10 * time.Second
	if n.cfg != nil && n.cfg.Join.ReconcileTimeout > 0 {
		timeout = n.cfg.Join.ReconcileTimeout
	}
	if deadline, ok := ctx.Deadline(); ok {
		remaining := time.Until(deadline)
		if remaining <= 0 {
			return 0, ctx.Err()
		}
		if remaining < timeout {
			timeout = remaining
		}
	}
	future := n.raft.RemoveServer(hraft.ServerID(id), previousConfigurationIndex, timeout)
	if err := future.Error(); err != nil {
		return 0, fmt.Errorf("remove server %s: %w", id, err)
	}
	removalIndex := future.Index()
	if removalIndex == 0 {
		return 0, fmt.Errorf("remove server %s: missing removal index", id)
	}

	ticker := time.NewTicker(100 * time.Millisecond)
	defer ticker.Stop()
	for {
		configuration, configurationIndex, available := n.CommittedConfiguration()
		if available && configurationIndex >= removalIndex && !configurationIncludesServer(configuration, id) {
			n.recordRemovalNotification(id, removalIndex, n.notifyRemovalCommit(ctx, id, targetAddress, removalIndex))
			return removalIndex, nil
		}
		// The RemoveServer future resolves only once the entry at removalIndex
		// is committed, so that entry is direct committed evidence even when a
		// concurrent configuration change (for example a scale-up re-adding
		// the target) has already become the newest committed configuration.
		// Without this exit the poll above could never terminate.
		if n.backend != nil && removalCommitProven(n.backend.LogStore(), n.raft.CommitIndex(), removalIndex, id) {
			n.recordRemovalNotification(id, removalIndex, n.notifyRemovalCommit(ctx, id, targetAddress, removalIndex))
			return removalIndex, nil
		}
		select {
		case <-ctx.Done():
			return removalIndex, fmt.Errorf("confirm committed removal for %s at index %d: %w", id, removalIndex, ctx.Err())
		case <-ticker.C:
		}
	}
}

// removalCommitProven reports whether the log entry at removalIndex is a
// configuration entry at or below commitIndex that excludes id. It is the
// direct log-derived proof behind a committed removal, independent of whatever
// newer configuration entries may exist.
func removalCommitProven(logs hraft.LogStore, commitIndex, removalIndex uint64, id string) bool {
	if logs == nil || removalIndex == 0 || commitIndex < removalIndex {
		return false
	}
	var entry hraft.Log
	if err := logs.GetLog(removalIndex, &entry); err != nil {
		return false
	}
	if entry.Type != hraft.LogConfiguration || entry.Index != removalIndex {
		return false
	}
	return !configurationIncludesServer(hraft.DecodeConfiguration(entry.Data), id)
}

func configurationIncludesServer(configuration hraft.Configuration, id string) bool {
	for _, server := range configuration.Servers {
		if string(server.ID) == id {
			return true
		}
	}
	return false
}

// TransferLeadershipTo transfers leadership to the given voter. Not being the
// leader is a successful no-op; transferring to self is an error.
func (n *Node) TransferLeadershipTo(ctx context.Context, id, address string) error {
	if n.raft == nil {
		return ErrAlreadyClosed
	}
	if id == n.nodeID {
		return fmt.Errorf("transfer leadership: refusing to transfer to self")
	}
	if err := ctx.Err(); err != nil {
		return err
	}
	if !n.IsLeader() {
		return nil
	}
	if err := n.raft.LeadershipTransferToServer(hraft.ServerID(id), hraft.ServerAddress(address)).Error(); err != nil {
		if errors.Is(err, hraft.ErrNotLeader) {
			return nil
		}
		return fmt.Errorf("transfer leadership to %s: %w", id, err)
	}
	if n.metrics != nil {
		n.metrics.IncLeadershipTransfers()
	}
	return nil
}

// ReconcileMembership makes the cluster configuration match desired. It
// performs at most one mutation per call so the caller always re-reads both the
// desired set and the committed configuration before the next step.
func (n *Node) ReconcileMembership(desired []discovery.Peer, timeout time.Duration) (added, updated, removed []string, err error) {
	return n.reconcileMembership(context.Background(), desired, timeout)
}

func (n *Node) reconcileMembership(ctx context.Context, desired []discovery.Peer, timeout time.Duration) (added, updated, removed []string, err error) {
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
	if !n.selfInPeers(desired) {
		return nil, nil, nil, ErrNotDesiredLeader
	}
	n.clusterTransitionMu.Lock()
	defer n.clusterTransitionMu.Unlock()

	current, configurationIndex, available := n.CommittedConfiguration()
	if !available {
		if err := n.appendConfigurationCheckpoint(ctx); err != nil {
			return nil, nil, nil, fmt.Errorf("%w: %v", ErrCommittedConfigurationUnavailable, err)
		}
		current, configurationIndex, available = n.CommittedConfiguration()
		if !available {
			return nil, nil, nil, ErrCommittedConfigurationUnavailable
		}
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
	if _, err := n.RemoveServerAt(ctx, id, configurationIndex); err != nil {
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
			added, updated, removed, err := n.reconcileMembership(ctx, desired, n.cfg.Join.ReconcileTimeout)
			if err != nil {
				if errors.Is(err, ErrNotLeader) {
					continue
				}
				if errors.Is(err, ErrNotDesiredLeader) {
					n.transferLeadershipToDesiredBounded(ctx, desired)
					continue
				}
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

// seedKeyring returns the initial replicated keyring. A node that starts with
// preloaded managed material but no replicated keyring adopts exactly that
// preloaded keyring; it is the only initial-seed authority for a keyring-less
// legacy FSM. Otherwise the bootstrap CA remains the seed source.
func (n *Node) seedKeyring(context.Context) (*keyring.TLSKeyring, error) {
	if n.preloadedKeyring != nil {
		if err := n.preloadedKeyring.Validate(); err != nil {
			return nil, fmt.Errorf("seed preloaded keyring: %w", err)
		}
		seed := n.preloadedKeyring.Clone()
		// The imported Secret/cache index is not this FSM's log index. The
		// committed FSM normalization assigns the actual applying log index,
		// exactly as for a bootstrap-CA seed. Term and all key material are
		// preserved, so the adopted version cannot silently change.
		seed.AppliedIndex = 0
		for _, key := range seed.Keys {
			if key != nil {
				key.AppliedIndex = 0
			}
		}
		return seed, nil
	}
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
			if !n.wasMember.Load() || n.removed.Load() {
				continue
			}
			configurationIndex, removed, available := n.committedSelfRemoval()
			if !available || !removed || n.removed.Swap(true) {
				continue
			}
			if extended, ok := n.metrics.(observ.ExtendedMetricsCollector); ok && !n.draining.Load() {
				extended.SetDrainMode(string(ShutdownObservedRemoval), 0)
			}
			n.logger.Warn("node removed from cluster", map[string]any{"node_id": n.nodeID})
			if err := n.persistTombstone(configurationIndex); err != nil {
				n.logger.Warn("persist removal tombstone failed", map[string]any{"error": err.Error()})
			}
			if n.opts.RemovedCallback != nil {
				n.opts.RemovedCallback()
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

// desiredPeerReapThreshold returns the effective no-contact age for managed
// dead-server reaping. Zero derives twice the termination grace period.
func desiredPeerReapThreshold(cfg *config.Config) time.Duration {
	if cfg != nil && cfg.Autopilot.DesiredPeerReapAfter > 0 {
		return cfg.Autopilot.DesiredPeerReapAfter
	}
	grace := 60 * time.Second
	if cfg != nil && cfg.TerminationGracePeriod > 0 {
		grace = cfg.TerminationGracePeriod
	}
	return 2 * grace
}

func desiredPeerReapStabilization(cfg *config.Config) time.Duration {
	if cfg != nil && cfg.Autopilot.StabilizationTime > 0 {
		return cfg.Autopilot.StabilizationTime
	}
	return 10 * time.Second
}

// selectDesiredReapCandidate chooses only the highest-ordinal committed
// candidate that is absent from the desired set and strictly older than the
// contact threshold. Unknown contact, self, and desired candidates are never
// eligible.
func selectDesiredReapCandidate(
	candidates []hraft.ServerID,
	desired []discovery.Peer,
	configuration hraft.Configuration,
	contact func(hraft.ServerID) (*autopilot.FollowerState, bool),
	selfID string,
	now time.Time,
	threshold time.Duration,
) (hraft.Server, string, bool) {
	desiredByID := make(map[string]struct{}, len(desired))
	for _, peer := range desired {
		desiredByID[peer.ID] = struct{}{}
	}
	committedByID := make(map[string]hraft.Server, len(configuration.Servers))
	for _, server := range configuration.Servers {
		committedByID[string(server.ID)] = server
	}
	ordered := append([]hraft.ServerID(nil), candidates...)
	sort.SliceStable(ordered, func(i, j int) bool {
		return peerOrdinalGreater(string(ordered[i]), string(ordered[j]))
	})

	sawRecent, sawUnknown := false, false
	for _, candidate := range ordered {
		id := string(candidate)
		if id == selfID {
			continue
		}
		server, present := committedByID[id]
		if !present {
			continue
		}
		if _, isDesired := desiredByID[id]; isDesired {
			continue
		}
		state, ok := contact(candidate)
		if !ok || state == nil {
			sawUnknown = true
			continue
		}
		if state.LastHeartbeat.IsZero() || state.LastHeartbeat.After(now) {
			sawRecent = true
			continue
		}
		if now.Sub(state.LastHeartbeat) <= threshold {
			sawRecent = true
			continue
		}
		return server, "", true
	}
	if sawUnknown {
		return hraft.Server{}, "not_configured", false
	}
	if sawRecent {
		return hraft.Server{}, "contact_recent", false
	}
	return hraft.Server{}, "not_desired", false
}

func (n *Node) recordReapSkip(reason string) {
	if metrics, ok := n.metrics.(observ.DesiredReaperMetricsCollector); ok {
		metrics.IncDesiredReaperSkipped(reason)
	}
}

// reapDesiredDeadServers is the Node-owned dead-server handler. It is invoked
// by autopilot without the autopilot mutex held and performs at most one
// committed removal.
func (n *Node) reapDesiredDeadServers(ctx context.Context, candidates []hraft.ServerID) error {
	if n == nil {
		return nil
	}
	if n.desired == nil {
		n.recordReapSkip("not_configured")
		return nil
	}
	if !n.IsLeader() {
		n.recordReapSkip("not_leader")
		return nil
	}
	if n.draining.Load() {
		n.recordReapSkip("draining")
		return nil
	}
	threshold := desiredPeerReapThreshold(n.cfg)
	if metrics, ok := n.metrics.(observ.DesiredReaperMetricsCollector); ok {
		metrics.SetDesiredReaperThresholdSeconds(threshold.Seconds())
	}
	timeout := 10 * time.Second
	if n.cfg != nil && n.cfg.Join.ReconcileTimeout > 0 {
		timeout = n.cfg.Join.ReconcileTimeout
	}
	boundedCtx, cancel := context.WithTimeout(ctx, timeout)
	defer cancel()

	desired, _, err := n.refreshDesiredPeers(boundedCtx)
	if err != nil {
		n.recordReapSkip("desired_read")
		n.loggerForConfiguration().Warn("desired-aware reaper: refresh desired peers failed", map[string]any{"error": err.Error()})
		return nil
	}
	if !n.selfInPeers(desired) {
		n.recordReapSkip("not_desired")
		return nil
	}
	configuration, _, available := n.CommittedConfiguration()
	if !available {
		n.recordReapSkip("unavailable")
		return nil
	}
	ap := n.autopilotPtr.Load()
	if ap == nil {
		n.recordReapSkip("not_configured")
		return nil
	}
	target, reason, ok := selectDesiredReapCandidate(candidates, desired, configuration, ap.GetFollowerState, n.nodeID, time.Now(), threshold)
	if !ok {
		n.recordReapSkip(reason)
		return nil
	}
	if err := n.ensureRemovalSafe(configuration, target); err != nil {
		n.recordReapSkip("unsafe")
		n.loggerForConfiguration().Debug("desired-aware reaper: retained quorum is unsafe", map[string]any{"target": string(target.ID), "error": err.Error()})
		return nil
	}

	n.clusterTransitionMu.Lock()
	defer n.clusterTransitionMu.Unlock()

	if stabilization := desiredPeerReapStabilization(n.cfg); !n.lastDesiredReap.IsZero() && time.Since(n.lastDesiredReap) < stabilization {
		n.recordReapSkip("stabilizing")
		return nil
	}
	if !n.IsLeader() {
		n.recordReapSkip("not_leader")
		return nil
	}
	if n.draining.Load() {
		n.recordReapSkip("draining")
		return nil
	}
	desired, _, err = n.refreshDesiredPeers(boundedCtx)
	if err != nil {
		n.recordReapSkip("desired_read")
		n.loggerForConfiguration().Warn("desired-aware reaper: refresh desired peers failed", map[string]any{"error": err.Error()})
		return nil
	}
	if !n.selfInPeers(desired) || n.peerInPeers(desired, string(target.ID)) {
		n.recordReapSkip("not_desired")
		return nil
	}
	configuration, configurationIndex, available := n.CommittedConfiguration()
	if !available {
		n.recordReapSkip("unavailable")
		return nil
	}
	target, reason, ok = selectDesiredReapCandidate(candidates, desired, configuration, ap.GetFollowerState, n.nodeID, time.Now(), threshold)
	if !ok {
		n.recordReapSkip(reason)
		return nil
	}
	if err := n.ensureRemovalSafe(configuration, target); err != nil {
		n.recordReapSkip("unsafe")
		n.loggerForConfiguration().Warn("desired-aware reaper: retained quorum became unsafe", map[string]any{"target": string(target.ID), "error": err.Error()})
		return nil
	}

	if n.metrics != nil {
		n.metrics.IncDeadServersDetected()
	}
	removalIndex, err := n.RemoveServerAt(boundedCtx, string(target.ID), configurationIndex)
	if err != nil {
		n.recordReapSkip("unsafe")
		n.loggerForConfiguration().Warn("desired-aware reaper: committed removal failed", map[string]any{"target": string(target.ID), "error": err.Error()})
		return nil
	}
	n.lastDesiredReap = time.Now()
	if metrics, ok := n.metrics.(observ.DesiredReaperMetricsCollector); ok {
		metrics.IncDesiredReaperRemovals()
	}
	if metrics, ok := n.metrics.(interface {
		ObserveMembershipTransition(action string, count int)
	}); ok {
		metrics.ObserveMembershipTransition("remove", 1)
	}
	n.loggerForConfiguration().Info("desired-aware reaper committed removal", map[string]any{
		"node_id":             string(target.ID),
		"configuration_index": configurationIndex,
		"removal_index":       removalIndex,
		"reap_after_seconds":  threshold.Seconds(),
	})
	return nil
}

// notifyRemovalCommit sends a final commit notification to a just-removed live
// peer. HashiCorp stops replicating to a removed server as soon as the removal
// entry is appended, so nothing else can ever advance that server's commit
// index; without this notification the departing process cannot prove committed
// absence from its own log. The request is structurally identical to a leader
// heartbeat: no entries, the true term of the entry preceding the removal, and
// the leader's commit index as LeaderCommitIndex. The receiving side processes
// it through its normal Raft RPC pipeline, so a stale term is rejected, the
// commit advance is bounded by the target's own last index, and no log mutation
// happens when the previous-index check fails.
//
// A removed follower may still be missing the removal entry itself. Its
// AppendEntriesResponse.LastLog then exposes the lag, and a single bounded
// catch-up AppendEntries delivers the missing suffix from the leader's own
// retained log. If the required prefix has been compacted away or the target
// rejects the catch-up, the notification cannot prove committed absence and
// returns ErrRemovalTargetNotCaughtUp instead of spinning until the drain
// deadline. The whole path, including transport error retries, is bounded by
// the one-second notification budget.
func (n *Node) notifyRemovalCommit(ctx context.Context, id, address string, removalIndex uint64) error {
	if n.transport == nil || address == "" || removalIndex == 0 {
		return nil
	}
	notifyCtx, cancel := context.WithTimeout(ctx, removalNotifyBudget)
	defer cancel()

	done := make(chan error, 1)
	go func() {
		done <- n.runRemovalNotification(notifyCtx, id, address, removalIndex)
	}()

	var err error
	select {
	case err = <-done:
	case <-notifyCtx.Done():
		err = fmt.Errorf("%w: notification budget expired", ErrRemovalTargetNotCaughtUp)
	}
	if errors.Is(err, ErrRemovalTargetNotCaughtUp) {
		if metrics, ok := n.metrics.(observ.RemovalCatchUpMetricsCollector); ok {
			metrics.IncRemovalTargetNotCaughtUp()
		}
	}
	return err
}

const (
	removalNotifyBudget        = time.Second
	removalNotifyRetryInterval = 50 * time.Millisecond
	removalCatchUpEntryLimit   = 1024
)

func (n *Node) runRemovalNotification(ctx context.Context, id, address string, removalIndex uint64) error {
	leaderCommitIndex := removalIndex
	if n.raft != nil {
		if commitIndex := n.raft.CommitIndex(); commitIndex > leaderCommitIndex {
			leaderCommitIndex = commitIndex
		}
	}
	prevIndex, prevTerm := n.removalNotificationPrefix(removalIndex)
	for {
		if ctx.Err() != nil {
			return fmt.Errorf("%w: notification budget expired", ErrRemovalTargetNotCaughtUp)
		}
		request := &hraft.AppendEntriesRequest{
			RPCHeader: hraft.RPCHeader{
				ProtocolVersion: hraft.ProtocolVersionMax,
				ID:              []byte(n.nodeID),
				Addr:            []byte(n.advertise),
			},
			Term:              n.currentTerm(),
			PrevLogEntry:      prevIndex,
			PrevLogTerm:       prevTerm,
			LeaderCommitIndex: leaderCommitIndex,
		}
		var response hraft.AppendEntriesResponse
		if err := n.transport.AppendEntries(hraft.ServerID(id), hraft.ServerAddress(address), request, &response); err != nil {
			if !waitRemovalNotify(ctx) {
				return fmt.Errorf("%w: notification budget expired", ErrRemovalTargetNotCaughtUp)
			}
			continue
		}
		if response.Success && response.LastLog >= removalIndex {
			return nil
		}
		if response.LastLog < removalIndex {
			catchUpErr := n.sendRemovalCatchUp(id, address, response.LastLog, removalIndex, leaderCommitIndex)
			if catchUpErr == nil {
				return nil
			}
			if errors.Is(catchUpErr, ErrRemovalTargetNotCaughtUp) {
				return catchUpErr
			}
			if !waitRemovalNotify(ctx) {
				return fmt.Errorf("%w: notification budget expired", ErrRemovalTargetNotCaughtUp)
			}
			continue
		}
		return fmt.Errorf("%w: target rejected the commit notification with last log %d", ErrRemovalTargetNotCaughtUp, response.LastLog)
	}
}

// removalNotificationPrefix returns the entry preceding the removal. A
// compacted prefix is not an error for the no-entry notification: an empty
// prefix is still a valid leader heartbeat and the response's LastLog exposes
// the lag. The catch-up request re-derives its own prefix from that LastLog.
func (n *Node) removalNotificationPrefix(removalIndex uint64) (uint64, uint64) {
	prevIndex := removalIndex - 1
	if prevIndex == 0 || n.backend == nil {
		return prevIndex, 0
	}
	var previous hraft.Log
	if err := n.backend.LogStore().GetLog(prevIndex, &previous); err != nil {
		return 0, 0
	}
	return prevIndex, previous.Term
}

// sendRemovalCatchUp sends one AppendEntries carrying the exact suffix the
// target is missing, from targetLastLog+1 through removalIndex. It never
// fabricates a term or index: a compacted preceding entry, a compacted suffix
// entry, or a catch-up larger than the bound returns ErrRemovalTargetNotCaughtUp.
// A rejected catch-up is also that sentinel; only transport failures are
// retried by the caller inside the notification budget.
func (n *Node) sendRemovalCatchUp(id, address string, targetLastLog, removalIndex, leaderCommitIndex uint64) error {
	if targetLastLog >= removalIndex {
		return nil
	}
	if removalIndex-targetLastLog > removalCatchUpEntryLimit {
		return fmt.Errorf("%w: target is %d entries behind (catch-up limit %d)", ErrRemovalTargetNotCaughtUp, removalIndex-targetLastLog, removalCatchUpEntryLimit)
	}
	prevTerm := uint64(0)
	if targetLastLog > 0 {
		if n.backend == nil {
			return fmt.Errorf("%w: no log store for previous entry %d", ErrRemovalTargetNotCaughtUp, targetLastLog)
		}
		var previous hraft.Log
		if err := n.backend.LogStore().GetLog(targetLastLog, &previous); err != nil {
			return fmt.Errorf("%w: previous entry %d is unavailable: %v", ErrRemovalTargetNotCaughtUp, targetLastLog, err)
		}
		prevTerm = previous.Term
	}
	entries := make([]*hraft.Log, 0, removalCatchUpEntryLimit)
	for index := targetLastLog + 1; index <= removalIndex; index++ {
		if n.backend == nil {
			return fmt.Errorf("%w: no log store for entry %d", ErrRemovalTargetNotCaughtUp, index)
		}
		var entry hraft.Log
		if err := n.backend.LogStore().GetLog(index, &entry); err != nil {
			return fmt.Errorf("%w: entry %d is unavailable: %v", ErrRemovalTargetNotCaughtUp, index, err)
		}
		entryCopy := entry
		entries = append(entries, &entryCopy)
	}
	if metrics, ok := n.metrics.(observ.RemovalCatchUpMetricsCollector); ok {
		metrics.IncRemovalCatchUpSent()
	}
	request := &hraft.AppendEntriesRequest{
		RPCHeader: hraft.RPCHeader{
			ProtocolVersion: hraft.ProtocolVersionMax,
			ID:              []byte(n.nodeID),
			Addr:            []byte(n.advertise),
		},
		Term:              n.currentTerm(),
		PrevLogEntry:      targetLastLog,
		PrevLogTerm:       prevTerm,
		Entries:           entries,
		LeaderCommitIndex: leaderCommitIndex,
	}
	var response hraft.AppendEntriesResponse
	if err := n.transport.AppendEntries(hraft.ServerID(id), hraft.ServerAddress(address), request, &response); err != nil {
		return fmt.Errorf("send removal catch-up: %w", err)
	}
	if !response.Success {
		return fmt.Errorf("%w: catch-up rejected at previous index %d", ErrRemovalTargetNotCaughtUp, targetLastLog)
	}
	return nil
}

// recordRemovalNotification logs a failed best-effort notification. The
// removal is already committed at this point, so this never turns a committed
// removal into a failed one; the target is instead a dead-node case for the
// desired-aware reaper and drain fails closed on that side.
func (n *Node) recordRemovalNotification(id string, removalIndex uint64, err error) {
	if err == nil {
		return
	}
	n.loggerForConfiguration().Warn("removal commit notification could not prove the target caught up", map[string]any{
		"target":        id,
		"removal_index": removalIndex,
		"error":         err.Error(),
	})
}

func waitRemovalNotify(ctx context.Context) bool {
	select {
	case <-ctx.Done():
		return false
	case <-time.After(removalNotifyRetryInterval):
		return true
	}
}

// appendConfigurationCheckpoint re-appends the leader's current latest
// configuration as a fresh log entry. It is used only when retained logs have
// compacted away every configuration entry, which otherwise makes the
// committed view permanently unavailable and blocks all membership progress.
// The checkpoint does not remove anyone and the committed view is still
// derived exclusively from logs.
func (n *Node) appendConfigurationCheckpoint(ctx context.Context) error {
	if n.raft == nil {
		return ErrAlreadyClosed
	}
	if !n.IsLeader() {
		return ErrNotLeader
	}
	latest, err := n.GetConfiguration()
	if err != nil {
		return err
	}
	var self *hraft.Server
	for i := range latest.Servers {
		if string(latest.Servers[i].ID) == n.nodeID {
			self = &latest.Servers[i]
			break
		}
	}
	if self == nil {
		return fmt.Errorf("self is absent from the latest configuration")
	}
	timeout := 10 * time.Second
	if n.cfg != nil && n.cfg.Join.ReconcileTimeout > 0 {
		timeout = n.cfg.Join.ReconcileTimeout
	}
	if deadline, ok := ctx.Deadline(); ok {
		remaining := time.Until(deadline)
		if remaining <= 0 {
			return ctx.Err()
		}
		if remaining < timeout {
			timeout = remaining
		}
	}
	var future hraft.IndexFuture
	if self.Suffrage == hraft.Nonvoter {
		future = n.raft.AddNonvoter(self.ID, self.Address, 0, timeout)
	} else {
		future = n.raft.AddVoter(self.ID, self.Address, 0, timeout)
	}
	if err := future.Error(); err != nil {
		return fmt.Errorf("append configuration checkpoint: %w", err)
	}
	n.loggerForConfiguration().Info("committed configuration was compacted; appended a membership checkpoint", map[string]any{
		"node_id":                        n.nodeID,
		"configuration_checkpoint_index": future.Index(),
	})
	return nil
}
