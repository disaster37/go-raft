package integration

import (
	"context"
	"net"
	"os"
	"path/filepath"
	"slices"
	"sort"
	"sync"
	"testing"
	"time"

	hraft "github.com/hashicorp/raft"

	raft "github.com/disaster37/go-raft"
	"github.com/disaster37/go-raft/config"
	"github.com/disaster37/go-raft/discovery"
	"github.com/disaster37/go-raft/keyring"
	"github.com/disaster37/go-raft/testutil"
)

// gatedListener isolates a running follower from inbound Raft RPCs without
// stopping its process or its local storage. Closing the gate discards existing
// and newly accepted connections; opening it lets the leader's removal
// notification reach the still-running, deliberately lagging target.
type gatedListener struct {
	inner net.Listener
	mu    sync.Mutex
	open  bool
	conns map[net.Conn]struct{}
}

func newGatedListener(inner net.Listener) *gatedListener {
	return &gatedListener{inner: inner, open: true, conns: make(map[net.Conn]struct{})}
}

func (l *gatedListener) Accept() (net.Conn, error) {
	for {
		conn, err := l.inner.Accept()
		if err != nil {
			return nil, err
		}
		l.mu.Lock()
		if l.open {
			l.conns[conn] = struct{}{}
			l.mu.Unlock()
			return &gatedConn{Conn: conn, listener: l}, nil
		}
		l.mu.Unlock()
		_ = conn.Close()
	}
}

func (l *gatedListener) setOpen(open bool) {
	l.mu.Lock()
	l.open = open
	var closing []net.Conn
	if !open {
		for conn := range l.conns {
			closing = append(closing, conn)
			delete(l.conns, conn)
		}
	}
	l.mu.Unlock()
	for _, conn := range closing {
		_ = conn.Close()
	}
}

func (l *gatedListener) forget(conn net.Conn) {
	l.mu.Lock()
	delete(l.conns, conn)
	l.mu.Unlock()
}

func (l *gatedListener) Close() error {
	l.setOpen(false)
	return l.inner.Close()
}

func (l *gatedListener) Addr() net.Addr { return l.inner.Addr() }

type gatedConn struct {
	net.Conn
	listener *gatedListener
}

func (c *gatedConn) Close() error {
	c.listener.forget(c.Conn)
	return c.Conn.Close()
}

type staticPeerSource struct {
	mu    sync.Mutex
	peers []discovery.Peer
}

func (s *staticPeerSource) ResolveDesiredPeers(context.Context) ([]discovery.Peer, int64, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	return append([]discovery.Peer(nil), s.peers...), 1, nil
}

func (s *staticPeerSource) set(peers ...discovery.Peer) {
	s.mu.Lock()
	s.peers = append([]discovery.Peer(nil), peers...)
	s.mu.Unlock()
}

// Task 4 item 8: an ordinary shutdown drain returns ShutdownRestart, transfers
// leadership without changing membership, and leaves the PVC reusable.
func TestTask4DrainOrdinaryRestart(t *testing.T) {
	for _, mode := range task4PKIModes {
		t.Run(string(mode), func(t *testing.T) {
			nodes, _, source := newTask4Cluster(t, mode, config.StorageBackendRaftBoltDB, 3, true, noRotation)
			clusterID := startTask4Desired(t, nodes, source, peersFor(nodes))
			before := membershipFingerprint(t, nodes[0])
			leader := leaderOf(t, nodes)

			ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
			shutdownMode, err := leader.node.DrainForShutdown(ctx)
			cancel()
			if err != nil {
				t.Fatalf("ordinary drain: %v", err)
			}
			if shutdownMode != raft.ShutdownRestart {
				t.Fatalf("ordinary drain mode = %q", shutdownMode)
			}
			if _, err := os.Stat(filepath.Join(leader.dir, "removed.json")); !os.IsNotExist(err) {
				t.Fatalf("ordinary restart persisted a removal tombstone: %v", err)
			}
			if got := membershipFingerprint(t, nodes[0]); !slices.Equal(got, before) {
				t.Fatalf("ordinary restart changed membership: %v != %v", got, before)
			}
			if leader.node.IsCleanState() {
				t.Fatal("drained node still reports clean state")
			}
			waitForAnotherLeader(t, nodes, leader)

			closeNode(t, leader)
			restartAndWait(t, leader, 60*time.Second)
			assertConverged(t, nodes, peersFor(nodes), clusterID, 60*time.Second)
		})
	}
}

func waitForAnotherLeader(t *testing.T, nodes []*testNode, old *testNode) *testNode {
	t.Helper()
	deadline := time.Now().Add(20 * time.Second)
	for time.Now().Before(deadline) {
		for _, n := range nodes {
			if n != nil && n != old && n.node != nil && n.node.IsLeader() {
				return n
			}
		}
		time.Sleep(20 * time.Millisecond)
	}
	t.Fatalf("leadership did not transfer away from %s", old.addr)
	return nil
}

// Task 4 item 8: a drain timeout is terminal but performs no membership
// operation or PVC mutation when the desired read cannot justify a shrink.
func TestTask4DrainTimeoutLeavesConfigurationAndState(t *testing.T) {
	targetSource := &staticPeerSource{}
	nodes, _, source := newTask4Cluster(t, config.PKIModeSharedCA, config.StorageBackendRaftBoltDB, 3, true, func(i int, cfg *config.Config, opts *raft.NodeOptions) {
		cfg.TLS.KeyringRotationEnabled = false
		cfg.SnapshotInterval = time.Hour
		cfg.SnapshotThreshold = 1 << 20
		if i == 2 {
			// The target starts with the normal desired view so it can join,
			// then observes a desired set without itself while the live leader
			// still desires it. Removal cannot complete and the drain must time
			// out without mutating the committed configuration.
			peers := make([]discovery.Peer, 0, len(cfg.Discovery.Peers))
			for _, peer := range cfg.Discovery.Peers {
				peers = append(peers, discovery.Peer{ID: peer.ID, Address: peer.Address})
			}
			targetSource.set(peers...)
			opts.DesiredPeers = targetSource
		}
	})
	clusterID := startTask4Desired(t, nodes, source, peersFor(nodes))
	target := nodes[2]
	targetSource.set(peerForNode(0, nodes[0]), peerForNode(1, nodes[1]))
	beforeConfig := membershipFingerprint(t, nodes[0])
	beforeFiles := fingerprintTree(t, target.dir)

	ctx, cancel := context.WithTimeout(context.Background(), 300*time.Millisecond)
	shutdownMode, err := target.node.DrainForShutdown(ctx)
	cancel()
	if err == nil || shutdownMode != "" {
		t.Fatalf("drain timeout mode=%q err=%v", shutdownMode, err)
	}
	if target.node.IsCleanState() {
		t.Fatal("timed-out drain unexpectedly reports clean state")
	}
	waitMetric(t, target.registry, "raft_ready", nil, 0, 5*time.Second)
	waitMetricGreater(t, target.registry, "raft_drain_mode", map[string]string{"mode": "timeout"}, 0, 5*time.Second)
	if _, err := os.Stat(filepath.Join(target.dir, "removed.json")); !os.IsNotExist(err) {
		t.Fatalf("timed-out drain persisted a tombstone: %v", err)
	}
	if got := membershipFingerprint(t, nodes[0]); !slices.Equal(got, beforeConfig) {
		t.Fatalf("timed-out drain changed membership: %v != %v", got, beforeConfig)
	}
	assertFingerprintEqual(t, beforeFiles, fingerprintTree(t, target.dir), "drain timeout PVC")

	// The node cannot resume after drain; a process restart is the retry
	// boundary. Restore the normal desired source so it may rejoin.
	targetSource.set(peersFor(nodes)...)
	closeNode(t, target)
	restartAndWait(t, target, 60*time.Second)
	assertConverged(t, nodes, peersFor(nodes), clusterID, 60*time.Second)
}

// Issue #4 regression: a leader that is no longer desired must transfer to a
// healthy desired voter. The survivor commits the removal; the draining node
// never removes itself.
func TestTask4DrainingLeaderTransfersToDesiredSurvivor(t *testing.T) {
	nodes, _, source := newTask4Cluster(t, config.PKIModeSharedCA, config.StorageBackendRaftBoltDB, 3, true, func(_ int, cfg *config.Config, _ *raft.NodeOptions) {
		cfg.Join.Interval = time.Hour
		cfg.TLS.KeyringRotationEnabled = false
		cfg.SnapshotInterval = time.Hour
		cfg.SnapshotThreshold = 1 << 20
	})
	clusterID := startTask4JoinPaused(t, nodes, source, peersFor(nodes))
	if leader := leaderOf(t, nodes); leader != nodes[2] {
		transferLeadershipTo(t, leader, nodes[2], nodeID(2))
	}
	target := nodes[2]
	remaining := []*testNode{nodes[0], nodes[1]}
	remainingPeers := []discovery.Peer{peerForNode(0, nodes[0]), peerForNode(1, nodes[1])}
	source.setPeers(remainingPeers...)

	transfersBefore := metricValue(t, target.registry, "raft_leadership_transfers_total", nil)
	result := startDrainAsync(target, 30*time.Second)
	waitDrainStarted(t, target)

	survivor := waitForAnotherLeader(t, nodes, target)
	if survivor == target {
		t.Fatal("draining leader did not transfer leadership")
	}
	_, _, removed, err := survivor.node.ReconcileMembership(remainingPeers, 10*time.Second)
	if err != nil {
		t.Fatalf("survivor reconcile: %v", err)
	}
	if len(removed) != 1 || removed[0] != nodeID(2) {
		t.Fatalf("survivor removed %v, want [%s]", removed, nodeID(2))
	}

	got := awaitDrain(t, target, result, 20*time.Second)
	if got.err != nil || got.mode != raft.ShutdownScaleDown {
		t.Fatalf("drain mode=%q err=%v", got.mode, got.err)
	}
	if target.node.IsLeader() {
		t.Fatal("draining node remained leader")
	}
	waitForTombstone(t, target, 5*time.Second)
	if transfers := metricValue(t, target.registry, "raft_leadership_transfers_total", nil); transfers <= transfersBefore {
		t.Fatalf("draining leader did not record a leadership transfer: %v -> %v", transfersBefore, transfers)
	}
	configuration, configurationIndex := committedConfiguration(t, target, 10*time.Second)
	if configurationIncludesID(configuration, nodeID(2)) {
		t.Fatalf("committed configuration still includes the departed node: %+v", configuration.Servers)
	}
	if index := tombstoneIndex(t, target); index != configurationIndex {
		t.Fatalf("tombstone index = %d, committed configuration index = %d", index, configurationIndex)
	}
	waitNodeConfiguration(t, remaining, 2, 30*time.Second)
	assertConverged(t, remaining, remainingPeers, clusterID, 60*time.Second)
	closeNode(t, target)
}

// Issue #4 regression: a follower elected while already draining must transfer
// back to a desired survivor and wait for that survivor to commit the removal.
func TestTask4FollowerElectedMidDrainDoesNotSelfRemove(t *testing.T) {
	nodes, _, source := newTask4Cluster(t, config.PKIModeSharedCA, config.StorageBackendRaftBoltDB, 3, true, func(_ int, cfg *config.Config, _ *raft.NodeOptions) {
		cfg.Join.Interval = time.Hour
		cfg.TLS.KeyringRotationEnabled = false
		cfg.SnapshotInterval = time.Hour
		cfg.SnapshotThreshold = 1 << 20
	})
	clusterID := startTask4JoinPaused(t, nodes, source, peersFor(nodes))
	target := nodes[2]
	if target.node.IsLeader() {
		transferLeadershipTo(t, target, nodes[0], nodeID(0))
	}
	remaining := []*testNode{nodes[0], nodes[1]}
	remainingPeers := []discovery.Peer{peerForNode(0, nodes[0]), peerForNode(1, nodes[1])}
	source.setPeers(remainingPeers...)

	result := startDrainAsync(target, 30*time.Second)
	waitDrainStarted(t, target)

	leader := leaderOf(t, remaining)
	transferLeadershipTo(t, leader, target, nodeID(2))
	if !target.node.IsLeader() {
		t.Fatal("target was not forced into leadership during drain")
	}
	waitForAnotherLeader(t, remaining, target)
	if target.node.IsLeader() {
		t.Fatal("draining leader did not transfer back to a desired survivor")
	}
	survivor := leaderOf(t, remaining)
	_, _, removed, err := survivor.node.ReconcileMembership(remainingPeers, 10*time.Second)
	if err != nil {
		t.Fatalf("survivor reconcile: %v", err)
	}
	if len(removed) != 1 || removed[0] != nodeID(2) {
		t.Fatalf("survivor removed %v, want [%s]", removed, nodeID(2))
	}

	got := awaitDrain(t, target, result, 20*time.Second)
	if got.err != nil || got.mode != raft.ShutdownScaleDown {
		t.Fatalf("drain mode=%q err=%v", got.mode, got.err)
	}
	waitForTombstone(t, target, 5*time.Second)
	configuration, configurationIndex := committedConfiguration(t, target, 10*time.Second)
	if configurationIncludesID(configuration, nodeID(2)) {
		t.Fatalf("committed configuration still includes the departed node: %+v", configuration.Servers)
	}
	if index := tombstoneIndex(t, target); index != configurationIndex {
		t.Fatalf("tombstone index = %d, committed configuration index = %d", index, configurationIndex)
	}
	waitNodeConfiguration(t, remaining, 2, 30*time.Second)
	assertConverged(t, remaining, remainingPeers, clusterID, 60*time.Second)
	closeNode(t, target)
}

// Issue #7 regression: a removed follower that already missed the removal
// entry must be caught up by the notification. Without the bounded catch-up the
// survivor commits the removal while the target's commit index stays below it,
// so the target's drain always times out.
func TestTask4LaggingRemovedFollowerDrainsWithoutTimeout(t *testing.T) {
	var targetGate *gatedListener
	nodes, _, source := newTask4ClusterWithListenerWrap(t, config.PKIModeSharedCA, config.StorageBackendRaftBoltDB, 3, true,
		func(i int, ln net.Listener) net.Listener {
			if i != 2 {
				return ln
			}
			targetGate = newGatedListener(ln)
			return targetGate
		},
		func(_ int, cfg *config.Config, _ *raft.NodeOptions) {
			cfg.Join.Interval = time.Hour
			cfg.PerformanceMultiplier = 2.0
			cfg.TLS.KeyringRotationEnabled = false
			cfg.SnapshotInterval = time.Hour
			cfg.SnapshotThreshold = 1 << 20
			cfg.Autopilot.CleanupDeadServers = false
			// Fail the best-effort final replication quickly while the target
			// is gated so the notification budget is spent on the catch-up.
			cfg.Transport.Timeout = 200 * time.Millisecond
			cfg.Transport.MaxDialRetries = 1
			cfg.Transport.DialRetryBase = 10 * time.Millisecond
		})
	clusterID := startTask4JoinPaused(t, nodes, source, peersFor(nodes))
	target := nodes[2]
	if target.node.IsLeader() {
		transferLeadershipTo(t, target, nodes[0], nodeID(0))
	}
	remaining := []*testNode{nodes[0], nodes[1]}
	remainingPeers := []discovery.Peer{peerForNode(0, nodes[0]), peerForNode(1, nodes[1])}
	leader := leaderOf(t, remaining)

	// Isolate the follower, then make it undesired. The survivor removes it
	// while it is still running and can still drain, but missing the removal
	// entry. The leader stops replicating to a removed server at append time,
	// so only the notification catch-up can close the gap.
	targetGate.setOpen(false)
	time.Sleep(200 * time.Millisecond)
	source.setPeers(remainingPeers...)

	type reconcileOutcome struct {
		removed []string
		err     error
	}
	result := make(chan reconcileOutcome, 1)
	go func() {
		_, _, removed, err := leader.node.ReconcileMembership(remainingPeers, 10*time.Second)
		result <- reconcileOutcome{removed: removed, err: err}
	}()

	deadline := time.Now().Add(10 * time.Second)
	for {
		configuration, err := leader.node.GetConfiguration()
		if err != nil {
			t.Fatalf("leader configuration: %v", err)
		}
		if !configurationIncludesID(configuration, nodeID(2)) {
			break
		}
		if time.Now().After(deadline) {
			t.Fatal("survivor did not commit the removal")
		}
		time.Sleep(5 * time.Millisecond)
	}
	// HashiCorp makes one last best-effort replication to the removed peer
	// before its replication goroutine stops. Keep the gate closed long enough
	// for that attempt to fail, then reopen it for the notification catch-up.
	time.Sleep(400 * time.Millisecond)
	targetGate.setOpen(true)

	select {
	case outcome := <-result:
		if outcome.err != nil {
			t.Fatalf("survivor reconcile: %v", outcome.err)
		}
		if len(outcome.removed) != 1 || outcome.removed[0] != nodeID(2) {
			t.Fatalf("survivor removed %v, want [%s]", outcome.removed, nodeID(2))
		}
	case <-time.After(15 * time.Second):
		t.Fatal("survivor reconcile did not return")
	}

	// The isolated target can campaign mid-removal, so leadership may move
	// between the two survivors. Either survivor that served the removal is
	// allowed to report the catch-up.
	deadline = time.Now().Add(5 * time.Second)
	for metricValue(t, remaining[0].registry, "raft_removal_catchup_sent_total", nil)+
		metricValue(t, remaining[1].registry, "raft_removal_catchup_sent_total", nil) == 0 {
		if time.Now().After(deadline) {
			t.Fatal("removal catch-up was not sent to the lagging target")
		}
		time.Sleep(20 * time.Millisecond)
	}

	drainCtx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	start := time.Now()
	mode, err := target.node.DrainForShutdown(drainCtx)
	elapsed := time.Since(start)
	cancel()
	if err != nil {
		t.Fatalf("lagging follower drain: %v", err)
	}
	if mode != raft.ShutdownScaleDown {
		t.Fatalf("lagging follower drain mode = %q", mode)
	}
	if elapsed >= 5*time.Second {
		t.Fatalf("lagging follower drain took %s; the catch-up did not land", elapsed)
	}
	waitForTombstone(t, target, 5*time.Second)
	configuration, configurationIndex := committedConfiguration(t, target, 10*time.Second)
	if configurationIncludesID(configuration, nodeID(2)) {
		t.Fatalf("target committed configuration still includes itself: %+v", configuration.Servers)
	}
	if got := tombstoneIndex(t, target); got != configurationIndex {
		t.Fatalf("tombstone index = %d, committed configuration index = %d", got, configurationIndex)
	}
	closeNode(t, target)
	waitNodeConfiguration(t, remaining, 2, 30*time.Second)
	assertConverged(t, remaining, remainingPeers, clusterID, 60*time.Second)
}

func configurationIncludesID(configuration hraft.Configuration, id string) bool {
	for _, server := range configuration.Servers {
		if string(server.ID) == id {
			return true
		}
	}
	return false
}

// transferAway asks the current leader to transfer to any other voter and
// waits for a stable replacement. Key swaps can close the RPC transport, so a
// failed attempt is retried against the current leader.
func transferAway(t *testing.T, nodes []*testNode, old *testNode) *testNode {
	t.Helper()
	deadline := time.Now().Add(30 * time.Second)
	for time.Now().Before(deadline) {
		if leader := findLeader(nodes); leader != nil && leader != old {
			return leader
		}
		leader := findLeader(nodes)
		if leader == nil {
			time.Sleep(50 * time.Millisecond)
			continue
		}
		ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
		_ = leader.node.TransferLeadership(ctx, 3*time.Second)
		cancel()
		time.Sleep(50 * time.Millisecond)
	}
	t.Fatalf("leadership did not move away from %s", old.addr)
	return nil
}

// Task 4 item 8: leadership transfer in STABLE, STAGED, and ACTIVE_DUAL; the
// new leader resumes the phase and completes the rotation.
func TestTask4LeadershipTransferAcrossPhases(t *testing.T) {
	for _, mode := range task4PKIModes {
		t.Run(string(mode), func(t *testing.T) {
			runLeadershipTransferAcrossPhases(t, mode)
		})
	}
}

func runLeadershipTransferAcrossPhases(t *testing.T, mode config.PKIMode) {
	t.Helper()
	clock := testutil.NewFakeClock(time.Now())
	gates := []*phaseGate{{}, {}, {}}
	nodes, _, source := newTask4Cluster(t, mode, config.StorageBackendRaftBoltDB, 3, true, func(i int, _ *config.Config, opts *raft.NodeOptions) {
		gate := gates[i]
		opts.ConfigureRotator = func(rc *keyring.RotatorConfig) {
			gate.real = rc.Gate
			rc.Gate = gate
			rc.NowFunc = clock.Now
		}
	})
	clusterID := startTask4Desired(t, nodes, source, peersFor(nodes))

	// STABLE.
	old := leaderOf(t, nodes)
	transferAway(t, nodes, old)
	waitClusterReady(t, nodes, 30*time.Second)
	assertConverged(t, nodes, peersFor(nodes), clusterID, 60*time.Second)

	// STAGED.
	setAllPhaseGates(gates, true, false)
	clock.Advance(2 * time.Hour)
	staged := waitForNodePhase(t, leaderOf(t, nodes), keyring.PhaseStaged, 60*time.Second)
	waitForAllNodesPhase(t, nodes, keyring.PhaseStaged, 60*time.Second)
	old = leaderOf(t, nodes)
	transferAway(t, nodes, old)
	waitForNodePhase(t, leaderOf(t, nodes), keyring.PhaseStaged, 60*time.Second)
	if current := leaderOf(t, nodes).node.KeyringManager().CurrentKeyring(); current.Phase() != keyring.PhaseStaged || current.Term != staged.Term {
		t.Fatalf("new leader did not resume STAGED: %+v", current)
	}
	setAllPhaseGates(gates, false, false)
	waitForAllNodesPhase(t, nodes, keyring.PhaseStable, 120*time.Second)
	assertConverged(t, nodes, peersFor(nodes), clusterID, 60*time.Second)

	// ACTIVE_DUAL.
	clock.Advance(2 * time.Hour)
	setAllPhaseGates(gates, false, true)
	activeDual := waitForNodePhase(t, leaderOf(t, nodes), keyring.PhaseActiveDual, 60*time.Second)
	waitForAllNodesPhase(t, nodes, keyring.PhaseActiveDual, 60*time.Second)
	old = leaderOf(t, nodes)
	transferAway(t, nodes, old)
	current := waitForNodePhase(t, leaderOf(t, nodes), keyring.PhaseActiveDual, 60*time.Second)
	if current.Term != activeDual.Term {
		t.Fatalf("new leader changed phase term: %d != %d", current.Term, activeDual.Term)
	}
	setAllPhaseGates(gates, false, false)
	waitForAllNodesPhase(t, nodes, keyring.PhaseStable, 120*time.Second)
	final := waitForKeyringAtLeast(t, leaderOf(t, nodes), activeDual.Term+1, 60*time.Second)
	if final.Term <= activeDual.Term {
		t.Fatalf("rotation did not complete after transfer: %d", final.Term)
	}
	assertConverged(t, nodes, peersFor(nodes), clusterID, 60*time.Second)
}

// Task 4 item 8: transfer leadership in the middle of a direct multi-ordinal
// shrink. The final voters must converge with no ghost or re-added members.
func TestTask4LeadershipTransferDuringShrink(t *testing.T) {
	nodes, _, source := newTask4Cluster(t, config.PKIModeSharedCA, config.StorageBackendRaftBoltDB, 5, true, noRotation)
	clusterID := startTask4Desired(t, nodes, source, peersFor(nodes))
	transferLeadershipTo(t, leaderOf(t, nodes), nodes[1], nodeID(1))
	applyKey(t, nodes[1], "shrink-transfer", "marker", "present")
	waitForKV(t, nodes, "shrink-transfer", "marker", "present", 20*time.Second)

	final := []*testNode{nodes[0], nodes[1]}
	finalPeers := []discovery.Peer{peerForNode(0, nodes[0]), peerForNode(1, nodes[1])}
	source.setPeers(finalPeers...)

	deadline := time.Now().Add(60 * time.Second)
	prev := configIDs(nodes[0])
	var order []string
	transferred := false
	for time.Now().Before(deadline) {
		current := configIDs(nodes[0])
		var missing []string
		for id := range prev {
			if _, ok := current[id]; !ok {
				missing = append(missing, id)
			}
		}
		sort.Sort(sort.Reverse(sort.StringSlice(missing)))
		order = append(order, missing...)
		prev = current
		if !transferred && len(current) < 5 && len(current) > 2 {
			leader := leaderOf(t, nodes[:])
			if leader != nodes[0] {
				transferLeadershipTo(t, leader, nodes[0], nodeID(0))
			}
			transferred = true
		}
		if len(current) == 2 {
			break
		}
		time.Sleep(5 * time.Millisecond)
	}
	if !transferred {
		t.Fatal("shrink completed before leadership could be transferred")
	}
	wantOrder := []string{nodeID(4), nodeID(3), nodeID(2)}
	if !slices.Equal(order, wantOrder) {
		t.Fatalf("removal order = %v, want %v", order, wantOrder)
	}
	for _, n := range nodes[2:] {
		drainRemovedAndClose(t, n)
	}
	waitClusterReady(t, final, 60*time.Second)
	applyKey(t, leaderOf(t, final), "shrink-transfer", "settle", "config")
	waitForKV(t, final, "shrink-transfer", "settle", "config", 20*time.Second)
	assertConverged(t, final, finalPeers, clusterID, 60*time.Second)
	if ids := sortedConfigIDs(nodes[0]); len(ids) != 2 || ids[0] != nodeID(0) || ids[1] != nodeID(1) {
		t.Fatalf("final configuration = %v", ids)
	}
}
