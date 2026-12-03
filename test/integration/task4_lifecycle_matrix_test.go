package integration

import (
	"context"
	"fmt"
	"os"
	"sync/atomic"
	"testing"
	"time"

	raft "github.com/disaster37/go-raft"
	"github.com/disaster37/go-raft/config"
	"github.com/disaster37/go-raft/discovery"
	"github.com/disaster37/go-raft/keyring"
	"github.com/disaster37/go-raft/storage"
	"github.com/disaster37/go-raft/testutil"
)

var task4PKIModes = []config.PKIMode{config.PKIModeSharedCA, config.PKIModeSelfSigned}

var task4Backends = []config.StorageBackendType{config.StorageBackendRaftBoltDB, config.StorageBackendSharedBolt}

func task4Name(pki config.PKIMode, backend config.StorageBackendType) string {
	return fmt.Sprintf("%s/%s", pki, backend)
}

// Task 4 item 1: genuinely parallel fresh claims/bootstrap for one and three
// nodes, ordinary leader/follower close/recreate, and exact membership
// stability. The fake store asserts a single bootstrap claim and a single
// cluster identity across the whole matrix.
func TestTask4FreshClaimsAndMembershipStability(t *testing.T) {
	for _, pki := range task4PKIModes {
		for _, backend := range task4Backends {
			for _, count := range []int{1, 3} {
				t.Run(fmt.Sprintf("%s/%d", task4Name(pki, backend), count), func(t *testing.T) {
					nodes, store, _ := newTask4Cluster(t, pki, backend, count, false, nil)
					startNodesConcurrently(t, nodes)
					waitClusterReady(t, nodes, 60*time.Second)

					clusterID := readClusterID(t, nodes[0])
					if clusterID == "" {
						t.Fatal("fresh cluster has no cluster id")
					}
					for _, n := range nodes {
						if got := readClusterID(t, n); got != clusterID {
							t.Fatalf("node %s cluster id %q != %q", n.addr, got, clusterID)
						}
					}
					if got := store.claims(); got != 1 {
						t.Fatalf("bootstrap claims = %d, want 1", got)
					}
					assertConverged(t, nodes, peersFor(nodes), clusterID, 60*time.Second)
					before := membershipFingerprint(t, nodes[0])

					leader := leaderOf(t, nodes)
					if err := leader.node.Close(); err != nil {
						t.Fatalf("close leader: %v", err)
					}
					restartAndWait(t, leader, 60*time.Second)
					if got := membershipFingerprint(t, leader); fmt.Sprint(got) != fmt.Sprint(before) {
						t.Fatalf("membership changed after leader restart: %v != %v", got, before)
					}
					assertConverged(t, nodes, peersFor(nodes), clusterID, 60*time.Second)

					if count == 3 {
						var follower *testNode
						for _, n := range nodes {
							if n != leader {
								follower = n
								break
							}
						}
						if err := follower.node.Close(); err != nil {
							t.Fatalf("close follower: %v", err)
						}
						restartAndWait(t, follower, 60*time.Second)
						if got := membershipFingerprint(t, follower); fmt.Sprint(got) != fmt.Sprint(before) {
							t.Fatalf("membership changed after follower restart: %v != %v", got, before)
						}
						assertConverged(t, nodes, peersFor(nodes), clusterID, 60*time.Second)
					}

					if got := store.claims(); got != 1 {
						t.Fatalf("restarts performed another bootstrap claim: %d", got)
					}
					if got := readClusterID(t, nodes[0]); got != clusterID {
						t.Fatalf("cluster identity changed after restarts: %q != %q", got, clusterID)
					}
				})
			}
		}
	}
}

// Task 4 item 2: restart every ordinal in STABLE, STAGED before and after
// publication, ACTIVE_DUAL, and immediately after prune with a failing
// snapshot. The stale-snapshot subtest proves RestoreCallback observed the
// older snapshot version before newer log replay advanced it.
func TestTask4RestartEveryOrdinalInEveryPhase(t *testing.T) {
	for _, pki := range task4PKIModes {
		t.Run(string(pki), func(t *testing.T) {
			runRestartEveryOrdinal(t, pki)
		})
	}
}

func runRestartEveryOrdinal(t *testing.T, pki config.PKIMode) {
	t.Helper()
	clock := testutil.NewFakeClock(time.Now())
	gates := []*phaseGate{{}, {}, {}}
	store := newFakeKeyringStoreMode("", pki)
	nodes := newStoreCluster(t, 3, 0, store, func(i int, cfg *config.Config, opts *raft.NodeOptions) {
		cfg.Storage.Backend = config.StorageBackendRaftBoltDB
		cfg.TLS.PKIMode = pki
		cfg.Autopilot.Enabled = true
		cfg.Autopilot.CleanupDeadServers = false
		cfg.Autopilot.HeartbeatInterval = 100 * time.Millisecond
		cfg.Autopilot.DeadServerLastContactThreshold = 2 * time.Second
		cfg.Autopilot.MinQuorum = 1
		cfg.Autopilot.StabilizationTime = 100 * time.Millisecond
		cfg.Join.Interval = 50 * time.Millisecond
		cfg.Join.ReconcileTimeout = 5 * time.Second
		cfg.TrailingLogs = 1
		gate := gates[i]
		opts.ConfigureRotator = func(rc *keyring.RotatorConfig) {
			gate.real = rc.Gate
			rc.Gate = gate
			rc.NowFunc = clock.Now
			rc.SnapshotNow = func() error { return errSnapshotSentinel }
		}
	})
	startNodesConcurrently(t, nodes)
	waitClusterReady(t, nodes, 60*time.Second)
	clusterID := readClusterID(t, nodes[0])
	assertConverged(t, nodes, peersFor(nodes), clusterID, 60*time.Second)

	restartEveryOrdinal := func(label string) {
		for i, n := range nodes {
			if n.node == nil {
				t.Fatalf("%s: node %d is not running", label, i)
			}
			if err := n.node.Close(); err != nil {
				t.Fatalf("%s: close node %d: %v", label, i, err)
			}
			restartAndWait(t, n, 60*time.Second)
			waitForAllNodesPhase(t, nodes, keyring.PhaseStable, 60*time.Second)
			assertConverged(t, nodes, peersFor(nodes), clusterID, 60*time.Second)
		}
	}

	// STABLE: every ordinal restarts without changing membership.
	restartEveryOrdinal("stable")
	before := membershipFingerprint(t, nodes[0])

	// STAGED before publication: publication is blocked, so the committed
	// STAGED bundle is not in the Secret. Restart every ordinal, then heal.
	store.setPublishError(fmt.Errorf("secret write outage"))
	clock.Advance(2 * time.Hour)
	waitForNodePhase(t, leaderOf(t, nodes), keyring.PhaseStaged, 30*time.Second)
	waitForAllNodesPhase(t, nodes, keyring.PhaseStaged, 30*time.Second)
	for i, n := range nodes {
		if err := n.node.Close(); err != nil {
			t.Fatalf("staged-before-publish close node %d: %v", i, err)
		}
		restartAndWait(t, n, 60*time.Second)
		assertConverged(t, nodes, peersFor(nodes), clusterID, 60*time.Second)
	}
	store.setPublishError(nil)
	waitForAllNodesPhase(t, nodes, keyring.PhaseStable, 90*time.Second)
	assertConverged(t, nodes, peersFor(nodes), clusterID, 60*time.Second)

	// STAGED after publication: hold the STAGED gate open so the bundle is
	// published and every ordinal restarts against the durable dual-trust view.
	clock.Advance(2 * time.Hour)
	setAllPhaseGates(gates, true, false)
	waitForNodePhase(t, leaderOf(t, nodes), keyring.PhaseStaged, 30*time.Second)
	deadline := time.Now().Add(30 * time.Second)
	for {
		current := store.current()
		if current != nil && current.Phase() == keyring.PhaseStaged {
			break
		}
		if time.Now().After(deadline) {
			t.Fatal("STAGED bundle was not published")
		}
		time.Sleep(10 * time.Millisecond)
	}
	for i, n := range nodes {
		if err := n.node.Close(); err != nil {
			t.Fatalf("staged-after-publish close node %d: %v", i, err)
		}
		restartAndWait(t, n, 60*time.Second)
		assertConverged(t, nodes, peersFor(nodes), clusterID, 60*time.Second)
	}

	// ACTIVE_DUAL: release STAGED but deny ACTIVE_DUAL, then restart every
	// ordinal while the dual-trust state is installed.
	setAllPhaseGates(gates, false, true)
	waitForNodePhase(t, leaderOf(t, nodes), keyring.PhaseActiveDual, 60*time.Second)
	waitForAllNodesPhase(t, nodes, keyring.PhaseActiveDual, 60*time.Second)
	activeDual := waitForKeyringAtLeast(t, leaderOf(t, nodes), 2, 30*time.Second)
	for i, n := range nodes {
		if err := n.node.Close(); err != nil {
			t.Fatalf("active-dual close node %d: %v", i, err)
		}
		restartAndWait(t, n, 60*time.Second)
		assertConverged(t, nodes, peersFor(nodes), clusterID, 60*time.Second)
	}

	// After prune with a failing snapshot: the prune commits, the snapshot
	// fails, and no restart rolls the keyring back.
	setAllPhaseGates(gates, false, false)
	waitForAllNodesPhase(t, nodes, keyring.PhaseStable, 90*time.Second)
	final := waitForKeyringAtLeast(t, leaderOf(t, nodes), activeDual.Term+1, 30*time.Second)
	for i, n := range nodes {
		if err := n.node.Close(); err != nil {
			t.Fatalf("post-prune close node %d: %v", i, err)
		}
		restartAndWait(t, n, 60*time.Second)
		kr := waitForKeyringAtLeast(t, n, final.Term, 60*time.Second)
		if kr.ActiveKeyID != final.ActiveKeyID {
			t.Fatalf("node %d rolled back after prune: active=%s want=%s", i, kr.ActiveKeyID, final.ActiveKeyID)
		}
		assertConverged(t, nodes, peersFor(nodes), clusterID, 60*time.Second)
	}
	if got := membershipFingerprint(t, nodes[0]); fmt.Sprint(got) != fmt.Sprint(before) {
		t.Fatalf("membership changed across phase restarts: %v != %v", got, before)
	}
	assertConverged(t, nodes, peersFor(nodes), clusterID, 90*time.Second)
}

// Task 4 item 2 (stale restore): force a follower to restore an older local
// snapshot and then replay newer log entries from the leader. RestoreCallback
// records the snapshot version so the assertion cannot be satisfied by log
// replay alone.
func TestTask4StaleSnapshotRestoreThenLogReplay(t *testing.T) {
	for _, pki := range task4PKIModes {
		for _, backend := range task4Backends {
			t.Run(task4Name(pki, backend), func(t *testing.T) {
				runStaleSnapshotRestore(t, pki, backend)
			})
		}
	}
}

func runStaleSnapshotRestore(t *testing.T, pki config.PKIMode, backend config.StorageBackendType) {
	t.Helper()
	clock := testutil.NewFakeClock(time.Now())
	restoredTerm := &atomic.Int64{}
	restoredIndex := &atomic.Int64{}
	restoreCalls := &atomic.Int32{}
	var callbackTarget *testNode
	store := newFakeKeyringStoreMode("", pki)
	nodes := newStoreCluster(t, 3, 0, store, func(i int, cfg *config.Config, opts *raft.NodeOptions) {
		cfg.Storage.Backend = backend
		cfg.TLS.PKIMode = pki
		cfg.Autopilot.Enabled = true
		cfg.Autopilot.CleanupDeadServers = false
		cfg.Autopilot.HeartbeatInterval = 100 * time.Millisecond
		cfg.Autopilot.DeadServerLastContactThreshold = 2 * time.Second
		cfg.Autopilot.MinQuorum = 1
		cfg.Autopilot.StabilizationTime = 100 * time.Millisecond
		cfg.Join.Interval = 50 * time.Millisecond
		cfg.Join.ReconcileTimeout = 5 * time.Second
		cfg.SnapshotThreshold = 1 << 20
		cfg.SnapshotInterval = time.Hour
		cfg.TrailingLogs = 1
		opts.ConfigureRotator = func(rc *keyring.RotatorConfig) {
			rc.NowFunc = clock.Now
			// Keep the leader's log intact so the restarted follower restores
			// its older snapshot and then replays newer entries instead of
			// receiving a fresh leader snapshot.
			rc.SnapshotNow = func() error { return nil }
		}
		if i == 1 {
			opts.RestoreCallback = func(context.Context) error {
				restoreCalls.Add(1)
				if callbackTarget != nil && callbackTarget.node != nil && callbackTarget.node.KeyringManager() != nil {
					if kr := callbackTarget.node.KeyringManager().CurrentKeyring(); kr != nil {
						restoredTerm.Store(int64(kr.Term))
						restoredIndex.Store(int64(kr.AppliedIndex))
					}
				}
				return nil
			}
		}
	})
	callbackTarget = nodes[1]
	startNodesConcurrently(t, nodes)
	waitClusterReady(t, nodes, 60*time.Second)
	clusterID := readClusterID(t, nodes[0])
	assertConverged(t, nodes, peersFor(nodes), clusterID, 60*time.Second)

	leader := leaderOf(t, nodes)
	var follower *testNode
	for _, n := range nodes {
		if n != leader {
			follower = n
			break
		}
	}
	applyKey(t, leader, "stale", "pre-snapshot", "present")
	waitForKV(t, nodes, "stale", "pre-snapshot", "present", 20*time.Second)
	stable := waitForNodePhase(t, leader, keyring.PhaseStable, 30*time.Second)

	// Snapshot the follower at the stable version, then stop it.
	forceSnapshot(t, follower)
	waitForCompaction(t, follower, 20*time.Second)
	if err := follower.node.Close(); err != nil {
		t.Fatalf("close follower: %v", err)
	}

	// Advance to STAGED. The stopped follower keeps the STAGED gate blocked;
	// the committed STAGED bundle is published with dual trust, which the
	// runtime refresh will use to reconnect the stale follower.
	clock.Advance(2 * time.Hour)
	staged := waitForNodePhase(t, leader, keyring.PhaseStaged, 60*time.Second)
	if staged.Term <= stable.Term {
		t.Fatalf("staged keyring = %+v", staged)
	}
	deadline := time.Now().Add(30 * time.Second)
	for {
		current := store.current()
		if current != nil && current.Phase() == keyring.PhaseStaged && current.CompareVersion(staged) >= 0 {
			break
		}
		if time.Now().After(deadline) {
			t.Fatal("STAGED bundle was not published")
		}
		time.Sleep(10 * time.Millisecond)
	}
	applyKey(t, leader, "stale", "post-snapshot", "replayed")
	waitForKV(t, []*testNode{leader}, "stale", "post-snapshot", "replayed", 20*time.Second)

	// Drop the follower's logs but keep its older snapshot, so restart must
	// restore that snapshot before the leader's newer entries are replayed.
	clearNodeLogs(t, follower)
	restoreCalls.Store(0)
	restoredTerm.Store(0)
	restoredIndex.Store(0)

	// Hide the newer Secret during restart so the follower preloads its older
	// cache; otherwise the newer Secret view would make the snapshot install a
	// no-op and the evidence vacuous.
	store.setNotFound(true)
	restartTestNode(t, follower)
	waitForRestoreCount(t, restoreCalls, 1, 30*time.Second)
	store.setNotFound(false)
	if got := restoredTerm.Load(); got != int64(stable.Term) {
		t.Fatalf("restored snapshot term = %d, want stale term %d", got, stable.Term)
	}
	if got := restoredIndex.Load(); got != int64(stable.AppliedIndex) {
		t.Fatalf("restored snapshot index = %d, want stale index %d", got, stable.AppliedIndex)
	}
	if restoredTerm.Load() >= int64(staged.Term) {
		t.Fatalf("restored snapshot was not stale: restored=%d staged=%d", restoredTerm.Load(), staged.Term)
	}
	waitClusterReady(t, []*testNode{follower}, 60*time.Second)
	kr := waitForKeyringAtLeast(t, follower, staged.Term, 60*time.Second)
	if kr.Term < staged.Term {
		t.Fatalf("follower did not replay newer keyring log entries: term=%d want>=%d", kr.Term, staged.Term)
	}
	waitForKV(t, []*testNode{follower}, "stale", "post-snapshot", "replayed", 30*time.Second)
	waitForKV(t, []*testNode{follower}, "stale", "pre-snapshot", "present", 30*time.Second)

	waitForAllNodesPhase(t, nodes, keyring.PhaseStable, 90*time.Second)
	final := waitForKeyringAtLeast(t, leader, staged.Term+1, 60*time.Second)
	if final.Term <= staged.Term {
		t.Fatalf("rotation did not advance after stale restore: %d", final.Term)
	}
	assertConverged(t, nodes, peersFor(nodes), clusterID, 90*time.Second)
}

func clearNodeLogs(t *testing.T, n *testNode) {
	t.Helper()
	backend, err := storage.OpenBackend(n.dir, nodeIDForNode(n), n.cfg.Storage, n.cfg.SnapshotRetain, n.cfg.RaftLogCacheSize, os.Stderr)
	if err != nil {
		t.Fatalf("open backend for log reset: %v", err)
	}
	defer func() {
		if err := backend.Close(); err != nil {
			t.Fatalf("close backend after log reset: %v", err)
		}
	}()
	first, err := backend.LogStore().FirstIndex()
	if err != nil {
		t.Fatalf("first index: %v", err)
	}
	last, err := backend.LogStore().LastIndex()
	if err != nil {
		t.Fatalf("last index: %v", err)
	}
	if last >= first && first > 0 {
		if err := backend.LogStore().DeleteRange(first, last+1); err != nil {
			t.Fatalf("delete logs: %v", err)
		}
	}
}

func nodeIDForNode(n *testNode) string {
	if n == nil {
		return ""
	}
	if n.node != nil && n.node.NodeID() != "" {
		return n.node.NodeID()
	}
	return n.cfg.NodeID
}

// Task 4 item 3: 1->3->5, direct 5->1 with highest-ordinal leadership, and
// 1->3 with retained PVCs. Verifies highest-first removal, tombstones, a
// fresh-snapshot application restore, exact membership, and no old-leader
// re-add.
func TestTask4ScaleMatrixAndRetainedPVCs(t *testing.T) {
	for _, pki := range task4PKIModes {
		for _, backend := range task4Backends {
			t.Run(task4Name(pki, backend), func(t *testing.T) {
				runScaleMatrix(t, pki, backend)
			})
		}
	}
}

func runScaleMatrix(t *testing.T, pki config.PKIMode, backend config.StorageBackendType) {
	t.Helper()
	restores := []*atomic.Int32{{}, {}, {}, {}, {}}
	nodes, store, source := newTask4Cluster(t, pki, backend, 5, true, func(i int, _ *config.Config, opts *raft.NodeOptions) {
		opts.RestoreCallback = func(context.Context) error {
			restores[i].Add(1)
			return nil
		}
	})
	initial := []discovery.Peer{peerForNode(0, nodes[0])}
	source.setPeers(initial...)
	startTestNode(t, nodes[0])
	waitClusterReady(t, nodes[:1], 60*time.Second)
	clusterID := readClusterID(t, nodes[0])
	assertConverged(t, nodes[:1], initial, clusterID, 60*time.Second)

	// 1 -> 3
	source.setPeers(peersFor(nodes[:3])...)
	startTestNode(t, nodes[1])
	startTestNode(t, nodes[2])
	waitNodeConfiguration(t, nodes[:3], 3, 60*time.Second)
	waitClusterReady(t, nodes[:3], 60*time.Second)
	assertConverged(t, nodes[:3], peersFor(nodes[:3]), clusterID, 60*time.Second)

	// 3 -> 5
	source.setPeers(peersFor(nodes)...)
	startTestNode(t, nodes[3])
	startTestNode(t, nodes[4])
	waitNodeConfiguration(t, nodes, 5, 60*time.Second)
	waitClusterReady(t, nodes, 60*time.Second)
	assertConverged(t, nodes, peersFor(nodes), clusterID, 60*time.Second)

	// Force the highest ordinal to lead before the direct 5 -> 1 shrink.
	transferLeadershipTo(t, leaderOf(t, nodes), nodes[4], nodeID(4))
	applyKey(t, nodes[4], "scale", "pre-snapshot", "kept")
	waitForKV(t, nodes, "scale", "pre-snapshot", "kept", 20*time.Second)

	source.setPeers(initial...)
	order := watchRemovalOrder(t, nodes[0], 1, 60*time.Second)
	wantOrder := []string{nodeID(4), nodeID(3), nodeID(2), nodeID(1)}
	if fmt.Sprint(order) != fmt.Sprint(wantOrder) {
		t.Fatalf("removal order = %v, want highest-first %v", order, wantOrder)
	}
	if ids := sortedConfigIDs(nodes[0]); len(ids) != 1 || ids[0] != nodeID(0) {
		t.Fatalf("after 5->1 servers = %v", ids)
	}
	survivor := leaderOf(t, nodes[:1])
	waitClusterReady(t, nodes[:1], 30*time.Second)
	// A command after the final configuration entry lets the FSM goroutine
	// observe the configuration index, which user snapshots require.
	applyKey(t, survivor, "scale", "settle", "config")
	waitForKV(t, nodes[:1], "scale", "settle", "config", 20*time.Second)
	assertConverged(t, nodes[:1], initial, clusterID, 60*time.Second)

	// Force a compacted snapshot on the survivor and append a marker that is
	// only in the log. Rejoining retained PVCs must restore the snapshot and
	// replay the marker.
	forceSnapshot(t, nodes[0])
	waitForCompaction(t, nodes[0], 20*time.Second)
	applyKey(t, nodes[0], "scale", "post-snapshot", "marker")
	waitForKV(t, nodes[:1], "scale", "post-snapshot", "marker", 20*time.Second)

	for _, n := range nodes[1:] {
		drainRemovedAndClose(t, n)
	}
	for _, n := range nodes[1:3] {
		restores[nodeIndex(nodes, n)].Store(0)
	}
	source.setPeers(peersFor(nodes[:3])...)
	restartTestNode(t, nodes[1])
	restartTestNode(t, nodes[2])
	waitNodeConfiguration(t, nodes[:3], 3, 60*time.Second)
	waitClusterReady(t, nodes[:3], 60*time.Second)
	assertConverged(t, nodes[:3], peersFor(nodes[:3]), clusterID, 60*time.Second)

	waitForKV(t, nodes[:3], "scale", "pre-snapshot", "kept", 30*time.Second)
	waitForKV(t, nodes[:3], "scale", "post-snapshot", "marker", 30*time.Second)
	if restores[1].Load()+restores[2].Load() == 0 {
		t.Fatal("rejoined retained PVCs did not restore from a snapshot")
	}
	if store.claims() != 1 {
		t.Fatalf("scale/rejoin performed another bootstrap claim: %d", store.claims())
	}
	if got := readClusterID(t, nodes[0]); got != clusterID {
		t.Fatalf("cluster identity changed after rejoin: %q != %q", got, clusterID)
	}
	if configContains(nodes[0], nodeID(4)) {
		t.Fatal("removed old leader was re-added")
	}
	if ids := sortedConfigIDs(nodes[0]); len(ids) != 3 {
		t.Fatalf("after retained-PVC rejoin servers = %v", ids)
	}
}

func nodeIndex(nodes []*testNode, target *testNode) int {
	for i, n := range nodes {
		if n == target {
			return i
		}
	}
	return -1
}
