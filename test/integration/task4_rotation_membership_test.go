package integration

import (
	"testing"
	"time"

	hraft "github.com/hashicorp/raft"

	raft "github.com/disaster37/go-raft"
	"github.com/disaster37/go-raft/config"
	"github.com/disaster37/go-raft/discovery"
	"github.com/disaster37/go-raft/keyring"
	"github.com/disaster37/go-raft/testutil"
)

func startTask4Desired(t *testing.T, nodes []*testNode, source *dynamicDesired, peers []discovery.Peer) string {
	t.Helper()
	source.setPeers(peers...)
	startTestNode(t, nodes[0])
	waitClusterReady(t, nodes[:1], 60*time.Second)
	clusterID := readClusterID(t, nodes[0])
	started := 1
	for i := 1; i < len(nodes); i++ {
		present := false
		for _, peer := range peers {
			if peer.ID == nodeID(i) {
				present = true
				break
			}
		}
		if present {
			startTestNode(t, nodes[i])
			started++
		}
	}
	if started > 1 {
		waitNodeConfiguration(t, nodes[:started], started, 60*time.Second)
		waitClusterReady(t, nodes[:started], 60*time.Second)
		assertConverged(t, nodes[:started], peers, clusterID, 60*time.Second)
	}
	return clusterID
}

// Task 4 item 4: scale down during STAGED and ACTIVE_DUAL, stop/heal a server
// across the STAGED acknowledgement and ACTIVE_DUAL prune gate, and cover
// non-voters plus a member addition that invalidates a satisfied gate.
func TestTask4ScaleDownDuringRotation(t *testing.T) {
	for _, pki := range task4PKIModes {
		t.Run(string(pki), func(t *testing.T) {
			t.Run("staged", func(t *testing.T) {
				runScaleDownDuringPhase(t, pki, true)
			})
			t.Run("active-dual", func(t *testing.T) {
				runScaleDownDuringPhase(t, pki, false)
			})
		})
	}
}

func runScaleDownDuringPhase(t *testing.T, pki config.PKIMode, staged bool) {
	t.Helper()
	clock := testutil.NewFakeClock(time.Now())
	gates := []*phaseGate{{}, {}, {}, {}}
	nodes, store, source := newTask4Cluster(t, pki, config.StorageBackendRaftBoltDB, 4, true, func(i int, _ *config.Config, opts *raft.NodeOptions) {
		gate := gates[i]
		opts.ConfigureRotator = func(rc *keyring.RotatorConfig) {
			gate.real = rc.Gate
			rc.Gate = gate
			rc.NowFunc = clock.Now
		}
	})
	clusterID := startTask4Desired(t, nodes, source, peersFor(nodes))
	applyKey(t, leaderOf(t, nodes), "membership", "before", "value")
	waitForKV(t, nodes, "membership", "before", "value", 20*time.Second)

	// Stop node 2 to hold the STAGED gate; in ACTIVE_DUAL mode all nodes stay
	// healthy and the gate holds the phase instead.
	if staged {
		if err := nodes[2].node.Close(); err != nil {
			t.Fatalf("close holder: %v", err)
		}
		nodes[2].node = nil
		setAllPhaseGates(gates, false, false)
	} else {
		setAllPhaseGates(gates, false, true)
	}
	clock.Advance(2 * time.Hour)
	waitForNodePhase(t, leaderOf(t, nodes), keyring.PhaseStaged, 60*time.Second)
	if !staged {
		waitForAllNodesPhase(t, nodes, keyring.PhaseActiveDual, 60*time.Second)
	}

	// Scale down node 3 while the rotation is held.
	source.setPeers(peersFor(nodes[:3])...)
	waitNodeConfiguration(t, nodes[:3], 3, 60*time.Second)
	closeNode(t, nodes[3])

	if staged {
		// Heal the stopped holder; it loads the published STAGED bundle and
		// the rotation completes with the two remaining voters.
		restartTestNode(t, nodes[2])
		waitClusterReady(t, nodes[:3], 60*time.Second)
	} else {
		setAllPhaseGates(gates, false, false)
	}
	waitForAllNodesPhase(t, nodes[:3], keyring.PhaseStable, 90*time.Second)
	assertConverged(t, nodes[:3], peersFor(nodes[:3]), clusterID, 60*time.Second)
	if store.claims() != 1 {
		t.Fatalf("scale down during rotation performed another bootstrap claim: %d", store.claims())
	}
	if configContains(nodes[0], nodeID(3)) {
		t.Fatal("removed node is still a voter")
	}
	if got := readClusterID(t, nodes[0]); got != clusterID {
		t.Fatalf("cluster identity changed: %q != %q", got, clusterID)
	}
}

func TestTask4StopHealAcrossRotationGates(t *testing.T) {
	for _, pki := range task4PKIModes {
		t.Run(string(pki), func(t *testing.T) {
			runStopHealAcrossGates(t, pki)
		})
	}
}

func runStopHealAcrossGates(t *testing.T, pki config.PKIMode) {
	t.Helper()
	clock := testutil.NewFakeClock(time.Now())
	controllers := make([]*activeStopController, 3)
	gates := make([]*activeStopGate, 3)
	var nodes []*testNode
	var source *dynamicDesired
	var store *fakeKeyringStore
	nodes, store, source = newTask4Cluster(t, pki, config.StorageBackendRaftBoltDB, 3, true, func(i int, _ *config.Config, opts *raft.NodeOptions) {
		opts.ConfigureRotator = func(rc *keyring.RotatorConfig) {
			if controllers[i] == nil {
				controllers[i] = newActiveStopController()
				gates[i] = &activeStopGate{real: rc.Gate, ctrl: controllers[i]}
			}
			rc.Gate = gates[i]
			rc.NowFunc = clock.Now
		}
	})
	clusterID := startTask4Desired(t, nodes, source, peersFor(nodes))
	applyKey(t, leaderOf(t, nodes), "membership", "stop-heal", "value")
	waitForKV(t, nodes, "membership", "stop-heal", "value", 20*time.Second)
	for _, ctrl := range controllers {
		ctrl.setTarget(nodes[2].node)
		ctrl.block.Store(true)
	}

	// Stop the follower before the STAGED acknowledgement.
	if err := nodes[2].node.Close(); err != nil {
		t.Fatalf("close follower: %v", err)
	}
	nodes[2].node = nil
	clock.Advance(2 * time.Hour)
	waitForNodePhase(t, leaderOf(t, nodes[:2]), keyring.PhaseStaged, 60*time.Second)

	// Heal it; it installs STAGED and the leader moves to ACTIVE_DUAL.
	restartTestNode(t, nodes[2])
	waitClusterReady(t, nodes[:3], 60*time.Second)
	for _, ctrl := range controllers {
		ctrl.setTarget(nodes[2].node)
	}
	waitForNodePhase(t, leaderOf(t, nodes), keyring.PhaseActiveDual, 60*time.Second)

	// The controller stops the follower only after it installed ACTIVE_DUAL,
	// which blocks the prune gate.
	waitAnyControllerStopped(t, controllers, 30*time.Second)
	nodes[2].node = nil
	waitForNodePhase(t, leaderOf(t, nodes[:2]), keyring.PhaseActiveDual, 30*time.Second)

	// Heal it and release the prune gate; the rotation completes.
	restartTestNode(t, nodes[2])
	waitClusterReady(t, nodes[:3], 60*time.Second)
	waitForNodePhase(t, nodes[2], keyring.PhaseActiveDual, 30*time.Second)
	assertConverged(t, nodes, peersFor(nodes), clusterID, 60*time.Second)
	for _, ctrl := range controllers {
		ctrl.block.Store(false)
	}
	waitForAllNodesPhase(t, nodes, keyring.PhaseStable, 90*time.Second)
	assertConverged(t, nodes, peersFor(nodes), clusterID, 60*time.Second)
	if store.claims() != 1 {
		t.Fatalf("stop/heal performed another bootstrap claim: %d", store.claims())
	}
}

func TestTask4NonVoterAndMemberAdditionGate(t *testing.T) {
	t.Run("non-voter-blocks", func(t *testing.T) {
		runNonVoterBlocksGate(t)
	})
	t.Run("addition-invalidates", func(t *testing.T) {
		runAdditionInvalidatesGate(t)
	})
}

func runNonVoterBlocksGate(t *testing.T) {
	t.Helper()
	clock := testutil.NewFakeClock(time.Now())
	nodes, _, source := newTask4Cluster(t, config.PKIModeSharedCA, config.StorageBackendRaftBoltDB, 4, true, func(_ int, _ *config.Config, opts *raft.NodeOptions) {
		opts.ConfigureRotator = func(rc *keyring.RotatorConfig) {
			rc.NowFunc = clock.Now
		}
	})
	peers := peersFor(nodes)
	peers[3].NonVoter = true
	clusterID := startTask4Desired(t, nodes, source, peers)
	cfg, err := nodes[0].node.GetConfiguration()
	if err != nil {
		t.Fatalf("configuration: %v", err)
	}
	foundNonVoter := false
	for _, srv := range cfg.Servers {
		if string(srv.ID) == nodeID(3) && srv.Suffrage == hraft.Nonvoter {
			foundNonVoter = true
		}
	}
	if !foundNonVoter {
		t.Fatalf("node-3 is not a non-voter: %+v", cfg.Servers)
	}

	// A stopped non-voter blocks the STAGED gate because the gate covers every
	// configured server, not only voters.
	if err := nodes[3].node.Close(); err != nil {
		t.Fatalf("close non-voter: %v", err)
	}
	nodes[3].node = nil
	clock.Advance(2 * time.Hour)
	waitForNodePhase(t, leaderOf(t, nodes[:3]), keyring.PhaseStaged, 60*time.Second)
	restartTestNode(t, nodes[3])
	waitClusterReady(t, nodes, 60*time.Second)
	waitForAllNodesPhase(t, nodes, keyring.PhaseStable, 90*time.Second)
	assertConverged(t, nodes, peers, clusterID, 60*time.Second)
}

func runAdditionInvalidatesGate(t *testing.T) {
	t.Helper()
	clock := testutil.NewFakeClock(time.Now())
	addedPeer := discovery.Peer{ID: nodeID(3), Address: "", NonVoter: true}
	gates := make([]*additionGate, 4)
	var nodes []*testNode
	var source *dynamicDesired
	nodes, _, source = newTask4Cluster(t, config.PKIModeSharedCA, config.StorageBackendRaftBoltDB, 4, true, func(i int, cfg *config.Config, opts *raft.NodeOptions) {
		if i == 3 {
			addedPeer.Address = cfg.BindAddr
		}
		opts.ConfigureRotator = func(rc *keyring.RotatorConfig) {
			if gates[i] == nil {
				gates[i] = newAdditionGate(rc.Gate, source, nodes[0], addedPeer)
			}
			rc.Gate = gates[i]
			rc.NowFunc = clock.Now
		}
	})
	clusterID := startTask4Desired(t, nodes, source, peersFor(nodes[:3]))
	clock.Advance(2 * time.Hour)

	// The gate is satisfied for the three existing voters; the hook adds a
	// fourth non-voter before allowing the transition.
	waitForNodePhase(t, leaderOf(t, nodes[:3]), keyring.PhaseStaged, 60*time.Second)
	waitDesiredContains(t, source, nodeID(3), 30*time.Second)
	startTestNode(t, nodes[3])
	waitNodeConfiguration(t, nodes, 4, 60*time.Second)
	waitClusterReady(t, nodes, 60*time.Second)
	waitForAllNodesPhase(t, nodes, keyring.PhaseStable, 90*time.Second)

	peers := peersFor(nodes)
	peers[3].NonVoter = true
	assertConverged(t, nodes, peers, clusterID, 60*time.Second)
	if !configContains(nodes[0], nodeID(3)) {
		t.Fatal("newly added non-voter is missing after rotation")
	}
	if ids := sortedConfigIDs(nodes[0]); len(ids) != 4 {
		t.Fatalf("configuration after addition = %v", ids)
	}
}
