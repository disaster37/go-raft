package integration

import (
	"fmt"
	"testing"
	"time"

	raft "github.com/disaster37/go-raft"
	"github.com/disaster37/go-raft/config"
	"github.com/disaster37/go-raft/keyring"
	"github.com/disaster37/go-raft/testutil"
)

// Task 4 item 5: replace an empty follower PVC and an empty ordinal-0 PVC
// during STAGED and ACTIVE_DUAL. The replacement must never bootstrap a second
// cluster and must restore both application data and the installed keyring.
func TestTask4ReplaceEmptyPVCsDuringRotation(t *testing.T) {
	for _, pki := range task4PKIModes {
		for _, backend := range task4Backends {
			for _, phase := range []string{"staged", "active-dual"} {
				for _, target := range []string{"follower", "ordinal-0"} {
					t.Run(fmt.Sprintf("%s/%s/%s", task4Name(pki, backend), phase, target), func(t *testing.T) {
						runReplaceEmptyPVC(t, pki, backend, phase == "active-dual", target == "ordinal-0")
					})
				}
			}
		}
	}
}

func runReplaceEmptyPVC(t *testing.T, pki config.PKIMode, backend config.StorageBackendType, activeDual, ordinalZero bool) {
	t.Helper()
	clock := testutil.NewFakeClock(time.Now())
	gates := []*phaseGate{{}, {}, {}}
	nodes, store, source := newTask4Cluster(t, pki, backend, 3, true, func(i int, _ *config.Config, opts *raft.NodeOptions) {
		gate := gates[i]
		opts.ConfigureRotator = func(rc *keyring.RotatorConfig) {
			gate.real = rc.Gate
			rc.Gate = gate
			rc.NowFunc = clock.Now
		}
	})
	clusterID := startTask4Desired(t, nodes, source, peersFor(nodes))
	identityBefore := store.clusterIdentity()
	claimsBefore := store.claims()
	applyKey(t, leaderOf(t, nodes), "pvc", "marker", "restored")
	waitForKV(t, nodes, "pvc", "marker", "restored", 20*time.Second)

	clock.Advance(2 * time.Hour)
	if activeDual {
		setAllPhaseGates(gates, false, true)
		waitForNodePhase(t, leaderOf(t, nodes), keyring.PhaseActiveDual, 60*time.Second)
		waitForAllNodesPhase(t, nodes, keyring.PhaseActiveDual, 60*time.Second)
	} else {
		setAllPhaseGates(gates, true, false)
		waitForNodePhase(t, leaderOf(t, nodes), keyring.PhaseStaged, 60*time.Second)
		waitForAllNodesPhase(t, nodes, keyring.PhaseStaged, 60*time.Second)
	}
	held := leaderOf(t, nodes).node.KeyringManager().CurrentKeyring()
	if held == nil {
		t.Fatal("held keyring is missing")
	}

	targetIdx := 0
	if !ordinalZero {
		leader := leaderOf(t, nodes)
		targetIdx = -1
		for i, n := range nodes {
			if n != leader {
				targetIdx = i
				break
			}
		}
		if targetIdx < 0 {
			t.Fatal("no follower available for PVC replacement")
		}
	}
	target := nodes[targetIdx]

	if err := target.node.Close(); err != nil {
		t.Fatalf("close target: %v", err)
	}
	wipeNodeState(t, target)
	restartTestNode(t, target)
	waitClusterReady(t, []*testNode{target}, 90*time.Second)
	waitForNodePhase(t, target, held.Phase(), 90*time.Second)
	kr := waitForKeyringAtLeast(t, target, held.Term, 60*time.Second)
	if kr.Term != held.Term || kr.AppliedIndex != held.AppliedIndex || kr.ActiveKeyID != held.ActiveKeyID {
		t.Fatalf("replacement keyring = term=%d index=%d active=%s, want term=%d index=%d active=%s",
			kr.Term, kr.AppliedIndex, kr.ActiveKeyID, held.Term, held.AppliedIndex, held.ActiveKeyID)
	}
	waitForKV(t, []*testNode{target}, "pvc", "marker", "restored", 30*time.Second)

	if got := readClusterID(t, nodes[0]); got != clusterID {
		t.Fatalf("cluster identity changed after PVC replacement: %q != %q", got, clusterID)
	}
	for _, n := range nodes {
		if got := readClusterID(t, n); got != clusterID {
			t.Fatalf("node %s cluster id %q != %q", n.addr, got, clusterID)
		}
	}
	if got := store.claims(); got != claimsBefore {
		t.Fatalf("PVC replacement performed another bootstrap claim: %d != %d", got, claimsBefore)
	}
	identityAfter := store.clusterIdentity()
	if identityAfter.ClusterID != identityBefore.ClusterID || identityAfter.BootstrapState != identityBefore.BootstrapState {
		t.Fatalf("store identity changed after PVC replacement: %+v != %+v", identityAfter, identityBefore)
	}
	assertConverged(t, nodes, peersFor(nodes), clusterID, 90*time.Second)

	setAllPhaseGates(gates, false, false)
	waitForAllNodesPhase(t, nodes, keyring.PhaseStable, 90*time.Second)
	assertConverged(t, nodes, peersFor(nodes), clusterID, 90*time.Second)
}
