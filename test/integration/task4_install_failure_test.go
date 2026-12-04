package integration

import (
	"context"
	"path/filepath"
	"testing"
	"time"

	raft "github.com/disaster37/go-raft"
	"github.com/disaster37/go-raft/config"
	"github.com/disaster37/go-raft/keyring"
	"github.com/disaster37/go-raft/testutil"
)

// Task 4 item 7: a cache/install failure keeps the previous provider active
// (so the old dual-trust view still serves the full mesh), makes readiness and
// raft_ready false, and blocks both the local and remote installation gates.
// The one-second retry loop must heal after the cache is repaired.
func TestTask4InstallFailureBlocksGatesAndRecovers(t *testing.T) {
	for _, mode := range task4PKIModes {
		t.Run(string(mode), func(t *testing.T) {
			t.Run("local-gate", func(t *testing.T) {
				runInstallFailure(t, mode, true)
			})
			t.Run("remote-gate", func(t *testing.T) {
				runInstallFailure(t, mode, false)
			})
		})
	}
}

func runInstallFailure(t *testing.T, mode config.PKIMode, targetLeader bool) {
	t.Helper()
	clock := testutil.NewFakeClock(time.Now())
	gates := []*phaseGate{{}, {}, {}}
	nodes, store, source := newTask4Cluster(t, mode, config.StorageBackendRaftBoltDB, 3, true, func(i int, _ *config.Config, opts *raft.NodeOptions) {
		gate := gates[i]
		opts.ConfigureRotator = func(rc *keyring.RotatorConfig) {
			gate.real = rc.Gate
			rc.Gate = gate
			rc.NowFunc = clock.Now
		}
	})
	clusterID := startTask4Desired(t, nodes, source, peersFor(nodes))
	applyKey(t, leaderOf(t, nodes), "install-failure", "before", "present")
	waitForKV(t, nodes, "install-failure", "before", "present", 20*time.Second)

	// Hold the rotation at STAGED so every node has durably installed the
	// dual-trust view before the broken node attempts ACTIVE_DUAL.
	clock.Advance(2 * time.Hour)
	setAllPhaseGates(gates, true, false)
	staged := waitForNodePhase(t, leaderOf(t, nodes), keyring.PhaseStaged, 60*time.Second)
	waitForAllNodesPhase(t, nodes, keyring.PhaseStaged, 60*time.Second)

	var target, healthy *testNode
	if targetLeader {
		target = leaderOf(t, nodes)
		for _, n := range nodes {
			if n != target {
				healthy = n
				break
			}
		}
	} else {
		target = firstFollower(t, nodes)
		healthy = leaderOf(t, nodes)
	}
	heal := breakKeyringCache(t, filepath.Join(target.dir, "tls"))
	defer heal()
	setAllPhaseGates(gates, false, false)

	// The healthy members advance to ACTIVE_DUAL while the target fails its
	// durable installation and remains on the previous STAGED provider.
	activeDual := waitForNodePhase(t, healthy, keyring.PhaseActiveDual, 60*time.Second)
	waitForInstallError(t, target, 60*time.Second)

	current := target.node.KeyringManager().CurrentKeyring()
	if current == nil || current.Phase() != keyring.PhaseStaged {
		t.Fatalf("failed install replaced the previous provider: %+v", current)
	}
	if current.CompareVersion(staged) < 0 {
		t.Fatalf("previous provider regressed: %d < %d", current.Term, staged.Term)
	}
	// The previous STAGED view already trusts the new key, so the full mesh is
	// still connected while the install is broken.
	assertFullMeshTLS(t, nodes)

	if target.node.IsCleanState() {
		t.Fatal("node reported clean state after a failed keyring install")
	}
	waitMetric(t, target.registry, "raft_ready", nil, 0, 5*time.Second)
	waitMetricGreater(t, target.registry, "raft_tls_keyring_install_failures_total", nil, 0, 5*time.Second)

	// Both the local (leader's own view) and remote (target echo) gate checks
	// must block the ACTIVE_DUAL -> prune transition.
	digest, err := activeDual.CanonicalDigest(clusterID)
	if err != nil {
		t.Fatal(err)
	}
	leader := leaderOf(t, nodes)
	if ok, gateErr := leader.node.KeyringInstalled(context.Background(), activeDual, digest); gateErr != nil || ok {
		t.Fatalf("gate allowed a failed install: ok=%v err=%v", ok, gateErr)
	}
	waitMetricGreater(t, leader.registry, "raft_tls_keyring_gate_blockers", nil, 0, 10*time.Second)
	if current := store.current(); current != nil && current.Phase() == keyring.PhaseStable {
		t.Fatalf("rotation pruned while an install was failing: %+v", current)
	}

	// Raft itself is healthy: a write still commits everywhere even though the
	// keyring gate is blocked.
	applyKey(t, leader, "install-failure", "during", "write")
	waitForKV(t, nodes, "install-failure", "during", "write", 30*time.Second)

	heal()
	waitForAllNodesPhase(t, nodes, keyring.PhaseStable, 120*time.Second)
	final := waitForKeyringAtLeast(t, leader, activeDual.Term+1, 60*time.Second)
	if final.Term <= activeDual.Term {
		t.Fatalf("rotation did not complete after retry: %d <= %d", final.Term, activeDual.Term)
	}
	if target.node.KeyringManager().InstallError() != "" {
		t.Fatalf("install error was not cleared: %s", target.node.KeyringManager().InstallError())
	}
	assertConverged(t, nodes, peersFor(nodes), clusterID, 90*time.Second)
}
