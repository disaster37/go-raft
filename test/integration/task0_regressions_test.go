package integration

import (
	"context"
	"errors"
	"os"
	"path/filepath"
	"testing"
	"time"

	raft "github.com/disaster37/go-raft"
	"github.com/disaster37/go-raft/config"
	"github.com/disaster37/go-raft/discovery"
	"github.com/disaster37/go-raft/keyring"
	"github.com/disaster37/go-raft/testutil"
)

// A node that restarts after the Raft STAGED commit but before the STAGED
// bundle is published must converge once publication recovers, without a
// second restart and without regressing its FSM.
func TestRestartedNodeBetweenStagedCommitAndPublicationConverges(t *testing.T) {
	store := newFakeKeyringStore("")
	gate := &denyGate{}
	clock := testutil.NewFakeClock(time.Now())
	nodes := newStoreCluster(t, 3, 3, store, func(_ int, cfg *config.Config, opts *raft.NodeOptions) {
		cfg.TLS.RotationPeriod = time.Hour
		opts.ConfigureRotator = func(rc *keyring.RotatorConfig) {
			rc.Gate = gate
			rc.NowFunc = clock.Now
		}
	})

	deadline := time.Now().Add(10 * time.Second)
	for len(store.published()) == 0 {
		if time.Now().After(deadline) {
			t.Fatal("initial settled bundle was never published")
		}
		time.Sleep(20 * time.Millisecond)
	}

	leader := leaderOf(t, nodes)
	var follower *testNode
	for _, node := range nodes {
		if node != leader {
			follower = node
			break
		}
	}
	if follower == nil {
		t.Fatal("no follower found")
	}

	// Stop a follower before the staged commit. Its durable secret/cache
	// remains the old single-key state.
	if err := follower.node.Close(); err != nil {
		t.Fatal(err)
	}

	store.setPublishError(errors.New("secret write outage"))
	clock.Advance(2 * time.Hour)
	staged := waitForKeyringPhase(t, leader, keyring.PhaseStaged, 30*time.Second)
	if staged.AppliedIndex == 0 {
		t.Fatal("staged keyring has no exact committed index")
	}
	if current := store.current(); current != nil && current.CompareVersion(staged) >= 0 {
		t.Fatal("STAGED committed state was published despite the injected outage")
	}

	// Restart the stopped follower while publication is still failing. This is
	// the R1 window: it only has the old single-key transport view.
	if err := tryRestartNode(follower); err != nil {
		t.Fatalf("restart follower during publication outage: %v", err)
	}

	// Heal the store. The leader republishes the exact committed STAGED state
	// and the restarted follower installs it through the runtime refresh.
	store.setPublishError(nil)
	deadline = time.Now().Add(30 * time.Second)
	for {
		current := store.current()
		if current != nil && current.Phase() == keyring.PhaseStaged && current.CompareVersion(staged) >= 0 {
			break
		}
		if time.Now().After(deadline) {
			t.Fatal("STAGED bundle was not republished after recovery")
		}
		time.Sleep(20 * time.Millisecond)
	}
	deadline = time.Now().Add(30 * time.Second)
	for {
		manager := follower.node.KeyringManager()
		if manager != nil {
			current := manager.CurrentKeyring()
			if current != nil && current.CompareVersion(staged) >= 0 && manager.InstallError() == "" {
				break
			}
		}
		if time.Now().After(deadline) {
			t.Fatal("restarted follower did not install the published STAGED state")
		}
		time.Sleep(20 * time.Millisecond)
	}
	waitCtx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()
	if err := follower.node.WaitForCleanState(waitCtx); err != nil {
		t.Fatalf("restarted follower did not become ready after publication: %v", err)
	}

	// Complete the rotation and verify the whole cluster converges without a
	// second restart.
	gate.setAllowed(true)
	rotateDeadline := time.Now().Add(60 * time.Second)
	for {
		completed := false
		for _, node := range nodes {
			if manager := node.node.KeyringManager(); manager != nil {
				current := manager.CurrentKeyring()
				if current != nil && current.Term > staged.Term && current.Phase() == keyring.PhaseStable {
					completed = true
					break
				}
			}
		}
		if completed {
			break
		}
		if time.Now().After(rotateDeadline) {
			t.Fatal("rotation did not complete after the gate was released")
		}
		time.Sleep(20 * time.Millisecond)
	}
	desired := make([]discovery.Peer, len(nodes))
	for i, node := range nodes {
		desired[i] = discovery.Peer{ID: nodeID(i), Address: node.addr}
	}
	raw, err := os.ReadFile(filepath.Join(nodes[0].dir, "cluster-id"))
	if err != nil {
		t.Fatal(err)
	}
	assertConverged(t, nodes, desired, string(raw), 60*time.Second)
	if current := leader.node.KeyringManager().CurrentKeyring(); current == nil || current.Term <= staged.Term {
		t.Fatalf("rotation did not advance past STAGED: %+v", current)
	}
}
