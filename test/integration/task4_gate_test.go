package integration

import (
	"context"
	"testing"
	"time"

	"github.com/disaster37/go-raft/autopilot"
	"github.com/disaster37/go-raft/config"
	"github.com/disaster37/go-raft/keyring"
)

// Task 4 focused gate cases: the exact (Term, AppliedIndex, Digest) gate must
// block wrong digests, install errors, absent echoes, and non-voter laggards.
func TestTask4ExactGateCases(t *testing.T) {
	for _, mode := range task4PKIModes {
		t.Run(string(mode), func(t *testing.T) {
			runExactGateCases(t, mode)
		})
	}
}

func waitGate(t *testing.T, node *testNode, kr *keyring.TLSKeyring, digest string, want bool, timeout time.Duration) {
	t.Helper()
	deadline := time.Now().Add(timeout)
	for time.Now().Before(deadline) {
		if ok, err := node.node.KeyringInstalled(context.Background(), kr, digest); err == nil && ok == want {
			return
		}
		time.Sleep(20 * time.Millisecond)
	}
	t.Fatalf("gate did not become %v", want)
}

func runExactGateCases(t *testing.T, mode config.PKIMode) {
	t.Helper()
	nodes, _, source := newTask4Cluster(t, mode, config.StorageBackendRaftBoltDB, 3, true, noRotation)
	clusterID := startTask4Desired(t, nodes, source, peersFor(nodes))
	leader := leaderOf(t, nodes)
	kr := leader.node.KeyringManager().CurrentKeyring()
	digest, err := kr.CanonicalDigest(clusterID)
	if err != nil {
		t.Fatal(err)
	}
	waitGate(t, leader, kr, digest, true, 30*time.Second)

	if ok, err := leader.node.KeyringInstalled(context.Background(), kr, "wrong-digest"); err != nil || ok {
		t.Fatalf("wrong digest allowed the gate: ok=%v err=%v", ok, err)
	}

	// A remote install error blocks even when the exact version matches.
	follower := firstFollower(t, nodes)
	ap := leader.node.Autopilot()
	if ap == nil {
		t.Fatal("leader has no autopilot")
	}
	echo, ok := ap.InstalledState(follower.node.NodeID())
	if !ok {
		t.Fatal("follower echo is missing")
	}
	echo.KeyringInstallError = "cache unavailable"
	ap.RecordEcho(echo)
	if ok, err := leader.node.KeyringInstalled(context.Background(), kr, digest); err != nil || ok {
		t.Fatalf("install error allowed the gate: ok=%v err=%v", ok, err)
	}
	echo.KeyringInstallError = ""
	ap.RecordEcho(echo)
	waitGate(t, leader, kr, digest, true, 10*time.Second)

	// Add a non-voter that has not echoed yet. The gate covers every
	// configured server, so absence must block; a matching echo then allows it.
	if err := leader.node.AddNonvoter("ghost", "127.0.0.1:1", 5*time.Second); err != nil {
		t.Fatalf("add non-voter: %v", err)
	}
	deadline := time.Now().Add(20 * time.Second)
	for {
		cfg, err := leader.node.GetConfiguration()
		if err == nil {
			found := false
			for _, srv := range cfg.Servers {
				if string(srv.ID) == "ghost" {
					found = true
				}
			}
			if found {
				break
			}
		}
		if time.Now().After(deadline) {
			t.Fatal("non-voter was not added to the configuration")
		}
		time.Sleep(20 * time.Millisecond)
	}
	if ok, err := leader.node.KeyringInstalled(context.Background(), kr, digest); err != nil || ok {
		t.Fatalf("absent non-voter allowed the gate: ok=%v err=%v", ok, err)
	}
	ghost := autopilot.EchoUpdate{
		NodeID:            "ghost",
		InstalledTerm:     kr.Term,
		InstalledLogIndex: kr.AppliedIndex,
		InstalledDigest:   digest,
	}
	ap.RecordEcho(ghost)
	waitGate(t, leader, kr, digest, true, 10*time.Second)
	ghost.KeyringInstallError = "install failed"
	ap.RecordEcho(ghost)
	if ok, err := leader.node.KeyringInstalled(context.Background(), kr, digest); err != nil || ok {
		t.Fatalf("non-voter install error allowed the gate: ok=%v err=%v", ok, err)
	}
	ghost.KeyringInstallError = ""
	ghost.InstalledDigest = "wrong"
	ap.RecordEcho(ghost)
	if ok, err := leader.node.KeyringInstalled(context.Background(), kr, digest); err != nil || ok {
		t.Fatalf("non-voter wrong digest allowed the gate: ok=%v err=%v", ok, err)
	}
	ghost.InstalledDigest = digest
	ap.RecordEcho(ghost)
	waitGate(t, leader, kr, digest, true, 10*time.Second)
}
