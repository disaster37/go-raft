package integration

import (
	"context"
	"fmt"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	raft "github.com/disaster37/go-raft"
	"github.com/disaster37/go-raft/config"
	"github.com/disaster37/go-raft/fsm"
	"github.com/disaster37/go-raft/keyring"
	"github.com/disaster37/go-raft/testutil"
)

// Task 4 item 11: membership changes, key rotation, writes, selected restarts,
// snapshots, and snapshot restore all overlap under -race. After the churn is
// stopped the full cluster must converge with no ghost voters.
func TestTask4ConcurrentLifecycleConverges(t *testing.T) {
	for _, mode := range task4PKIModes {
		for _, backend := range task4Backends {
			t.Run(task4Name(mode, backend), func(t *testing.T) {
				runConcurrentLifecycle(t, mode, backend)
			})
		}
	}
}

func findLeader(nodes []*testNode) *testNode {
	for _, n := range nodes {
		if n != nil && n.node != nil && n.node.IsLeader() {
			return n
		}
	}
	return nil
}

func runConcurrentLifecycle(t *testing.T, mode config.PKIMode, backend config.StorageBackendType) {
	t.Helper()
	clock := testutil.NewFakeClock(time.Now())
	restores := make([]atomic.Int32, 5)
	nodes, store, source := newTask4Cluster(t, mode, backend, 5, true, func(i int, cfg *config.Config, opts *raft.NodeOptions) {
		cfg.TLS.RotationPeriod = time.Hour
		cfg.TLS.RotationCheckInterval = 50 * time.Millisecond
		cfg.SnapshotInterval = 200 * time.Millisecond
		cfg.SnapshotThreshold = 20
		cfg.SnapshotRetain = 1
		cfg.ApplyTimeout = time.Second
		cfg.Join.Interval = 50 * time.Millisecond
		opts.ConfigureRotator = func(rc *keyring.RotatorConfig) {
			rc.NowFunc = clock.Now
		}
		opts.RestoreCallback = func(context.Context) error {
			restores[i].Add(1)
			return nil
		}
	})
	clusterID := startTask4Desired(t, nodes, source, peersFor(nodes))
	applyKey(t, leaderOf(t, nodes), "concurrent", "initial", "value")
	waitForKV(t, nodes, "concurrent", "initial", "value", 30*time.Second)

	// A clock ticker drives repeated real rotations while the writer,
	// membership churn, restarts, and snapshots overlap.
	rotationStop := make(chan struct{})
	rotationDone := make(chan struct{})
	go func() {
		defer close(rotationDone)
		ticker := time.NewTicker(250 * time.Millisecond)
		defer ticker.Stop()
		for {
			select {
			case <-rotationStop:
				return
			case <-ticker.C:
				clock.Advance(2 * time.Hour)
			}
		}
	}()

	// Node 0 is never restarted or wiped, so the writer goroutine can use a
	// stable pointer while the main goroutine churns other nodes.
	writerNode := nodes[0].node
	stop := make(chan struct{})
	var writers sync.WaitGroup
	writers.Add(1)
	go func() {
		defer writers.Done()
		sequence := 0
		for {
			select {
			case <-stop:
				return
			default:
			}
			sequence++
			ctx, cancel := context.WithTimeout(context.Background(), time.Second)
			_, _ = writerNode.ApplyCommand(ctx, fsm.KindSet, fsm.KVEntry{
				Bucket: "concurrent",
				Key:    fmt.Sprintf("write-%d", sequence),
				Value:  []byte("ok"),
			})
			cancel()
			time.Sleep(10 * time.Millisecond)
		}
	}()

	// Selected restarts while the real rotation loop runs.
	for i := 0; i < 2; i++ {
		target := nodes[1+i%2]
		closeNode(t, target)
		restartAndWait(t, target, 60*time.Second)
	}
	waitForAllNodesPhase(t, nodes, keyring.PhaseStable, 90*time.Second)

	// Live membership churn 5 -> 3 -> 5 with writes and rotation continuing.
	source.setPeers(peersFor(nodes[:3])...)
	waitNodeConfiguration(t, nodes[:3], 3, 60*time.Second)
	source.setPeers(peersFor(nodes)...)
	waitNodeConfiguration(t, nodes, 5, 60*time.Second)

	// Empty PVC restore while another rotation may be in flight.
	leader := leaderOf(t, nodes)
	forceSnapshot(t, leader)
	waitForCompaction(t, leader, 30*time.Second)
	leader = leaderOf(t, nodes)
	target := nodes[1]
	for _, n := range nodes[1:] {
		if n != leader && n.node != nil {
			target = n
			break
		}
	}
	targetIndex := 1
	for i, n := range nodes {
		if n == target {
			targetIndex = i
		}
	}
	restores[targetIndex].Store(0)
	closeNode(t, target)
	wipeNodeState(t, target)
	restartTestNode(t, target)
	waitClusterReady(t, []*testNode{target}, 90*time.Second)
	waitForRestoreCount(t, &restores[targetIndex], 1, 60*time.Second)

	close(rotationStop)
	<-rotationDone
	close(stop)
	writers.Wait()

	source.setPeers(peersFor(nodes)...)
	for _, n := range nodes {
		if n.node == nil {
			restartTestNode(t, n)
		}
	}
	waitClusterReady(t, nodes, 90*time.Second)
	waitForAllNodesPhase(t, nodes, keyring.PhaseStable, 120*time.Second)
	assertConverged(t, nodes, peersFor(nodes), clusterID, 120*time.Second)

	applyKey(t, leaderOf(t, nodes), "concurrent", "final", "value")
	waitForKV(t, nodes, "concurrent", "final", "value", 30*time.Second)
	if got := store.claims(); got != 1 {
		t.Fatalf("concurrent lifecycle performed another bootstrap claim: %d", got)
	}
	if got := readClusterID(t, nodes[0]); got != clusterID {
		t.Fatalf("concurrent lifecycle changed the cluster identity: %q != %q", got, clusterID)
	}
	totalRestores := int32(0)
	for i := range restores {
		totalRestores += restores[i].Load()
	}
	if totalRestores == 0 {
		t.Fatal("no snapshot restore was observed")
	}
}
