package integration

import (
	"context"
	"fmt"
	"os"
	"path/filepath"
	"sort"
	"sync"
	"testing"
	"time"

	hraft "github.com/hashicorp/raft"

	raft "github.com/disaster37/go-raft"
	"github.com/disaster37/go-raft/config"
	"github.com/disaster37/go-raft/discovery"
	"github.com/disaster37/go-raft/fsm"
)

// dynamicDesired is a mutable DesiredPeerSource used to emulate live
// StatefulSet spec.replicas changes without changing static pod config.
type dynamicDesired struct {
	mu         sync.Mutex
	peers      []discovery.Peer
	all        []discovery.Peer
	generation int64
	fail       error
}

func (d *dynamicDesired) set(ids ...string) {
	d.mu.Lock()
	defer d.mu.Unlock()
	d.generation++
	peers := make([]discovery.Peer, 0, len(ids))
	for _, peer := range d.all {
		for _, id := range ids {
			if peer.ID == id {
				peers = append(peers, peer)
			}
		}
	}
	d.peers = peers
}

func (d *dynamicDesired) add(peer discovery.Peer) {
	d.mu.Lock()
	defer d.mu.Unlock()
	for i := range d.all {
		if d.all[i].ID == peer.ID {
			d.all[i] = peer
			return
		}
	}
	d.all = append(d.all, peer)
	d.peers = append(d.peers, peer)
	d.generation++
}

func (d *dynamicDesired) setPeers(peers ...discovery.Peer) {
	d.mu.Lock()
	defer d.mu.Unlock()
	d.generation++
	d.all = append([]discovery.Peer(nil), peers...)
	d.peers = append([]discovery.Peer(nil), peers...)
}

func (d *dynamicDesired) failWith(err error) {
	d.mu.Lock()
	d.fail = err
	d.mu.Unlock()
}

// setPeersAndFail changes the desired view and makes every subsequent read
// fail in one critical section. The pending desired view must never become
// visible without the accompanying API/DNS failure.
func (d *dynamicDesired) setPeersAndFail(err error, peers ...discovery.Peer) {
	d.mu.Lock()
	defer d.mu.Unlock()
	d.generation++
	d.all = append([]discovery.Peer(nil), peers...)
	d.peers = append([]discovery.Peer(nil), peers...)
	d.fail = err
}

func (d *dynamicDesired) clearFailure() {
	d.mu.Lock()
	d.fail = nil
	d.mu.Unlock()
}

func (d *dynamicDesired) view() ([]discovery.Peer, int64) {
	d.mu.Lock()
	defer d.mu.Unlock()
	return append([]discovery.Peer(nil), d.peers...), d.generation
}

func (d *dynamicDesired) ResolveDesiredPeers(context.Context) ([]discovery.Peer, int64, error) {
	d.mu.Lock()
	defer d.mu.Unlock()
	if d.fail != nil {
		return nil, d.generation, d.fail
	}
	out := append([]discovery.Peer(nil), d.peers...)
	canonical, err := discovery.CanonicalPeers(out)
	if err != nil {
		return nil, d.generation, err
	}
	return canonical, d.generation, nil
}

func waitNodeConfiguration(t *testing.T, nodes []*testNode, want int, timeout time.Duration) hraft.Configuration {
	t.Helper()
	deadline := time.Now().Add(timeout)
	var last hraft.Configuration
	for time.Now().Before(deadline) {
		allMatched := true
		sawNode := false
		for _, n := range nodes {
			if n == nil || n.node == nil || n.node.RawRaft() == nil {
				continue
			}
			sawNode = true
			cfg, err := n.node.GetConfiguration()
			if err != nil {
				allMatched = false
				break
			}
			last = cfg
			if len(cfg.Servers) != want {
				allMatched = false
				break
			}
		}
		if sawNode && allMatched {
			return last
		}
		time.Sleep(50 * time.Millisecond)
	}
	t.Fatalf("configuration did not reach %d servers on every node: %+v", want, last)
	return last
}

func TestStatefulSetReplicasOnlyScaleDownAndRetainedPVCRejoin(t *testing.T) {
	for _, backend := range []config.StorageBackendType{config.StorageBackendRaftBoltDB, config.StorageBackendSharedBolt} {
		t.Run(string(backend), func(t *testing.T) {
			source := &dynamicDesired{}
			known := make([]discovery.Peer, 3)
			nodes := newTestClusterWithConfig(t, 3, 1, true, false, func(i int, cfg *config.Config, opts *raft.NodeOptions) {
				cfg.Storage.Backend = backend
				cfg.Join.Interval = 50 * time.Millisecond
				cfg.Join.ReconcileTimeout = 5 * time.Second
				cfg.Autopilot.CleanupDeadServers = false
				opts.DesiredPeers = source
				known[i] = discovery.Peer{ID: nodeID(i), Address: cfg.BindAddr}
				if i == 0 {
					source.setPeers(known[0])
				}
			})
			leader := leaderOf(t, nodes[:1])
			waitNodeConfiguration(t, nodes[:1], 1, 10*time.Second)
			_ = leader

			source.setPeers(known...)
			startTestNode(t, nodes[1])
			startTestNode(t, nodes[2])
			cfg := waitNodeConfiguration(t, nodes, 3, 30*time.Second)
			if len(cfg.Servers) != 3 {
				t.Fatalf("servers = %+v", cfg.Servers)
			}
			waitCtx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
			defer cancel()
			for _, n := range nodes {
				if err := n.node.WaitForCleanState(waitCtx); err != nil {
					t.Fatalf("node %s clean state: %v", n.node.NodeID(), err)
				}
			}
			leader = leaderOf(t, nodes)
			if _, err := leader.node.ApplyCommand(context.Background(), fsm.KindSet, fsm.KVEntry{Bucket: "b", Key: "scale", Value: []byte("v")}); err != nil {
				t.Fatalf("apply: %v", err)
			}
			clusterIDs := captureClusterIDs(t, nodes)

			// Restart the leader before scaling; ordinary restart must not
			// change membership.
			_ = leader.node.Close()
			restartTestNode(t, leader)
			if err := leader.node.WaitForCleanState(waitCtx); err != nil {
				t.Fatalf("restarted leader clean state: %v", err)
			}
			waitNodeConfiguration(t, nodes, 3, 20*time.Second)

			// Direct 3->1 through the live desired source. Start both drains
			// immediately, before membership converges, and force the highest
			// removed ordinal into leadership while it is draining.
			source.set(nodeID(0))
			results := make(map[*testNode]<-chan drainResult, len(nodes)-1)
			for _, n := range nodes[1:] {
				results[n] = startDrainAsync(n, 20*time.Second)
			}
			for _, n := range nodes[1:] {
				waitDrainStarted(t, n)
			}
			leader = leaderOf(t, nodes)
			if leader != nodes[2] {
				transferLeadershipTo(t, leader, nodes[2], nodeID(2))
			}
			if !nodes[2].node.IsLeader() {
				t.Fatal("highest removed ordinal did not become leader mid-drain")
			}

			waitNodeConfiguration(t, nodes[:1], 1, 40*time.Second)
			if ids := sortedServerIDs(nodes[0]); len(ids) != 1 || ids[0] != nodeID(0) {
				t.Fatalf("after scale-down servers = %v", ids)
			}
			// Gracefully drain the removed pods. Drain persists a tombstone so
			// the retained PVC can clean-rejoin later.
			for _, n := range nodes[1:] {
				got := awaitDrain(t, n, results[n], 20*time.Second)
				if got.err != nil {
					t.Fatalf("drain %s: %v", n.node.NodeID(), got.err)
				}
				if got.mode != raft.ShutdownScaleDown {
					t.Fatalf("drain %s mode = %q", n.node.NodeID(), got.mode)
				}
				if _, err := os.Stat(filepath.Join(n.dir, "removed.json")); err != nil {
					t.Fatalf("missing tombstone for %s: %v", n.node.NodeID(), err)
				}
				_ = n.node.Close()
				n.node = nil
			}

			// Scale back up with retained PVCs. The removed nodes must wipe and
			// clean-rejoin, not bootstrap.
			source.setPeers(known...)
			restartTestNode(t, nodes[1])
			restartTestNode(t, nodes[2])
			waitNodeConfiguration(t, nodes, 3, 60*time.Second)
			for _, n := range nodes {
				if err := n.node.WaitForCleanState(waitCtx); err != nil {
					t.Fatalf("rejoined node %s clean state: %v", n.node.NodeID(), err)
				}
			}
			if got := captureClusterIDs(t, nodes); got != clusterIDs {
				t.Fatalf("cluster identity changed: %q != %q", got, clusterIDs)
			}
			leader = leaderOf(t, nodes)
			if _, err := leader.node.ApplyCommand(context.Background(), fsm.KindSet, fsm.KVEntry{Bucket: "b", Key: "after-rejoin", Value: []byte("ok")}); err != nil {
				t.Fatalf("apply after rejoin: %v", err)
			}
			if got, ok, _ := leader.node.KV().Get("b", "after-rejoin"); !ok || string(got) != "ok" {
				t.Fatalf("write after rejoin = %q ok=%v", got, ok)
			}
		})
	}
}

func TestStatefulSetSelfSignedScaleDownAndRejoin(t *testing.T) {
	source := &dynamicDesired{}
	nodes := newSelfSignedClusterWithConfig(t, 3, nil, func(i int, cfg *config.Config, opts *raft.NodeOptions) {
		cfg.Storage.Backend = config.StorageBackendRaftBoltDB
		cfg.Join.Interval = 50 * time.Millisecond
		cfg.Autopilot.CleanupDeadServers = false
		opts.DesiredPeers = source
		source.add(discovery.Peer{ID: nodeID(i), Address: cfg.BindAddr})
	})
	clusterIDs := captureClusterIDs(t, nodes)
	waitCtx, cancel := context.WithTimeout(context.Background(), 40*time.Second)
	defer cancel()
	for _, n := range nodes {
		if err := n.node.WaitForCleanState(waitCtx); err != nil {
			t.Fatalf("clean state: %v", err)
		}
	}
	source.set(nodeID(0))
	waitNodeConfiguration(t, nodes[:1], 1, 40*time.Second)
	for _, n := range nodes[1:] {
		_ = n.node.Close()
		n.node = nil
	}
	source.set(nodeID(0), nodeID(1), nodeID(2))
	restartTestNode(t, nodes[1])
	restartTestNode(t, nodes[2])
	waitNodeConfiguration(t, nodes, 3, 60*time.Second)
	for _, n := range nodes {
		if err := n.node.WaitForCleanState(waitCtx); err != nil {
			t.Fatalf("clean state after rejoin: %v", err)
		}
	}
	if got := captureClusterIDs(t, nodes); got != clusterIDs {
		t.Fatalf("cluster identity changed: %q != %q", got, clusterIDs)
	}
}

func captureClusterIDs(t *testing.T, nodes []*testNode) string {
	t.Helper()
	ids := make([]string, 0, len(nodes))
	for _, n := range nodes {
		raw, err := os.ReadFile(filepath.Join(n.dir, "cluster-id"))
		if err != nil {
			t.Fatalf("read cluster-id for %s: %v", n.node.NodeID(), err)
		}
		ids = append(ids, string(raw))
	}
	return fmt.Sprint(ids)
}

func sortedServerIDs(n *testNode) []string {
	cfg, err := n.node.GetConfiguration()
	if err != nil {
		return nil
	}
	ids := make([]string, 0, len(cfg.Servers))
	for _, srv := range cfg.Servers {
		ids = append(ids, string(srv.ID))
	}
	sort.Strings(ids)
	return ids
}
