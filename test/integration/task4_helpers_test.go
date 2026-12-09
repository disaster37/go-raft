package integration

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"io/fs"
	"net"
	"os"
	"path/filepath"
	"sort"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	hraft "github.com/hashicorp/raft"
	"github.com/prometheus/client_golang/prometheus"

	raft "github.com/disaster37/go-raft"
	"github.com/disaster37/go-raft/config"
	"github.com/disaster37/go-raft/discovery"
	"github.com/disaster37/go-raft/fsm"
	"github.com/disaster37/go-raft/keyring"
)

// newTask4Cluster builds a store-backed cluster without starting any node. The
// caller decides the initial desired set and when each node starts, which is
// required to model parallel bootstrap, scale-up, and PVC replacement.
func newTask4Cluster(
	t *testing.T,
	pkiMode config.PKIMode,
	backend config.StorageBackendType,
	count int,
	desired bool,
	mutate func(i int, cfg *config.Config, opts *raft.NodeOptions),
) ([]*testNode, *fakeKeyringStore, *dynamicDesired) {
	t.Helper()
	return newTask4ClusterWithListenerWrap(t, pkiMode, backend, count, desired, nil, mutate)
}

func newTask4ClusterWithListenerWrap(
	t *testing.T,
	pkiMode config.PKIMode,
	backend config.StorageBackendType,
	count int,
	desired bool,
	wrap func(i int, ln net.Listener) net.Listener,
	mutate func(i int, cfg *config.Config, opts *raft.NodeOptions),
) ([]*testNode, *fakeKeyringStore, *dynamicDesired) {
	t.Helper()
	store := newFakeKeyringStoreMode("", pkiMode)
	source := &dynamicDesired{}
	nodes := newStoreClusterWithListenerWrap(t, count, 0, store, wrap, func(i int, cfg *config.Config, opts *raft.NodeOptions) {
		cfg.Storage.Backend = backend
		cfg.TLS.PKIMode = pkiMode
		cfg.Autopilot.Enabled = true
		cfg.Autopilot.CleanupDeadServers = false
		cfg.Autopilot.HeartbeatInterval = 100 * time.Millisecond
		cfg.Autopilot.DeadServerLastContactThreshold = 2 * time.Second
		cfg.Autopilot.MinQuorum = 1
		cfg.Autopilot.StabilizationTime = 100 * time.Millisecond
		cfg.Join.Interval = 50 * time.Millisecond
		cfg.Join.ReconcileTimeout = 5 * time.Second
		cfg.TrailingLogs = 1
		if desired {
			opts.DesiredPeers = source
			source.add(discovery.Peer{ID: nodeID(i), Address: cfg.BindAddr})
		}
		if mutate != nil {
			mutate(i, cfg, opts)
		}
	})
	return nodes, store, source
}

func peersFor(nodes []*testNode) []discovery.Peer {
	out := make([]discovery.Peer, len(nodes))
	for i, n := range nodes {
		out[i] = discovery.Peer{ID: nodeID(i), Address: n.addr}
	}
	return out
}

func peerForNode(i int, n *testNode) discovery.Peer {
	return discovery.Peer{ID: nodeID(i), Address: n.addr}
}

func startNodesConcurrently(t *testing.T, nodes []*testNode) {
	t.Helper()
	errCh := make(chan error, len(nodes))
	var wg sync.WaitGroup
	for _, n := range nodes {
		wg.Add(1)
		go func(n *testNode) {
			defer wg.Done()
			errCh <- tryStartNode(n)
		}(n)
	}
	wg.Wait()
	close(errCh)
	for err := range errCh {
		if err != nil {
			t.Fatalf("parallel start: %v", err)
		}
	}
}

func tailLogs(buf *safeBuffer) string {
	text := buf.String()
	const limit = 8 * 1024
	if len(text) > limit {
		return text[len(text)-limit:]
	}
	return text
}

func waitClusterReady(t *testing.T, nodes []*testNode, timeout time.Duration) {
	t.Helper()
	ctx, cancel := context.WithTimeout(context.Background(), timeout)
	defer cancel()
	for _, n := range nodes {
		if n == nil || n.node == nil {
			continue
		}
		if err := n.node.WaitForLeader(ctx); err != nil {
			t.Fatalf("node %s WaitForLeader: %v\nlogs:\n%s", n.addr, err, tailLogs(n.logs))
		}
		if err := n.node.WaitForCleanState(ctx); err != nil {
			t.Fatalf("node %s WaitForCleanState: %v\nlogs:\n%s", n.addr, err, tailLogs(n.logs))
		}
	}
}

func readClusterID(t *testing.T, n *testNode) string {
	t.Helper()
	raw, err := os.ReadFile(filepath.Join(n.dir, "cluster-id"))
	if err != nil {
		t.Fatalf("read cluster-id for %s: %v", n.addr, err)
	}
	return string(raw)
}

func waitForNodePhase(t *testing.T, n *testNode, phase keyring.RotationPhase, timeout time.Duration) *keyring.TLSKeyring {
	t.Helper()
	deadline := time.Now().Add(timeout)
	for time.Now().Before(deadline) {
		if n != nil && n.node != nil && n.node.KeyringManager() != nil {
			if kr := n.node.KeyringManager().CurrentKeyring(); kr != nil && kr.Phase() == phase {
				return kr
			}
		}
		time.Sleep(10 * time.Millisecond)
	}
	t.Fatalf("node %s did not reach keyring phase %s", n.addr, phase)
	return nil
}

func waitForAllNodesPhase(t *testing.T, nodes []*testNode, phase keyring.RotationPhase, timeout time.Duration) {
	t.Helper()
	deadline := time.Now().Add(timeout)
	for time.Now().Before(deadline) {
		all := true
		for _, n := range nodes {
			if n == nil || n.node == nil || n.node.KeyringManager() == nil {
				all = false
				break
			}
			kr := n.node.KeyringManager().CurrentKeyring()
			if kr == nil || kr.Phase() != phase {
				all = false
				break
			}
		}
		if all {
			return
		}
		time.Sleep(10 * time.Millisecond)
	}
	t.Fatalf("not every node reached keyring phase %s", phase)
}

func waitForKeyringAtLeast(t *testing.T, n *testNode, term uint64, timeout time.Duration) *keyring.TLSKeyring {
	t.Helper()
	deadline := time.Now().Add(timeout)
	for time.Now().Before(deadline) {
		if n != nil && n.node != nil && n.node.KeyringManager() != nil {
			if kr := n.node.KeyringManager().CurrentKeyring(); kr != nil && kr.Term >= term && n.node.KeyringManager().InstallError() == "" {
				return kr
			}
		}
		time.Sleep(10 * time.Millisecond)
	}
	t.Fatalf("node %s did not reach keyring term %d", n.addr, term)
	return nil
}

func waitForKV(t *testing.T, nodes []*testNode, bucket, key, want string, timeout time.Duration) {
	t.Helper()
	deadline := time.Now().Add(timeout)
	for time.Now().Before(deadline) {
		all := true
		for _, n := range nodes {
			if n == nil || n.node == nil {
				all = false
				break
			}
			value, found, err := n.node.KV().Get(bucket, key)
			if err != nil || !found || string(value) != want {
				all = false
				break
			}
		}
		if all {
			return
		}
		time.Sleep(10 * time.Millisecond)
	}
	t.Fatalf("key %s/%s did not converge to %q", bucket, key, want)
}

func applyKey(t *testing.T, n *testNode, bucket, key, value string) {
	t.Helper()
	if _, err := n.node.ApplyCommand(context.Background(), fsm.KindSet, fsm.KVEntry{Bucket: bucket, Key: key, Value: []byte(value)}); err != nil {
		t.Fatalf("apply %s/%s: %v", bucket, key, err)
	}
}

func configIDs(n *testNode) map[string]struct{} {
	out := make(map[string]struct{})
	if n == nil || n.node == nil {
		return out
	}
	cfg, err := n.node.GetConfiguration()
	if err != nil {
		return out
	}
	for _, srv := range cfg.Servers {
		out[string(srv.ID)] = struct{}{}
	}
	return out
}

// watchRemovalOrder records the order in which server IDs disappear from the
// committed configuration on node 0. Reconciliation performs at most one
// mutation per 50ms pass, so a 5ms poll observes every step.
func watchRemovalOrder(t *testing.T, n *testNode, want int, timeout time.Duration) []string {
	t.Helper()
	deadline := time.Now().Add(timeout)
	prev := configIDs(n)
	var order []string
	for time.Now().Before(deadline) {
		current := configIDs(n)
		var missing []string
		for id := range prev {
			if _, ok := current[id]; !ok {
				missing = append(missing, id)
			}
		}
		sort.Sort(sort.Reverse(sort.StringSlice(missing)))
		order = append(order, missing...)
		prev = current
		if len(current) == want {
			return order
		}
		time.Sleep(5 * time.Millisecond)
	}
	t.Fatalf("configuration did not shrink to %d servers; last=%v order=%v", want, prev, order)
	return nil
}

func waitForTombstone(t *testing.T, n *testNode, timeout time.Duration) {
	t.Helper()
	path := filepath.Join(n.dir, "removed.json")
	deadline := time.Now().Add(timeout)
	for time.Now().Before(deadline) {
		if _, err := os.Stat(path); err == nil {
			return
		}
		time.Sleep(10 * time.Millisecond)
	}
	t.Fatalf("node %s did not persist a removal tombstone", n.addr)
}

func waitForRemoved(t *testing.T, n *testNode, timeout time.Duration) {
	t.Helper()
	deadline := time.Now().Add(timeout)
	for time.Now().Before(deadline) {
		if n == nil || n.node == nil || n.node.IsRemoved() {
			return
		}
		time.Sleep(10 * time.Millisecond)
	}
	t.Fatalf("node %s did not observe its removal stats=%v config=%v leader=%v logs:\n%s", n.addr, n.node.Stats(), sortedConfigIDs(n), n.node.IsLeader(), tailLogs(n.logs))
}

func drainRemovedAndClose(t *testing.T, n *testNode) {
	t.Helper()
	if n == nil || n.node == nil {
		return
	}
	waitForRemoved(t, n, 30*time.Second)
	ctx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
	mode, err := n.node.DrainForShutdown(ctx)
	cancel()
	if err != nil {
		t.Fatalf("drain %s: %v", n.node.NodeID(), err)
	}
	if mode != raft.ShutdownScaleDown && mode != raft.ShutdownObservedRemoval {
		t.Fatalf("drain %s mode = %q", n.node.NodeID(), mode)
	}
	waitForTombstone(t, n, 5*time.Second)
	if err := n.node.Close(); err != nil {
		t.Fatalf("close %s: %v", n.node.NodeID(), err)
	}
	n.node = nil
}

func closeNode(t *testing.T, n *testNode) {
	t.Helper()
	if n == nil || n.node == nil {
		return
	}
	if err := n.node.Close(); err != nil {
		t.Fatalf("close %s: %v", n.addr, err)
	}
	n.node = nil
}

func wipeNodeState(t *testing.T, n *testNode) {
	t.Helper()
	if err := os.RemoveAll(n.dir); err != nil {
		t.Fatalf("wipe node %s: %v", n.addr, err)
	}
	if err := os.MkdirAll(n.dir, 0o700); err != nil {
		t.Fatalf("recreate node %s dir: %v", n.addr, err)
	}
}

func restartAndWait(t *testing.T, n *testNode, timeout time.Duration) {
	t.Helper()
	restartTestNode(t, n)
	waitClusterReady(t, []*testNode{n}, timeout)
}

func transferLeadershipTo(t *testing.T, leader, target *testNode, targetID string) {
	t.Helper()
	deadline := time.Now().Add(20 * time.Second)
	var lastErr error
	for time.Now().Before(deadline) {
		if target.node != nil && target.node.IsLeader() {
			return
		}
		// A key swap can close the transport under the transfer RPC. The
		// transfer may still succeed, so retry until the target leads.
		lastErr = leader.node.RawRaft().LeadershipTransferToServer(hraft.ServerID(targetID), hraft.ServerAddress(target.addr)).Error()
		if lastErr == nil {
			break
		}
		time.Sleep(50 * time.Millisecond)
	}
	for time.Now().Before(deadline) {
		if target.node != nil && target.node.IsLeader() {
			return
		}
		time.Sleep(10 * time.Millisecond)
	}
	t.Fatalf("node %s did not become leader: %v", targetID, lastErr)
}

func forceSnapshot(t *testing.T, n *testNode) {
	t.Helper()
	deadline := time.Now().Add(30 * time.Second)
	var last error
	for time.Now().Before(deadline) {
		if err := n.node.RawRaft().Snapshot().Error(); err == nil {
			return
		} else {
			last = err
		}
		time.Sleep(20 * time.Millisecond)
	}
	t.Fatalf("force snapshot on %s: %v stats=%v config=%v\nlogs:\n%s", n.addr, last, n.node.Stats(), sortedConfigIDs(n), tailLogs(n.logs))
}

func waitForCompaction(t *testing.T, n *testNode, timeout time.Duration) {
	t.Helper()
	deadline := time.Now().Add(timeout)
	for time.Now().Before(deadline) {
		first, err := n.node.Storage().LogStore().FirstIndex()
		if err == nil && first > 1 {
			return
		}
		time.Sleep(10 * time.Millisecond)
	}
	t.Fatalf("logs on %s were not compacted", n.addr)
}

func membershipFingerprint(t *testing.T, n *testNode) []string {
	t.Helper()
	cfg, err := n.node.GetConfiguration()
	if err != nil {
		t.Fatalf("configuration: %v", err)
	}
	out := make([]string, 0, len(cfg.Servers))
	for _, srv := range cfg.Servers {
		out = append(out, fmt.Sprintf("%s@%s/%d", srv.ID, srv.Address, srv.Suffrage))
	}
	sort.Strings(out)
	return out
}

func sortedConfigIDs(n *testNode) []string {
	ids := configIDs(n)
	out := make([]string, 0, len(ids))
	for id := range ids {
		out = append(out, id)
	}
	sort.Strings(out)
	return out
}

func waitForRestoreCount(t *testing.T, counter *atomic.Int32, want int32, timeout time.Duration) {
	t.Helper()
	deadline := time.Now().Add(timeout)
	for time.Now().Before(deadline) {
		if counter.Load() >= want {
			return
		}
		time.Sleep(10 * time.Millisecond)
	}
	t.Fatalf("restore callback count = %d, want >= %d", counter.Load(), want)
}

type phaseGate struct {
	mu         sync.Mutex
	real       keyring.TransitionGate
	denyStaged bool
	denyActive bool
}

func (g *phaseGate) KeyringInstalled(ctx context.Context, kr *keyring.TLSKeyring, digest string) (bool, error) {
	g.mu.Lock()
	denyStaged, denyActive := g.denyStaged, g.denyActive
	g.mu.Unlock()
	if kr != nil {
		switch kr.Phase() {
		case keyring.PhaseStaged:
			if denyStaged {
				return false, nil
			}
		case keyring.PhaseActiveDual:
			if denyActive {
				return false, nil
			}
		}
	}
	return g.real.KeyringInstalled(ctx, kr, digest)
}

func (g *phaseGate) set(denyStaged, denyActive bool) {
	g.mu.Lock()
	g.denyStaged = denyStaged
	g.denyActive = denyActive
	g.mu.Unlock()
}

func setAllPhaseGates(gates []*phaseGate, denyStaged, denyActive bool) {
	for _, gate := range gates {
		gate.set(denyStaged, denyActive)
	}
}

func configContains(n *testNode, id string) bool {
	_, ok := configIDs(n)[id]
	return ok
}

// metricValue reads one gauge or counter sample from a per-node registry. A
// metric that has never been set returns zero, which is what the readiness and
// gate assertions expect after a failure.
func metricValue(t *testing.T, reg *prometheus.Registry, name string, labels map[string]string) float64 {
	t.Helper()
	families, err := reg.Gather()
	if err != nil {
		t.Fatalf("gather metrics: %v", err)
	}
	for _, family := range families {
		if family.GetName() != name {
			continue
		}
	metric:
		for _, metric := range family.GetMetric() {
			for key, want := range labels {
				found := false
				for _, label := range metric.GetLabel() {
					if label.GetName() == key && label.GetValue() == want {
						found = true
						break
					}
				}
				if !found {
					continue metric
				}
			}
			if metric.GetGauge() != nil {
				return metric.GetGauge().GetValue()
			}
			if metric.GetCounter() != nil {
				return metric.GetCounter().GetValue()
			}
			return 0
		}
	}
	return 0
}

func waitMetric(t *testing.T, reg *prometheus.Registry, name string, labels map[string]string, want float64, timeout time.Duration) {
	t.Helper()
	deadline := time.Now().Add(timeout)
	for time.Now().Before(deadline) {
		if metricValue(t, reg, name, labels) == want {
			return
		}
		time.Sleep(20 * time.Millisecond)
	}
	t.Fatalf("metric %s%v = %v, want %v", name, labels, metricValue(t, reg, name, labels), want)
}

func waitMetricGreater(t *testing.T, reg *prometheus.Registry, name string, labels map[string]string, min float64, timeout time.Duration) {
	t.Helper()
	deadline := time.Now().Add(timeout)
	for time.Now().Before(deadline) {
		if metricValue(t, reg, name, labels) > min {
			return
		}
		time.Sleep(20 * time.Millisecond)
	}
	t.Fatalf("metric %s%v = %v, want > %v", name, labels, metricValue(t, reg, name, labels), min)
}

func waitForInstallError(t *testing.T, n *testNode, timeout time.Duration) {
	t.Helper()
	deadline := time.Now().Add(timeout)
	for time.Now().Before(deadline) {
		if n != nil && n.node != nil && n.node.KeyringManager() != nil && n.node.KeyringManager().InstallError() != "" {
			return
		}
		time.Sleep(20 * time.Millisecond)
	}
	t.Fatalf("node %s did not report a keyring install error", n.addr)
}

// fingerprintTree hashes every regular file under dir. Item 10 asserts that a
// desired-read failure cannot mutate or wipe the PVC while a shrink is pending.
func fingerprintTree(t *testing.T, dir string) map[string]string {
	t.Helper()
	out := make(map[string]string)
	root := filepath.Clean(dir)
	err := filepath.WalkDir(root, func(path string, entry fs.DirEntry, err error) error {
		if err != nil {
			return err
		}
		if entry.IsDir() || !entry.Type().IsRegular() {
			return nil
		}
		raw, err := os.ReadFile(path)
		if err != nil {
			return err
		}
		sum := sha256.Sum256(raw)
		rel, err := filepath.Rel(root, path)
		if err != nil {
			return err
		}
		out[rel] = hex.EncodeToString(sum[:])
		return nil
	})
	if err != nil {
		t.Fatalf("fingerprint %s: %v", dir, err)
	}
	return out
}

func assertFingerprintEqual(t *testing.T, before, after map[string]string, label string) {
	t.Helper()
	if len(before) != len(after) {
		t.Fatalf("%s changed file set: %d -> %d", label, len(before), len(after))
	}
	for name, digest := range before {
		if after[name] != digest {
			t.Fatalf("%s changed %s (%s -> %s)", label, name, digest, after[name])
		}
	}
}

func waitAnyControllerStopped(t *testing.T, controllers []*activeStopController, timeout time.Duration) {
	t.Helper()
	deadline := time.Now().Add(timeout)
	for time.Now().Before(deadline) {
		for _, ctrl := range controllers {
			select {
			case <-ctrl.stopped:
				return
			default:
			}
		}
		time.Sleep(10 * time.Millisecond)
	}
	t.Fatal("no controller stopped its target")
}

func waitDesiredContains(t *testing.T, source *dynamicDesired, id string, timeout time.Duration) {
	t.Helper()
	deadline := time.Now().Add(timeout)
	for time.Now().Before(deadline) {
		peers, _ := source.view()
		for _, peer := range peers {
			if peer.ID == id {
				return
			}
		}
		time.Sleep(10 * time.Millisecond)
	}
	t.Fatalf("desired peer set did not include %s", id)
}

// activeStopController stops a target node only after it has installed the
// ACTIVE_DUAL keyring, then denies the prune gate until the node is healed.
type activeStopController struct {
	target  atomic.Pointer[raft.Node]
	block   atomic.Bool
	once    sync.Once
	stopped chan struct{}
}

func newActiveStopController() *activeStopController {
	return &activeStopController{stopped: make(chan struct{})}
}

func (c *activeStopController) setTarget(n *raft.Node) {
	c.target.Store(n)
}

func (c *activeStopController) KeyringInstalled(ctx context.Context, real keyring.TransitionGate, kr *keyring.TLSKeyring, digest string) (bool, error) {
	if kr == nil || kr.Phase() != keyring.PhaseActiveDual || !c.block.Load() {
		return real.KeyringInstalled(ctx, kr, digest)
	}
	ok, err := real.KeyringInstalled(ctx, kr, digest)
	if err != nil || !ok {
		return ok, err
	}
	target := c.target.Load()
	if target == nil || target.KeyringManager() == nil {
		return false, nil
	}
	current := target.KeyringManager().CurrentKeyring()
	if current == nil || current.Phase() != keyring.PhaseActiveDual {
		return false, nil
	}
	c.once.Do(func() {
		go func() {
			_ = target.Close()
			close(c.stopped)
		}()
	})
	return false, nil
}

type activeStopGate struct {
	real keyring.TransitionGate
	ctrl *activeStopController
}

func (g *activeStopGate) KeyringInstalled(ctx context.Context, kr *keyring.TLSKeyring, digest string) (bool, error) {
	return g.ctrl.KeyringInstalled(ctx, g.real, kr, digest)
}

// additionGate invalidates a satisfied STAGED gate by adding a new non-voter,
// then keeps denying the transition until the new member is committed and has
// installed the keyring.
type additionGate struct {
	mu        sync.Mutex
	real      keyring.TransitionGate
	source    *dynamicDesired
	observer  *testNode
	peer      discovery.Peer
	triggered bool
}

func newAdditionGate(real keyring.TransitionGate, source *dynamicDesired, observer *testNode, peer discovery.Peer) *additionGate {
	return &additionGate{real: real, source: source, observer: observer, peer: peer}
}

func (g *additionGate) KeyringInstalled(ctx context.Context, kr *keyring.TLSKeyring, digest string) (bool, error) {
	if kr == nil || kr.Phase() != keyring.PhaseStaged {
		return g.real.KeyringInstalled(ctx, kr, digest)
	}
	g.mu.Lock()
	triggered := g.triggered
	g.mu.Unlock()
	if !triggered {
		ok, err := g.real.KeyringInstalled(ctx, kr, digest)
		if err != nil || !ok {
			return ok, err
		}
		g.mu.Lock()
		if !g.triggered {
			g.triggered = true
			g.source.add(g.peer)
		}
		g.mu.Unlock()
		return false, nil
	}
	if !configContains(g.observer, g.peer.ID) {
		return false, nil
	}
	return g.real.KeyringInstalled(ctx, kr, digest)
}

type drainResult struct {
	mode raft.ShutdownMode
	err  error
}

func startDrainAsync(n *testNode, timeout time.Duration) <-chan drainResult {
	result := make(chan drainResult, 1)
	go func() {
		ctx, cancel := context.WithTimeout(context.Background(), timeout)
		defer cancel()
		mode, err := n.node.DrainForShutdown(ctx)
		result <- drainResult{mode: mode, err: err}
	}()
	return result
}

func awaitDrain(t *testing.T, n *testNode, result <-chan drainResult, timeout time.Duration) drainResult {
	t.Helper()
	select {
	case got := <-result:
		return got
	case <-time.After(timeout):
		t.Fatalf("drain %s did not return", n.node.NodeID())
		return drainResult{}
	}
}

func waitDrainStarted(t *testing.T, n *testNode) {
	t.Helper()
	waitMetric(t, n.registry, "raft_ready", nil, 0, 5*time.Second)
}

func tombstoneIndex(t *testing.T, n *testNode) uint64 {
	t.Helper()
	raw, err := os.ReadFile(filepath.Join(n.dir, "removed.json"))
	if err != nil {
		t.Fatalf("read tombstone for %s: %v", n.addr, err)
	}
	var stored struct {
		RemovalIndex uint64 `json:"removal_index"`
	}
	if err := json.Unmarshal(raw, &stored); err != nil {
		t.Fatalf("decode tombstone for %s: %v", n.addr, err)
	}
	return stored.RemovalIndex
}

func committedConfiguration(t *testing.T, n *testNode, timeout time.Duration) (hraft.Configuration, uint64) {
	t.Helper()
	deadline := time.Now().Add(timeout)
	var (
		last      hraft.Configuration
		lastIndex uint64
	)
	for time.Now().Before(deadline) {
		configuration, index, available := n.node.CommittedConfiguration()
		last, lastIndex = configuration, index
		if available {
			return configuration, index
		}
		time.Sleep(20 * time.Millisecond)
	}
	t.Fatalf("node %s did not expose a committed configuration: %+v index=%d", n.addr, last, lastIndex)
	return last, lastIndex
}

// startTask4JoinPaused forms the initial cluster manually so tests can control
// membership mutations while the background join loop is effectively paused.
func startTask4JoinPaused(t *testing.T, nodes []*testNode, source *dynamicDesired, peers []discovery.Peer) string {
	t.Helper()
	source.setPeers(peers...)
	startTestNode(t, nodes[0])
	waitClusterReady(t, nodes[:1], 30*time.Second)
	clusterID := readClusterID(t, nodes[0])
	for i := 1; i < len(nodes); i++ {
		startTestNode(t, nodes[i])
		if err := nodes[0].node.AddVoter(nodeID(i), nodes[i].addr, 10*time.Second); err != nil {
			t.Fatalf("add voter %d: %v", i, err)
		}
	}
	waitNodeConfiguration(t, nodes, len(nodes), 30*time.Second)
	waitClusterReady(t, nodes, 60*time.Second)
	assertConverged(t, nodes, peers, clusterID, 60*time.Second)
	return clusterID
}
