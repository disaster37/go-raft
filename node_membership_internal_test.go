package raft

import (
	"context"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"sync/atomic"
	"testing"
	"time"

	hraft "github.com/hashicorp/raft"

	"github.com/disaster37/go-raft/autopilot"
	"github.com/disaster37/go-raft/config"
	"github.com/disaster37/go-raft/discovery"
	"github.com/disaster37/go-raft/observ"
)

// failingReadStore fails every log-derived read while leaving writes to Raft's
// own store untouched. It models a storage read outage that must fail closed
// instead of producing membership evidence.
type failingReadStore struct {
	hraft.LogStore
}

func (s *failingReadStore) FirstIndex() (uint64, error) {
	return 0, errors.New("read outage: first index")
}

func (s *failingReadStore) GetLog(uint64, *hraft.Log) error {
	return errors.New("read outage: get log")
}

// brokenGetLogStore keeps FirstIndex working but fails every entry read, which
// exercises the non-ErrLogNotFound scan error path.
type brokenGetLogStore struct {
	hraft.LogStore
}

func (s *brokenGetLogStore) GetLog(uint64, *hraft.Log) error {
	return errors.New("read outage: get log")
}

// errorNotifyTransport always fails the final commit notification.
type errorNotifyTransport struct {
	hraft.Transport
	attempts atomic.Int32
}

func (t *errorNotifyTransport) AppendEntries(hraft.ServerID, hraft.ServerAddress, *hraft.AppendEntriesRequest, *hraft.AppendEntriesResponse) error {
	t.attempts.Add(1)
	return errors.New("transport down")
}

func waitForCommittedServer(t *testing.T, node *Node, id string) uint64 {
	t.Helper()
	deadline := time.Now().Add(5 * time.Second)
	for {
		configuration, index, available := node.CommittedConfiguration()
		if available && configurationIncludesServer(configuration, id) {
			return index
		}
		if time.Now().After(deadline) {
			t.Fatalf("committed configuration never included %s", id)
		}
		time.Sleep(10 * time.Millisecond)
	}
}

func TestRemoveServerAtRejectsInvalidWriters(t *testing.T) {
	if _, err := (&Node{}).RemoveServerAt(context.Background(), "other", 0); !errors.Is(err, ErrAlreadyClosed) {
		t.Fatalf("nil raft RemoveServerAt err = %v, want ErrAlreadyClosed", err)
	}

	closed := newInternalNode(t)
	stopNodeBackgroundLoops(closed)
	if err := closed.Close(); err != nil {
		t.Fatalf("close: %v", err)
	}
	if _, err := closed.RemoveServerAt(context.Background(), "other", 0); !errors.Is(err, ErrNotLeader) {
		t.Fatalf("closed node RemoveServerAt err = %v, want ErrNotLeader", err)
	}

	node := newInternalNode(t)
	stopNodeBackgroundLoops(node)
	node.desired = failingDesired{}
	if _, err := node.RemoveServerAt(context.Background(), "other", 0); err == nil {
		t.Fatal("removal proceeded with an unreadable desired set")
	}
	node.desired = nil

	expired, cancelExpired := context.WithDeadline(context.Background(), time.Now().Add(-time.Second))
	defer cancelExpired()
	if _, err := node.RemoveServerAt(expired, "other", 0); !errors.Is(err, context.DeadlineExceeded) {
		t.Fatalf("expired RemoveServerAt err = %v, want deadline exceeded", err)
	}

	// A live deadline shorter than the reconcile timeout must bound the Raft
	// request, and a stale previous-configuration index must surface the Raft
	// guard error instead of being ignored.
	if err := node.AddNonvoter("nv", "127.0.0.1:1", time.Second); err != nil {
		t.Fatalf("add nonvoter: %v", err)
	}
	waitForCommittedServer(t, node, "nv")
	short, cancelShort := context.WithTimeout(context.Background(), 2*time.Second)
	defer cancelShort()
	if _, err := node.RemoveServerAt(short, "nv", 1); err == nil {
		t.Fatal("stale previous-configuration index was accepted")
	}
}

func TestRemoveServerAtRequiresCommittedConfiguration(t *testing.T) {
	node := newInternalNode(t)
	stopNodeBackgroundLoops(node)
	if err := node.AddNonvoter("nv", "127.0.0.1:1", time.Second); err != nil {
		t.Fatalf("add nonvoter: %v", err)
	}
	waitForCommittedServer(t, node, "nv")

	original := node.backend
	node.backend = &overrideLogBackend{Backend: original, logs: &failingReadStore{LogStore: original.LogStore()}}
	node.committedConfig = committedConfigurationCache{}
	if _, err := node.RemoveServerAt(context.Background(), "nv", 0); err == nil {
		t.Fatal("removal proceeded without a readable committed configuration")
	}
}

func TestRemoveServerAtFailsClosedWhenEvidenceIsUnreadable(t *testing.T) {
	node := newInternalNode(t)
	stopNodeBackgroundLoops(node)
	if err := node.AddNonvoter("nv", "127.0.0.1:1", time.Second); err != nil {
		t.Fatalf("add nonvoter: %v", err)
	}
	configurationIndex := waitForCommittedServer(t, node, "nv")

	// Keep the cached view for the pre-removal read, then lose the ability to
	// read the log. The removal itself still commits inside Raft, so the call
	// must time out instead of claiming unverified success.
	original := node.backend
	node.backend = &overrideLogBackend{Backend: original, logs: &failingReadStore{LogStore: original.LogStore()}}

	ctx, cancel := context.WithTimeout(context.Background(), 300*time.Millisecond)
	defer cancel()
	removalIndex, err := node.RemoveServerAt(ctx, "nv", configurationIndex)
	if removalIndex == 0 {
		t.Fatal("missing removal index despite a committed remove request")
	}
	if !errors.Is(err, context.DeadlineExceeded) {
		t.Fatalf("RemoveServerAt err = %v, want the confirmation timeout", err)
	}
}

func TestTransferLeadershipToGuardBranches(t *testing.T) {
	if err := (&Node{}).TransferLeadershipTo(context.Background(), "other", "other:1"); !errors.Is(err, ErrAlreadyClosed) {
		t.Fatalf("nil raft transfer err = %v, want ErrAlreadyClosed", err)
	}

	node := newInternalNode(t)
	stopNodeBackgroundLoops(node)
	canceled, cancel := context.WithCancel(context.Background())
	cancel()
	if err := node.TransferLeadershipTo(canceled, "other", "other:1"); !errors.Is(err, context.Canceled) {
		t.Fatalf("canceled transfer err = %v, want context.Canceled", err)
	}

	closed := newInternalNode(t)
	stopNodeBackgroundLoops(closed)
	if err := closed.Close(); err != nil {
		t.Fatalf("close: %v", err)
	}
	if err := closed.TransferLeadershipTo(context.Background(), "other", "other:1"); err != nil {
		t.Fatalf("non-leader transfer must be a no-op: %v", err)
	}
}

func TestTransferLeadershipToReportsUnreachableTarget(t *testing.T) {
	node := newInternalNode(t)
	stopNodeBackgroundLoops(node)
	if err := node.AddNonvoter("nv", "127.0.0.1:9", time.Second); err != nil {
		t.Fatalf("add nonvoter: %v", err)
	}
	waitForCommittedServer(t, node, "nv")
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	if err := node.TransferLeadershipTo(ctx, "nv", "127.0.0.1:9"); err == nil {
		t.Fatal("unreachable transfer target was reported as a successful transfer")
	}
}

func TestAppendConfigurationCheckpointGuards(t *testing.T) {
	if err := (&Node{}).appendConfigurationCheckpoint(context.Background()); !errors.Is(err, ErrAlreadyClosed) {
		t.Fatalf("nil raft checkpoint err = %v, want ErrAlreadyClosed", err)
	}

	closed := newInternalNode(t)
	stopNodeBackgroundLoops(closed)
	if err := closed.Close(); err != nil {
		t.Fatalf("close: %v", err)
	}
	if err := closed.appendConfigurationCheckpoint(context.Background()); !errors.Is(err, ErrNotLeader) {
		t.Fatalf("non-leader checkpoint err = %v, want ErrNotLeader", err)
	}

	node := newInternalNode(t)
	stopNodeBackgroundLoops(node)
	expired, cancelExpired := context.WithDeadline(context.Background(), time.Now().Add(-time.Second))
	defer cancelExpired()
	if err := node.appendConfigurationCheckpoint(expired); !errors.Is(err, context.DeadlineExceeded) {
		t.Fatalf("expired checkpoint err = %v, want deadline exceeded", err)
	}
	bounded, cancelBounded := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancelBounded()
	if err := node.appendConfigurationCheckpoint(bounded); err != nil {
		t.Fatalf("bounded checkpoint: %v", err)
	}
}

func TestScanCommittedConfigurationFailClosed(t *testing.T) {
	if _, _, available, err := scanCommittedConfiguration(nil, 0); err != nil || available {
		t.Fatalf("nil store at zero commit: available=%v err=%v", available, err)
	}
	if _, _, available, err := scanCommittedConfiguration(nil, 9); err != nil || available {
		t.Fatalf("nil store above zero commit: available=%v err=%v", available, err)
	}

	logs := hraft.NewInmemStore()
	storeConfiguration(t, logs, 1, testConfiguration("node-0"))
	storeTestLog(t, logs, 2, hraft.LogCommand, nil)
	if _, _, available, err := scanCommittedConfiguration(&brokenGetLogStore{LogStore: logs}, 2); err == nil || available {
		t.Fatalf("unreadable entry: available=%v err=%v", available, err)
	}
}

func TestCommittedConfigurationNilSafety(t *testing.T) {
	var nilNode *Node
	if _, _, available := nilNode.CommittedConfiguration(); available {
		t.Fatal("nil node reported a committed configuration")
	}
	if _, _, available := (&Node{}).CommittedConfiguration(); available {
		t.Fatal("node without Raft reported a committed configuration")
	}

	node := newInternalNode(t)
	stopNodeBackgroundLoops(node)
	withoutBackend := &Node{raft: node.raft}
	if _, _, available := withoutBackend.CommittedConfiguration(); available {
		t.Fatal("node without a backend reported a committed configuration")
	}
	if logger := (&Node{}).loggerForConfiguration(); logger == nil {
		t.Fatal("nil logger fallback returned nil")
	}
}

func TestNotifyRemovalCommitGuards(t *testing.T) {
	if err := (&Node{}).notifyRemovalCommit(context.Background(), "id", "127.0.0.1:1", 1); err != nil {
		t.Fatalf("nil node notification: %v", err)
	}

	transport := &stubNotifyTransport{}
	node := notifyTestNode(t, hraft.NewInmemStore(), transport)
	if err := node.notifyRemovalCommit(context.Background(), "id", "", 1); err != nil {
		t.Fatalf("empty address notification: %v", err)
	}
	if err := node.notifyRemovalCommit(context.Background(), "id", "127.0.0.1:1", 0); err != nil {
		t.Fatalf("zero removal notification: %v", err)
	}

	canceled, cancel := context.WithCancel(context.Background())
	cancel()
	if err := node.notifyRemovalCommit(canceled, "id", "127.0.0.1:1", 1); !errors.Is(err, ErrRemovalTargetNotCaughtUp) {
		t.Fatalf("canceled notification err = %v, want ErrRemovalTargetNotCaughtUp", err)
	}
	if got := transport.requestCount(); got != 0 {
		t.Fatalf("guarded notification attempts = %d, want 0", got)
	}
}

func TestNotifyRemovalCommitTransportErrorIsBounded(t *testing.T) {
	transport := &errorNotifyTransport{}
	node := notifyTestNode(t, hraft.NewInmemStore(), transport)
	ctx, cancel := context.WithTimeout(context.Background(), 200*time.Millisecond)
	defer cancel()

	start := time.Now()
	err := node.notifyRemovalCommit(ctx, "id", "127.0.0.1:1", 5)
	if !errors.Is(err, ErrRemovalTargetNotCaughtUp) {
		t.Fatalf("failing notification err = %v, want ErrRemovalTargetNotCaughtUp", err)
	}
	if elapsed := time.Since(start); elapsed > time.Second {
		t.Fatalf("failing notification ran %s, want the one-second bound", elapsed)
	}
	if transport.attempts.Load() == 0 {
		t.Fatal("failing transport was never called")
	}
}

// removalCatchUpMetrics counts the notification-specific optional metrics.
type removalCatchUpMetrics struct {
	observ.NoopMetrics
	catchUpSent atomic.Int32
	notCaughtUp atomic.Int32
}

func (m *removalCatchUpMetrics) IncRemovalCatchUpSent()       { m.catchUpSent.Add(1) }
func (m *removalCatchUpMetrics) IncRemovalTargetNotCaughtUp() { m.notCaughtUp.Add(1) }

func TestNotifyRemovalCommitCatchUpDeliversMissingEntries(t *testing.T) {
	logs := hraft.NewInmemStore()
	storeTestLog(t, logs, 7, hraft.LogNoop, nil)
	storeTestLog(t, logs, 8, hraft.LogNoop, nil)
	storeTestLog(t, logs, 9, hraft.LogNoop, nil)
	storeConfiguration(t, logs, 10, testConfiguration("leader-0"))

	transport := &stubNotifyTransport{responses: []hraft.AppendEntriesResponse{
		{Success: false, LastLog: 7},
		{Success: true, LastLog: 7},
	}}
	node := notifyTestNode(t, logs, transport)
	metrics := &removalCatchUpMetrics{}
	node.metrics = metrics
	if err := node.notifyRemovalCommit(context.Background(), "removed-1", "127.0.0.1:9", 10); err != nil {
		t.Fatalf("notification: %v", err)
	}
	if got := transport.requestCount(); got != 2 {
		t.Fatalf("notification attempts = %d, want one heartbeat plus one catch-up", got)
	}
	request := transport.lastRequest()
	if request.PrevLogEntry != 7 || request.PrevLogTerm != 0 {
		t.Fatalf("catch-up previous index/term = %d/%d, want 7/0", request.PrevLogEntry, request.PrevLogTerm)
	}
	if request.LeaderCommitIndex != 10 {
		t.Fatalf("catch-up commit index = %d, want 10", request.LeaderCommitIndex)
	}
	if len(request.Entries) != 3 {
		t.Fatalf("catch-up entries = %d, want 3", len(request.Entries))
	}
	for i, entry := range request.Entries {
		want := uint64(8 + i)
		if entry.Index != want {
			t.Fatalf("catch-up entry %d index = %d, want %d", i, entry.Index, want)
		}
	}
	if request.Entries[2].Type != hraft.LogConfiguration {
		t.Fatalf("last catch-up entry type = %v, want the removal configuration", request.Entries[2].Type)
	}
	if metrics.catchUpSent.Load() != 1 || metrics.notCaughtUp.Load() != 0 {
		t.Fatalf("metrics catch-up/not-caught-up = %d/%d, want 1/0", metrics.catchUpSent.Load(), metrics.notCaughtUp.Load())
	}
}

func TestNotifyRemovalCommitCatchUpRejectionReturnsSentinel(t *testing.T) {
	logs := hraft.NewInmemStore()
	storeTestLog(t, logs, 9, hraft.LogNoop, nil)
	storeConfiguration(t, logs, 10, testConfiguration("leader-0"))

	transport := &stubNotifyTransport{responses: []hraft.AppendEntriesResponse{
		{Success: true, LastLog: 9},
		{Success: false, LastLog: 9},
	}}
	node := notifyTestNode(t, logs, transport)
	metrics := &removalCatchUpMetrics{}
	node.metrics = metrics
	err := node.notifyRemovalCommit(context.Background(), "removed-1", "127.0.0.1:9", 10)
	if !errors.Is(err, ErrRemovalTargetNotCaughtUp) {
		t.Fatalf("notification err = %v, want ErrRemovalTargetNotCaughtUp", err)
	}
	if got := transport.requestCount(); got != 2 {
		t.Fatalf("notification attempts = %d, want heartbeat plus rejected catch-up", got)
	}
	if metrics.catchUpSent.Load() != 1 || metrics.notCaughtUp.Load() != 1 {
		t.Fatalf("metrics catch-up/not-caught-up = %d/%d, want 1/1", metrics.catchUpSent.Load(), metrics.notCaughtUp.Load())
	}
}

func TestNotifyRemovalCommitCatchUpIsBoundedByEntryLimit(t *testing.T) {
	logs := hraft.NewInmemStore()
	storeConfiguration(t, logs, removalCatchUpEntryLimit+2, testConfiguration("leader-0"))

	transport := &stubNotifyTransport{responses: []hraft.AppendEntriesResponse{
		{Success: true, LastLog: 1},
	}}
	node := notifyTestNode(t, logs, transport)
	err := node.notifyRemovalCommit(context.Background(), "removed-1", "127.0.0.1:9", removalCatchUpEntryLimit+2)
	if !errors.Is(err, ErrRemovalTargetNotCaughtUp) {
		t.Fatalf("notification err = %v, want ErrRemovalTargetNotCaughtUp", err)
	}
	if got := transport.requestCount(); got != 1 {
		t.Fatalf("notification attempts = %d, want no oversized catch-up", got)
	}
}

func TestReapDesiredDeadServersCommitsOneRemoval(t *testing.T) {
	node := newInternalNode(t)
	stopNodeBackgroundLoops(node)
	for i, id := range []string{"dead-1", "dead-2"} {
		address := fmt.Sprintf("127.0.0.1:%d", i+1)
		if err := node.AddNonvoter(id, address, time.Second); err != nil {
			t.Fatalf("add nonvoter %s: %v", id, err)
		}
		waitForCommittedServer(t, node, id)
	}

	node.cfg.Autopilot.DesiredPeerReapAfter = time.Nanosecond
	node.desired = fixedDesired{peers: []discovery.Peer{{ID: node.nodeID, Address: node.advertise}}}
	ap := node.Autopilot()
	if ap == nil {
		t.Fatal("autopilot was not configured")
	}
	ap.RecordEcho(autopilot.EchoUpdate{NodeID: "dead-1"})
	ap.RecordEcho(autopilot.EchoUpdate{NodeID: "dead-2"})
	// Age the recorded contact past the one-nanosecond threshold. This is not
	// synchronization: the autopilot state is already written.
	time.Sleep(2 * time.Millisecond)

	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	if err := node.reapDesiredDeadServers(ctx, []hraft.ServerID{"dead-1", "dead-2"}); err != nil {
		t.Fatalf("reap: %v", err)
	}
	configuration, _, available := node.CommittedConfiguration()
	if !available || configurationIncludesServer(configuration, "dead-2") {
		t.Fatalf("highest-ordinal candidate was not removed: %+v available=%v", configuration.Servers, available)
	}
	if !configurationIncludesServer(configuration, "dead-1") {
		t.Fatal("reaper removed more than one candidate per call")
	}
	if node.lastDesiredReap.IsZero() {
		t.Fatal("successful reap did not record its timestamp")
	}

	// The stabilization window must prevent a second removal immediately.
	if err := node.reapDesiredDeadServers(ctx, []hraft.ServerID{"dead-1"}); err != nil {
		t.Fatalf("second reap: %v", err)
	}
	configuration, _, available = node.CommittedConfiguration()
	if !available || !configurationIncludesServer(configuration, "dead-1") {
		t.Fatal("stabilization did not prevent a second removal")
	}
}

func TestReapDesiredDeadServersSkipsWithoutCandidate(t *testing.T) {
	var nilNode *Node
	if err := nilNode.reapDesiredDeadServers(context.Background(), nil); err != nil {
		t.Fatalf("nil reaper: %v", err)
	}

	unconfigured := &Node{metrics: observ.NewNoopMetrics(), logger: observ.NewNoopLogger()}
	if err := unconfigured.reapDesiredDeadServers(context.Background(), nil); err != nil {
		t.Fatalf("unconfigured reaper: %v", err)
	}

	node := newInternalNode(t)
	stopNodeBackgroundLoops(node)
	node.desired = fixedDesired{peers: []discovery.Peer{{ID: "other", Address: "other:1"}}}
	if err := node.reapDesiredDeadServers(context.Background(), []hraft.ServerID{"dead-1"}); err != nil {
		t.Fatalf("undesired leader reaper: %v", err)
	}

	node.desired = fixedDesired{peers: []discovery.Peer{{ID: node.nodeID, Address: node.advertise}}}
	node.autopilotPtr.Store(nil)
	if err := node.reapDesiredDeadServers(context.Background(), []hraft.ServerID{"dead-1"}); err != nil {
		t.Fatalf("reaper without autopilot: %v", err)
	}
}

func TestEnsureRemovalSafeRetainedQuorum(t *testing.T) {
	node := newInternalNode(t)
	stopNodeBackgroundLoops(node)
	configuration := testConfiguration(node.nodeID, "target", "other")
	var target hraft.Server
	for _, server := range configuration.Servers {
		if string(server.ID) == "target" {
			target = server
		}
	}
	if err := node.ensureRemovalSafe(configuration, target); err == nil {
		t.Fatal("removal without an observed healthy retained voter was allowed")
	}

	node.autopilotPtr.Store(nil)
	if err := node.ensureRemovalSafe(configuration, target); err != nil {
		t.Fatalf("removal with assumed-healthy retained voters was refused: %v", err)
	}
}

func TestHealthyDesiredTransferTargetNeedsCommittedContact(t *testing.T) {
	node := newInternalNode(t)
	stopNodeBackgroundLoops(node)
	desired := []discovery.Peer{
		{ID: node.nodeID, Address: node.advertise},
		{ID: "other", Address: "other:1"},
	}
	if _, ok := node.healthyDesiredTransferTarget(desired); ok {
		t.Fatal("transfer target absent from the committed configuration was accepted")
	}

	ap := node.autopilotPtr.Load()
	node.autopilotPtr.Store(nil)
	if _, ok := node.healthyDesiredTransferTarget(desired); ok {
		t.Fatal("transfer target was accepted without follower contact")
	}
	node.autopilotPtr.Store(ap)

	original := node.backend
	node.backend = &overrideLogBackend{Backend: original, logs: &failingReadStore{LogStore: original.LogStore()}}
	node.committedConfig = committedConfigurationCache{}
	if _, ok := node.healthyDesiredTransferTarget(desired); ok {
		t.Fatal("transfer target was accepted without a committed configuration")
	}
	node.backend = original
}

func TestDrainTransferTimeoutIsBounded(t *testing.T) {
	cases := []struct {
		name string
		cfg  *config.Config
		want time.Duration
	}{
		{"defaults", nil, 10 * time.Second},
		{"grace floor caps reconcile", &config.Config{Join: config.JoinConfig{ReconcileTimeout: 20 * time.Second}}, 15 * time.Second},
		{"minimum one second", &config.Config{Join: config.JoinConfig{ReconcileTimeout: time.Hour}, TerminationGracePeriod: 2 * time.Second}, time.Second},
		{"reconcile below floor", &config.Config{Join: config.JoinConfig{ReconcileTimeout: 4 * time.Second}, TerminationGracePeriod: 60 * time.Second}, 4 * time.Second},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			node := &Node{cfg: tc.cfg}
			if got := node.drainTransferTimeout(); got != tc.want {
				t.Fatalf("timeout = %s, want %s", got, tc.want)
			}
		})
	}
}

func TestDrainRejectsClosedNode(t *testing.T) {
	node := newInternalNode(t)
	stopNodeBackgroundLoops(node)
	if err := node.Close(); err != nil {
		t.Fatalf("close: %v", err)
	}
	if _, err := node.DrainForShutdown(context.Background()); !errors.Is(err, ErrAlreadyClosed) {
		t.Fatalf("closed drain err = %v, want ErrAlreadyClosed", err)
	}
}

func TestRefreshDesiredPeersWithoutSource(t *testing.T) {
	if _, _, err := (&Node{}).refreshDesiredPeers(context.Background()); err == nil {
		t.Fatal("refresh without a desired source was reported as success")
	}
}

func TestPersistTombstoneWriteFailure(t *testing.T) {
	dir := t.TempDir()
	file := filepath.Join(dir, "file")
	if err := os.WriteFile(file, []byte("x"), 0o600); err != nil {
		t.Fatal(err)
	}
	node := &Node{cfg: &config.Config{Dir: file}, nodeID: "node-0", clusterID: "cluster-a"}
	if err := node.persistTombstone(7); err == nil {
		t.Fatal("tombstone write into a file path was reported as success")
	}
}
