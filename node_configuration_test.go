package raft

import (
	"context"
	"errors"
	"fmt"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	hraft "github.com/hashicorp/raft"

	"github.com/disaster37/go-raft/discovery"
	"github.com/disaster37/go-raft/observ"
	"github.com/disaster37/go-raft/storage"
)

func stopNodeBackgroundLoops(n *Node) {
	if n != nil && n.cancel != nil {
		n.cancel()
		n.wg.Wait()
	}
}

func testConfiguration(ids ...string) hraft.Configuration {
	servers := make([]hraft.Server, 0, len(ids))
	for _, id := range ids {
		servers = append(servers, hraft.Server{
			Suffrage: hraft.Voter,
			ID:       hraft.ServerID(id),
			Address:  hraft.ServerAddress(fmt.Sprintf("%s:8081", id)),
		})
	}
	return hraft.Configuration{Servers: servers}
}

func storeTestLog(t *testing.T, logs hraft.LogStore, index uint64, typ hraft.LogType, data []byte) {
	t.Helper()
	if err := logs.StoreLog(&hraft.Log{Index: index, Type: typ, Data: data}); err != nil {
		t.Fatalf("store log %d: %v", index, err)
	}
}

func storeConfiguration(t *testing.T, logs hraft.LogStore, index uint64, configuration hraft.Configuration) {
	t.Helper()
	storeTestLog(t, logs, index, hraft.LogConfiguration, hraft.EncodeConfiguration(configuration))
}

func TestScanCommittedConfigurationSelectsNewestAtOrBelowCommit(t *testing.T) {
	logs := hraft.NewInmemStore()
	storeConfiguration(t, logs, 2, testConfiguration("node-0"))
	storeTestLog(t, logs, 3, hraft.LogCommand, []byte("command"))
	storeConfiguration(t, logs, 4, testConfiguration("node-0", "node-1"))

	configuration, index, available, err := scanCommittedConfiguration(logs, 3)
	if err != nil {
		t.Fatalf("scan: %v", err)
	}
	if !available || index != 2 || len(configuration.Servers) != 1 || string(configuration.Servers[0].ID) != "node-0" {
		t.Fatalf("configuration=%+v index=%d available=%v", configuration, index, available)
	}

	configuration, index, available, err = scanCommittedConfiguration(logs, 4)
	if err != nil {
		t.Fatalf("scan: %v", err)
	}
	if !available || index != 4 || len(configuration.Servers) != 2 {
		t.Fatalf("configuration=%+v index=%d available=%v", configuration, index, available)
	}
}

func TestCommittedConfigurationIgnoresLaterUncommitted(t *testing.T) {
	logs := hraft.NewInmemStore()
	storeConfiguration(t, logs, 2, testConfiguration("node-0"))
	storeTestLog(t, logs, 3, hraft.LogCommand, []byte("command"))
	storeConfiguration(t, logs, 4, testConfiguration("node-0", "node-1"))

	configuration, index, available, err := scanCommittedConfiguration(logs, 4)
	if err != nil || !available {
		t.Fatalf("scan: %v available=%v", err, available)
	}
	if index != 4 {
		t.Fatalf("index = %d", index)
	}

	configuration, index, available, err = scanCommittedConfiguration(logs, 3)
	if err != nil || !available || index != 2 || len(configuration.Servers) != 1 {
		t.Fatalf("committed view used an uncommitted configuration: %+v index=%d available=%v err=%v", configuration, index, available, err)
	}
}

func TestCommittedConfigurationCompactedUnavailable(t *testing.T) {
	logs := hraft.NewInmemStore()
	storeTestLog(t, logs, 1, hraft.LogNoop, nil)
	storeConfiguration(t, logs, 2, testConfiguration("node-0"))
	storeTestLog(t, logs, 3, hraft.LogCommand, []byte("command"))
	if err := logs.DeleteRange(1, 2); err != nil {
		t.Fatal(err)
	}
	if _, _, available, err := scanCommittedConfiguration(logs, 3); err != nil || available {
		t.Fatalf("compacted configuration should be unavailable: available=%v err=%v", available, err)
	}

	empty := hraft.NewInmemStore()
	if _, _, available, err := scanCommittedConfiguration(empty, 5); err != nil || available {
		t.Fatalf("empty log should be unavailable: available=%v err=%v", available, err)
	}

	above := hraft.NewInmemStore()
	storeConfiguration(t, above, 10, testConfiguration("node-0"))
	if _, _, available, err := scanCommittedConfiguration(above, 9); err != nil || available {
		t.Fatalf("retained log above commit should be unavailable: available=%v err=%v", available, err)
	}
}

func TestCommittedConfigurationScanLimit(t *testing.T) {
	logs := hraft.NewInmemStore()
	storeConfiguration(t, logs, 1, testConfiguration("node-0"))
	for index := uint64(2); index <= uint64(committedConfigurationScanLimit)+1; index++ {
		storeTestLog(t, logs, index, hraft.LogCommand, []byte("command"))
	}
	if _, _, available, err := scanCommittedConfiguration(logs, uint64(committedConfigurationScanLimit)+1); err != nil || available {
		t.Fatalf("scan bound must hide the configuration: available=%v err=%v", available, err)
	}
	configuration, index, available, err := scanCommittedConfiguration(logs, uint64(committedConfigurationScanLimit))
	if err != nil || !available || index != 1 || len(configuration.Servers) != 1 {
		t.Fatalf("configuration at the scan boundary was not found: %+v index=%d available=%v err=%v", configuration, index, available, err)
	}
}

type flakyLogStore struct {
	hraft.LogStore
	failFirst atomic.Bool
	failGet   atomic.Bool
}

func (s *flakyLogStore) FirstIndex() (uint64, error) {
	if s.failFirst.Swap(false) {
		return 0, errors.New("transient first index failure")
	}
	return s.LogStore.FirstIndex()
}

func (s *flakyLogStore) GetLog(index uint64, log *hraft.Log) error {
	if s.failGet.Swap(false) {
		return errors.New("transient get log failure")
	}
	return s.LogStore.GetLog(index, log)
}

type overrideLogBackend struct {
	storage.Backend
	logs hraft.LogStore
}

func (b *overrideLogBackend) LogStore() hraft.LogStore { return b.logs }

func TestCommittedConfigurationRetriesReadError(t *testing.T) {
	logs := hraft.NewInmemStore()
	storeConfiguration(t, logs, 2, testConfiguration("node-0"))
	storeTestLog(t, logs, 3, hraft.LogCommand, []byte("command"))
	flaky := &flakyLogStore{LogStore: logs}
	flaky.failFirst.Store(true)
	if _, _, available, err := scanCommittedConfiguration(flaky, 3); err == nil || available {
		t.Fatalf("transient scan error = %v available=%v", err, available)
	}
	if _, index, available, err := scanCommittedConfiguration(flaky, 3); err != nil || !available || index != 2 {
		t.Fatalf("retry did not succeed: index=%d available=%v err=%v", index, available, err)
	}

	node := newInternalNode(t)
	stopNodeBackgroundLoops(node)
	node.committedConfig = committedConfigurationCache{}
	original := node.backend
	flakyBackendLogs := &flakyLogStore{LogStore: original.LogStore()}
	flakyBackendLogs.failFirst.Store(true)
	node.backend = &overrideLogBackend{Backend: original, logs: flakyBackendLogs}
	if _, _, available := node.CommittedConfiguration(); available {
		t.Fatal("transient Node scan reported available")
	}
	if _, _, available := node.CommittedConfiguration(); !available {
		t.Fatal("transient Node scan was cached as a completed unavailable result")
	}
}

func TestCommittedConfigurationCachesPerCommitAndReturnsClone(t *testing.T) {
	node := newInternalNode(t)
	stopNodeBackgroundLoops(node)
	configuration, index, available := node.CommittedConfiguration()
	if !available || index == 0 {
		t.Fatalf("available=%v index=%d", available, index)
	}
	if configuration.Servers[0].ID != hraft.ServerID(node.nodeID) {
		t.Fatalf("configuration = %+v", configuration.Servers)
	}
	configuration.Servers[0].ID = "mutated"
	again, againIndex, againAvailable := node.CommittedConfiguration()
	if !againAvailable || againIndex != index || again.Servers[0].ID != hraft.ServerID(node.nodeID) {
		t.Fatalf("cache leaked a mutable configuration: %+v index=%d available=%v", again.Servers, againIndex, againAvailable)
	}

	if err := node.AddNonvoter("nv", "127.0.0.1:1", time.Second); err != nil {
		t.Fatalf("AddNonvoter: %v", err)
	}
	deadline := time.Now().Add(5 * time.Second)
	for {
		configuration, index, available = node.CommittedConfiguration()
		if available && configurationIncludesServer(configuration, "nv") {
			break
		}
		if time.Now().After(deadline) {
			t.Fatalf("committed cache did not advance: %+v available=%v", configuration.Servers, available)
		}
		time.Sleep(10 * time.Millisecond)
	}
	removalIndex, err := node.RemoveServerAt(context.Background(), "nv", index)
	if err != nil {
		t.Fatalf("RemoveServerAt: %v", err)
	}
	if removalIndex < index {
		t.Fatalf("removal index = %d, previous configuration index = %d", removalIndex, index)
	}
	configuration, _, available = node.CommittedConfiguration()
	if !available || configurationIncludesServer(configuration, "nv") {
		t.Fatalf("committed removal was not observed: %+v available=%v", configuration.Servers, available)
	}

	var wg sync.WaitGroup
	for i := 0; i < 16; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			configuration, _, available := node.CommittedConfiguration()
			if !available || len(configuration.Servers) == 0 {
				t.Errorf("concurrent committed view unavailable")
				return
			}
			configuration.Servers[0].ID = "racy"
		}()
	}
	wg.Wait()
}

func TestIsRemovedUnavailableIsFalse(t *testing.T) {
	node := newInternalNode(t)
	stopNodeBackgroundLoops(node)
	node.committedConfig = committedConfigurationCache{}
	original := node.backend
	flaky := &flakyLogStore{LogStore: original.LogStore()}
	flaky.failFirst.Store(true)
	node.backend = &overrideLogBackend{Backend: original, logs: flaky}
	if node.IsRemoved() {
		t.Fatal("unavailable committed view reported removal")
	}
	// Positive local membership may fall back to the latest configuration for
	// readiness after log compaction; absence remains fail-closed.
	if !node.IsVoter() {
		t.Fatal("latest positive membership was not observable during committed unavailability")
	}
	if node.IsNonVoter() {
		t.Fatal("voter reported non-voter membership")
	}
}

func TestRemoveServerAtRejections(t *testing.T) {
	node := newInternalNode(t)
	stopNodeBackgroundLoops(node)
	if _, err := node.RemoveServerAt(context.Background(), node.nodeID, 0); !errors.Is(err, ErrSelfRemovalForbidden) {
		t.Fatalf("self removal err = %v", err)
	}
	node.draining.Store(true)
	if _, err := node.RemoveServerAt(context.Background(), "other", 0); err == nil {
		t.Fatal("draining writer was allowed to remove a server")
	}
	node.draining.Store(false)

	node.desired = fixedDesired{peers: []discovery.Peer{
		{ID: node.nodeID, Address: node.advertise},
		{ID: "other", Address: "127.0.0.1:1"},
	}}
	if _, err := node.RemoveServerAt(context.Background(), "other", 0); !errors.Is(err, ErrDesiredServerRemoval) {
		t.Fatalf("desired target removal err = %v", err)
	}
	node.desired = fixedDesired{peers: []discovery.Peer{{ID: "other", Address: "127.0.0.1:1"}}}
	if _, err := node.RemoveServerAt(context.Background(), "other", 0); !errors.Is(err, ErrNotDesiredLeader) {
		t.Fatalf("undesired leader err = %v", err)
	}
	node.desired = nil
	if err := node.TransferLeadershipTo(context.Background(), node.nodeID, node.advertise); err == nil {
		t.Fatal("leadership transfer to self was allowed")
	}
}

func TestReconcileMembershipCheckpointRecoversCompactedConfiguration(t *testing.T) {
	node := newInternalNode(t)
	stopNodeBackgroundLoops(node)
	for i := 0; i < 300; i++ {
		if _, err := node.Apply(context.Background(), []byte("checkpoint")); err != nil {
			t.Fatalf("apply %d: %v", i, err)
		}
	}
	if err := node.RawRaft().Snapshot().Error(); err != nil {
		t.Fatalf("snapshot: %v", err)
	}
	first, err := node.Storage().LogStore().FirstIndex()
	if err != nil {
		t.Fatal(err)
	}
	if first <= 1 {
		t.Skipf("logs were not compacted (first index %d)", first)
	}
	if _, _, available := node.CommittedConfiguration(); available {
		t.Fatalf("compacted configuration unexpectedly available (first index %d)", first)
	}
	desired := []discovery.Peer{{ID: node.nodeID, Address: node.advertise}}
	if _, _, _, err := node.ReconcileMembership(desired, time.Second); err != nil {
		t.Fatalf("reconcile with checkpoint: %v", err)
	}
	if _, index, available := node.CommittedConfiguration(); !available || index == 0 {
		t.Fatalf("checkpoint did not restore a committed view: index=%d available=%v", index, available)
	}
}

// stubNotifyTransport records AppendEntries requests and replays scripted
// responses. Only the AppendEntries method is exercised.
type stubNotifyTransport struct {
	hraft.Transport
	mu        sync.Mutex
	requests  []*hraft.AppendEntriesRequest
	responses []hraft.AppendEntriesResponse
}

func (t *stubNotifyTransport) AppendEntries(_ hraft.ServerID, _ hraft.ServerAddress, args *hraft.AppendEntriesRequest, resp *hraft.AppendEntriesResponse) error {
	t.mu.Lock()
	defer t.mu.Unlock()
	t.requests = append(t.requests, args)
	if len(t.responses) == 0 {
		*resp = hraft.AppendEntriesResponse{}
		return nil
	}
	next := t.responses[0]
	t.responses = t.responses[1:]
	*resp = next
	return nil
}

func (t *stubNotifyTransport) requestCount() int {
	t.mu.Lock()
	defer t.mu.Unlock()
	return len(t.requests)
}

func (t *stubNotifyTransport) lastRequest() *hraft.AppendEntriesRequest {
	t.mu.Lock()
	defer t.mu.Unlock()
	if len(t.requests) == 0 {
		return nil
	}
	return t.requests[len(t.requests)-1]
}

func notifyTestNode(t *testing.T, logs hraft.LogStore, transport hraft.Transport) *Node {
	t.Helper()
	return &Node{
		nodeID:    "leader-0",
		advertise: "127.0.0.1:8081",
		transport: transport,
		backend:   &overrideLogBackend{logs: logs},
		logger:    observ.NewNoopLogger(),
	}
}

func TestNotifyRemovalCommitRetriesUntilTargetHoldsEntry(t *testing.T) {
	logs := hraft.NewInmemStore()
	if err := logs.StoreLog(&hraft.Log{Index: 9, Term: 2, Type: hraft.LogNoop}); err != nil {
		t.Fatalf("store noop: %v", err)
	}
	storeConfiguration(t, logs, 10, testConfiguration("leader-0"))

	transport := &stubNotifyTransport{responses: []hraft.AppendEntriesResponse{
		// The first notification races the final replication of the removal
		// entry: the target acknowledges but has not stored index 10 yet.
		{Success: true, LastLog: 9},
		{Success: true, LastLog: 10},
	}}
	node := notifyTestNode(t, logs, transport)
	if err := node.notifyRemovalCommit(context.Background(), "removed-1", "127.0.0.1:9", 10); err != nil {
		t.Fatalf("notification: %v", err)
	}

	if got := transport.requestCount(); got != 2 {
		t.Fatalf("notification attempts = %d, want one heartbeat plus one catch-up", got)
	}
	request := transport.lastRequest()
	if request.PrevLogEntry != 9 || request.PrevLogTerm != 2 {
		t.Fatalf("previous index/term = %d/%d, want 9/2", request.PrevLogEntry, request.PrevLogTerm)
	}
	if request.LeaderCommitIndex != 10 || len(request.Entries) != 1 {
		t.Fatalf("commit index = %d entries = %d, want 10/1", request.LeaderCommitIndex, len(request.Entries))
	}
	if request.Entries[0].Index != 10 || request.Entries[0].Type != hraft.LogConfiguration {
		t.Fatalf("catch-up entry = %+v, want the removal configuration at index 10", request.Entries[0])
	}
	if string(request.Addr) != "127.0.0.1:8081" || string(request.ID) != "leader-0" {
		t.Fatalf("header = %q/%q", request.Addr, request.ID)
	}
}

func TestNotifyRemovalCommitFallsBackToEmptyPrefixWhenCompacted(t *testing.T) {
	// Only the removal entry survives compaction; the preceding entry cannot
	// be read, so the notification must use an empty prefix instead of
	// guaranteeing a previous-index rejection.
	logs := hraft.NewInmemStore()
	storeConfiguration(t, logs, 10, testConfiguration("leader-0"))

	transport := &stubNotifyTransport{responses: []hraft.AppendEntriesResponse{
		{Success: true, LastLog: 10},
	}}
	node := notifyTestNode(t, logs, transport)
	if err := node.notifyRemovalCommit(context.Background(), "removed-1", "127.0.0.1:9", 10); err != nil {
		t.Fatalf("notification: %v", err)
	}

	if got := transport.requestCount(); got != 1 {
		t.Fatalf("notification attempts = %d, want 1", got)
	}
	request := transport.lastRequest()
	if request.PrevLogEntry != 0 || request.PrevLogTerm != 0 {
		t.Fatalf("previous index/term = %d/%d, want the empty-prefix fallback", request.PrevLogEntry, request.PrevLogTerm)
	}
}

func TestNotifyRemovalCommitStopsWhenCatchUpPrefixIsUnavailable(t *testing.T) {
	// The removal entry survives compaction but the entries the lagging
	// target needs are gone. The notification must return the sentinel
	// immediately instead of retrying until the drain deadline.
	logs := hraft.NewInmemStore()
	storeConfiguration(t, logs, 10, testConfiguration("leader-0"))

	transport := &stubNotifyTransport{responses: []hraft.AppendEntriesResponse{
		{Success: false, LastLog: 8},
	}}
	node := notifyTestNode(t, logs, transport)
	start := time.Now()
	err := node.notifyRemovalCommit(context.Background(), "removed-1", "127.0.0.1:9", 10)
	if !errors.Is(err, ErrRemovalTargetNotCaughtUp) {
		t.Fatalf("notification err = %v, want ErrRemovalTargetNotCaughtUp", err)
	}
	if elapsed := time.Since(start); elapsed > time.Second {
		t.Fatalf("notification ran %s, want an immediate sentinel", elapsed)
	}
	if got := transport.requestCount(); got != 1 {
		t.Fatalf("notification attempts = %d, want no catch-up after an uncompacted prefix failure", got)
	}
}

func TestRemovalCommitProven(t *testing.T) {
	logs := hraft.NewInmemStore()
	storeConfiguration(t, logs, 2, testConfiguration("leader-0", "nv"))
	storeConfiguration(t, logs, 3, testConfiguration("leader-0"))
	storeTestLog(t, logs, 4, hraft.LogCommand, []byte("command"))

	if !removalCommitProven(logs, 3, 3, "nv") {
		t.Fatal("a committed configuration excluding the target was not proven")
	}
	if removalCommitProven(logs, 3, 3, "leader-0") {
		t.Fatal("a configuration including the target was proven as its removal")
	}
	if removalCommitProven(logs, 2, 3, "nv") {
		t.Fatal("an entry above the commit index was proven")
	}
	if removalCommitProven(logs, 3, 4, "nv") {
		t.Fatal("a non-configuration entry was proven as a removal")
	}
	if removalCommitProven(nil, 3, 3, "nv") {
		t.Fatal("a nil log store was proven")
	}
	storeTestLog(t, logs, 5, hraft.LogCommand, []byte("command"))
	if removalCommitProven(logs, 5, 5, "nv") {
		t.Fatal("a committed non-configuration entry was proven as a removal")
	}
	if removalCommitProven(&brokenGetLogStore{LogStore: logs}, 3, 3, "nv") {
		t.Fatal("an unreadable removal entry was proven")
	}
}

// delayedScanLogStore makes the committed scan fail for a fixed number of
// FirstIndex calls before delegating, delaying the caller's committed view
// while Raft itself keeps operating on the real store.
type delayedScanLogStore struct {
	hraft.LogStore
	failuresRemaining atomic.Int32
}

func (s *delayedScanLogStore) FirstIndex() (uint64, error) {
	if s.failuresRemaining.Add(-1) >= 0 {
		return 0, errors.New("delayed committed scan")
	}
	return s.LogStore.FirstIndex()
}

// RemoveServerAt must confirm a committed removal even when a concurrent
// configuration change re-adds the target before the newest-configuration
// condition can be observed; without the direct-entry proof the confirmation
// loop would never terminate.
func TestRemoveServerAtConfirmsDespiteConcurrentReadd(t *testing.T) {
	node := newInternalNode(t)
	stopNodeBackgroundLoops(node)
	if err := node.AddNonvoter("nv", "127.0.0.1:1", time.Second); err != nil {
		t.Fatalf("add nonvoter: %v", err)
	}
	configuration, configurationIndex, available := node.CommittedConfiguration()
	if !available || !configurationIncludesServer(configuration, "nv") {
		t.Fatalf("committed configuration did not include the nonvoter: %+v available=%v", configuration.Servers, available)
	}

	original := node.backend
	delayed := &delayedScanLogStore{LogStore: original.LogStore()}
	delayed.failuresRemaining.Store(2)
	node.backend = &overrideLogBackend{Backend: original, logs: delayed}

	type removalOutcome struct {
		index uint64
		err   error
	}
	result := make(chan removalOutcome, 1)
	go func() {
		ctx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
		defer cancel()
		index, err := node.RemoveServerAt(ctx, "nv", configurationIndex)
		result <- removalOutcome{index: index, err: err}
	}()

	// Wait until Raft has actually removed the nonvoter, then re-add it before
	// the delayed committed scan can observe the removal. The re-add is a
	// nonvoter so the unreachable address cannot disturb the single-node
	// quorum or leadership lease.
	deadline := time.Now().Add(10 * time.Second)
	for time.Now().Before(deadline) {
		latest, err := node.GetConfiguration()
		if err != nil {
			t.Fatalf("get configuration: %v", err)
		}
		if !configurationIncludesServer(latest, "nv") {
			break
		}
		time.Sleep(5 * time.Millisecond)
	}
	if err := node.AddNonvoter("nv", "127.0.0.1:1", time.Second); err != nil {
		t.Fatalf("re-add nonvoter: %v", err)
	}

	select {
	case outcome := <-result:
		if outcome.err != nil {
			t.Fatalf("RemoveServerAt after concurrent re-add: %v", outcome.err)
		}
		if outcome.index <= configurationIndex {
			t.Fatalf("removal index = %d, want above the previous configuration index %d", outcome.index, configurationIndex)
		}
	case <-time.After(15 * time.Second):
		t.Fatal("RemoveServerAt never confirmed after the target was re-added")
	}

	// Drop the unreachable peer again so the cleanup Close does not wait for
	// its replication dial retries to unwind.
	if err := node.RemoveServer("nv", time.Second); err != nil {
		t.Fatalf("final cleanup remove: %v", err)
	}
}
