package raft

import (
	"context"
	"crypto/tls"
	"encoding/json"
	"errors"
	"fmt"
	"net"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	hraft "github.com/hashicorp/raft"
	"github.com/prometheus/client_golang/prometheus"

	"github.com/disaster37/go-raft/config"
	"github.com/disaster37/go-raft/discovery"
	"github.com/disaster37/go-raft/fsm"
	"github.com/disaster37/go-raft/keyring"
	"github.com/disaster37/go-raft/observ"
	"github.com/disaster37/go-raft/pki"
	"github.com/disaster37/go-raft/transport"
)

type fakeRecoveryStore struct {
	mu         sync.Mutex
	kr         *keyring.TLSKeyring
	identity   pki.ClusterIdentity
	loadErr    error
	claims     int
	bootstraps int
	ready      bool
}

func (f *fakeRecoveryStore) EnsureBootstrapMaterial(context.Context) (*pki.BootstrapMaterial, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	return f.materialLocked(), nil
}

func (f *fakeRecoveryStore) LoadKeyring(context.Context) (*keyring.TLSKeyring, pki.ClusterIdentity, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	if f.loadErr != nil {
		return nil, f.identity, f.loadErr
	}
	if f.kr == nil {
		return nil, pki.ClusterIdentity{}, pki.ErrRecoverySourceNotFound
	}
	return f.kr.Clone(), f.identity, nil
}

func (f *fakeRecoveryStore) ClaimBootstrap(_ context.Context, intent *pki.BootstrapIntent) (*pki.BootstrapMaterial, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	if f.identity.ClusterID != "" && f.identity.ClusterID != intent.ClusterID {
		return nil, ErrRecoveryUnauthorized
	}
	if f.kr == nil {
		key, err := keyring.GenerateTLSKeyWithGoca(config.PKIModeSelfSigned, "fake", "org", []string{"localhost"}, []net.IP{net.ParseIP("127.0.0.1")}, time.Hour, nil, time.Now())
		if err != nil {
			return nil, err
		}
		f.kr = &keyring.TLSKeyring{Keys: []*keyring.TLSKey{key}, ActiveKeyID: key.ID, Term: 1}
	}
	f.identity = pki.ClusterIdentity{ClusterID: intent.ClusterID, BootstrapToken: intent.BootstrapToken, BootstrapState: "claimed"}
	f.claims++
	return f.materialLocked(), nil
}

func (f *fakeRecoveryStore) MarkBootstrapReady(context.Context, pki.ClusterIdentity) error {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.identity.BootstrapState = "ready"
	f.ready = true
	f.bootstraps++
	return nil
}

func (f *fakeRecoveryStore) PublishKeyring(_ context.Context, kr *keyring.TLSKeyring, identity pki.ClusterIdentity) error {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.kr = kr.Clone()
	// Publication preserves unrelated bootstrap metadata, matching the real
	// versioned Secret store.
	if identity.ClusterID != "" {
		f.identity.ClusterID = identity.ClusterID
	}
	if identity.BootstrapToken != "" {
		f.identity.BootstrapToken = identity.BootstrapToken
	}
	if identity.BootstrapState != "" {
		f.identity.BootstrapState = identity.BootstrapState
	}
	if identity.Generation != 0 {
		f.identity.Generation = identity.Generation
	}
	return nil
}

func (f *fakeRecoveryStore) materialLocked() *pki.BootstrapMaterial {
	raw, _ := json.Marshal(f.kr)
	mat := &pki.BootstrapMaterial{
		ClusterID:      f.identity.ClusterID,
		BootstrapToken: f.identity.BootstrapToken,
		BootstrapState: f.identity.BootstrapState,
		KeyringJSON:    raw,
	}
	if active := f.kr.GetActive(); active != nil {
		mat.CACertPEM = active.CertPEM
		mat.CAKeyPEM = []byte(active.KeyPEM)
	}
	return mat
}

func startClaimNode(t *testing.T, dir string, store *fakeRecoveryStore) *Node {
	t.Helper()
	return startClaimNodeWithOptions(t, dir, store, nil)
}

func startClaimNodeWithOptions(t *testing.T, dir string, store *fakeRecoveryStore, mutate func(*NodeOptions)) *Node {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = ln.Close() })
	cfg := config.DefaultConfig()
	cfg.Dir = dir
	cfg.NodeID = "node-0"
	cfg.BindAddr = ln.Addr().String()
	cfg.AdvertiseAddr = ln.Addr().String()
	cfg.Storage.Backend = config.StorageBackendRaftBoltDB
	cfg.TLS.Enabled = true
	cfg.TLS.PKIMode = config.PKIModeSelfSigned
	cfg.TLS.KeyringRotationEnabled = true
	cfg.TLS.RotationCheckInterval = 20 * time.Millisecond
	cfg.TLS.RotationPeriod = time.Hour
	cfg.Autopilot.Enabled = false
	cfg.Join.Interval = 50 * time.Millisecond
	opts := NodeOptions{CustomListener: ln, BootstrapProvider: store}
	if mutate != nil {
		mutate(&opts)
	}
	n, err := NewNode(context.Background(), &cfg, opts)
	if err != nil {
		t.Fatal(err)
	}
	if err := n.Start(context.Background()); err != nil {
		t.Fatalf("Start: %v", err)
	}
	t.Cleanup(func() { _ = n.Close() })
	return n
}

func TestNodeBootstrapClaimAndReplacementPVC(t *testing.T) {
	store := &fakeRecoveryStore{}
	ctx, cancel := context.WithTimeout(context.Background(), 60*time.Second)
	defer cancel()

	dirA := t.TempDir()
	first := startClaimNode(t, dirA, store)
	if err := first.WaitForLeader(ctx); err != nil {
		t.Fatalf("first Start: %v", err)
	}
	store.mu.Lock()
	if store.claims != 1 || !store.ready {
		t.Fatalf("claims=%d ready=%v", store.claims, store.ready)
	}
	clusterID := store.identity.ClusterID
	store.mu.Unlock()
	if clusterID == "" {
		t.Fatal("empty cluster id")
	}
	localID, err := os.ReadFile(filepath.Join(dirA, "cluster-id"))
	if err != nil || string(localID) != clusterID {
		t.Fatalf("local cluster id = %q err=%v", localID, err)
	}
	if err := first.Close(); err != nil {
		t.Fatal(err)
	}

	// A replacement PVC has the same Secret but no local bootstrap intent. It
	// must never create a competing cluster.
	dirB := t.TempDir()
	replacement := startClaimNode(t, dirB, store)
	shortCtx, shortCancel := context.WithTimeout(context.Background(), 2*time.Second)
	err = replacement.WaitForLeader(shortCtx)
	shortCancel()
	if err == nil {
		t.Fatal("replacement PVC became a leader without joining an existing cluster")
	}
	store.mu.Lock()
	if store.bootstraps != 1 {
		t.Fatalf("replacement PVC bootstrapped again: %d", store.bootstraps)
	}
	store.mu.Unlock()
	if localID, err := os.ReadFile(filepath.Join(dirB, "cluster-id")); err != nil || string(localID) != clusterID {
		t.Fatalf("replacement PVC minted a new cluster identity: %q err=%v", localID, err)
	}
	_ = replacement.Close()

	// A claimant that crashed after writing its intent but before marking the
	// Secret ready may resume exactly that claim.
	store.mu.Lock()
	store.identity.BootstrapState = "claimed"
	store.ready = false
	token := store.identity.BootstrapToken
	store.mu.Unlock()
	dirC := t.TempDir()
	intent := &pki.BootstrapIntent{ClusterID: clusterID, BootstrapToken: token, CreatedAt: time.Now().UTC()}
	if err := pki.WriteBootstrapIntent(dirC, intent); err != nil {
		t.Fatal(err)
	}
	resumed := startClaimNode(t, dirC, store)
	resumeCtx, resumeCancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer resumeCancel()
	if err := resumed.WaitForLeader(resumeCtx); err != nil {
		t.Fatalf("resumed claimant: %v", err)
	}
	store.mu.Lock()
	if store.bootstraps != 2 {
		t.Fatalf("resumed claim did not bootstrap: %d", store.bootstraps)
	}
	store.mu.Unlock()
}

func TestSortPeersByOrdinal(t *testing.T) {
	peers := []discovery.Peer{
		{ID: "sts-10", Address: "sts-10:1"},
		{ID: "sts-2", Address: "sts-2:1"},
		{ID: "sts-0", Address: "sts-0:1"},
	}
	sortPeersByOrdinal(peers)
	want := []string{"sts-0", "sts-2", "sts-10"}
	for i := range want {
		if peers[i].ID != want[i] {
			t.Fatalf("order = %v", peers)
		}
	}
	if !peerOrdinalGreater("sts-10", "sts-2") {
		t.Fatal("ordinal comparison is lexicographic")
	}
}

type fixedDesired struct {
	peers []discovery.Peer
}

func (f fixedDesired) ResolveDesiredPeers(context.Context) ([]discovery.Peer, int64, error) {
	return f.peers, 1, nil
}

func TestCleanRejoinRejectsUnrelatedTombstone(t *testing.T) {
	dir := t.TempDir()
	n := &Node{
		cfg:       &config.Config{Dir: dir, TLS: config.TLSConfig{Dir: filepath.Join(dir, "tls")}},
		logger:    observ.NewNoopLogger(),
		nodeID:    "node-1",
		clusterID: "cluster-a",
		desired:   fixedDesired{peers: []discovery.Peer{{ID: "node-1", Address: "127.0.0.1:1"}}},
	}
	sentinel := filepath.Join(dir, "raft.db")
	if err := os.WriteFile(sentinel, []byte("state"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := n.persistTombstone(1); err != nil {
		t.Fatal(err)
	}
	// Tamper with the cluster identity.
	raw, _ := os.ReadFile(n.tombstonePath())
	var tomb tombstone
	_ = json.Unmarshal(raw, &tomb)
	tomb.ClusterID = "cluster-b"
	raw, _ = json.Marshal(tomb)
	if err := os.WriteFile(n.tombstonePath(), raw, 0o600); err != nil {
		t.Fatal(err)
	}
	if err := n.cleanRejoinIfTombstoned(context.Background(), true); err != nil {
		t.Fatal(err)
	}
	if _, err := os.Stat(sentinel); err != nil {
		t.Fatal("unrelated tombstone wiped data")
	}
	// A matching tombstone for a desired ordinal wipes state and removes the
	// tombstone.
	tomb.ClusterID = "cluster-a"
	raw, _ = json.Marshal(tomb)
	if err := os.WriteFile(n.tombstonePath(), raw, 0o600); err != nil {
		t.Fatal(err)
	}
	if err := n.cleanRejoinIfTombstoned(context.Background(), true); err != nil {
		t.Fatal(err)
	}
	if _, err := os.Stat(sentinel); !os.IsNotExist(err) {
		t.Fatal("matching tombstone did not wipe data")
	}
	if _, err := os.Stat(n.tombstonePath()); !os.IsNotExist(err) {
		t.Fatal("tombstone was not removed")
	}
}

// Plan §3.7 step 1: drain must stop new rotation transitions, so a keyring
// commit cannot race the shutdown path.
func TestApplyKeyringBlockedWhileDraining(t *testing.T) {
	n := newInternalNode(t)
	key, err := keyring.GenerateTLSKeyWithGoca(config.PKIModeSelfSigned, "drain", "org", nil, nil, time.Hour, nil, time.Now())
	if err != nil {
		t.Fatal(err)
	}
	kr := &keyring.TLSKeyring{Keys: []*keyring.TLSKey{key}, ActiveKeyID: key.ID, Term: 1}
	if _, err := n.ApplyKeyring(context.Background(), kr); err != nil {
		t.Fatalf("base path should reach raft: %v", err)
	}
	n.draining.Store(true)
	_, err = n.ApplyKeyring(context.Background(), kr)
	if err == nil || !strings.Contains(err.Error(), "draining") {
		t.Fatalf("expected draining error, got %v", err)
	}
}

// The transition gate opens for a true single-server cluster once the local
// durable installation matches, and a divergent digest must block it.
func TestKeyringInstalledSingleServerGate(t *testing.T) {
	store := &fakeRecoveryStore{}
	n := startClaimNode(t, t.TempDir(), store)
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()
	if err := n.WaitForLeader(ctx); err != nil {
		t.Fatalf("wait for leader: %v", err)
	}
	deadline := time.Now().Add(15 * time.Second)
	var kr *keyring.TLSKeyring
	for kr == nil {
		kr = n.fsm.Keyring()
		if time.Now().After(deadline) {
			t.Fatal("keyring was never seeded")
		}
		time.Sleep(20 * time.Millisecond)
	}
	digest, err := kr.CanonicalDigest(n.clusterID)
	if err != nil {
		t.Fatal(err)
	}
	for {
		ok, gateErr := n.KeyringInstalled(context.Background(), kr, digest)
		if gateErr != nil {
			t.Fatalf("gate: %v", gateErr)
		}
		if ok {
			break
		}
		if time.Now().After(deadline) {
			t.Fatal("single-server gate never satisfied by the local durable install")
		}
		time.Sleep(20 * time.Millisecond)
	}
	if ok, _ := n.KeyringInstalled(context.Background(), kr, "not-the-required-digest"); ok {
		t.Fatal("a divergent digest must block the gate")
	}
}

type nonBlockingDenyGate struct{}

func (nonBlockingDenyGate) KeyringInstalled(context.Context, *keyring.TLSKeyring, string) (bool, error) {
	return false, nil
}

func TestValidateRotatorConfigRequiresProductionDependencies(t *testing.T) {
	n := &Node{}
	mu := &sync.Mutex{}
	base := keyring.RotatorConfig{Applier: n, Manager: &keyring.Manager{}, Gate: nonBlockingDenyGate{}, TransitionMu: mu}
	if err := validateRotatorConfig(base); err != nil {
		t.Fatalf("valid config rejected: %v", err)
	}
	cases := []struct {
		name string
		cfg  keyring.RotatorConfig
	}{
		{"applier", keyring.RotatorConfig{Manager: base.Manager, Gate: base.Gate, TransitionMu: mu}},
		{"manager", keyring.RotatorConfig{Applier: n, Gate: base.Gate, TransitionMu: mu}},
		{"gate", keyring.RotatorConfig{Applier: n, Manager: base.Manager, TransitionMu: mu}},
		{"lock", keyring.RotatorConfig{Applier: n, Manager: base.Manager, Gate: base.Gate}},
	}
	for _, tc := range cases {
		if err := validateRotatorConfig(tc.cfg); err == nil {
			t.Fatalf("missing %s dependency was accepted", tc.name)
		}
	}
}

func TestConfigureRotatorSeamRunsAfterProductionWiring(t *testing.T) {
	store := &fakeRecoveryStore{}
	var captured keyring.RotatorConfig
	node := startClaimNodeWithOptions(t, t.TempDir(), store, func(opts *NodeOptions) {
		opts.ConfigureRotator = func(cfg *keyring.RotatorConfig) {
			captured = *cfg
			if cfg.Applier == nil || cfg.Manager == nil || cfg.Gate == nil || cfg.TransitionMu == nil {
				t.Error("production rotator dependencies were not wired before ConfigureRotator")
			}
			if cfg.Seed == nil || cfg.BeforeActivate == nil && cfg.AfterPrune == nil {
				// Seed is always production-wired; at least one publication
				// hook must exist for a store-backed node.
				t.Error("production rotator seed/publication wiring is missing")
			}
			// Tests may decorate the gate without touching the real
			// applier, transition lock, or publication hooks.
			cfg.Gate = nonBlockingDenyGate{}
		}
	})
	if node == nil {
		t.Fatal("node did not start")
	}
	if captured.Applier == nil || captured.Manager == nil || captured.Gate == nil || captured.TransitionMu == nil {
		t.Fatal("ConfigureRotator did not observe production wiring")
	}
}

func newRefreshTestNode(t *testing.T) (*Node, *keyring.Manager, *fakeRecoveryStore, *keyring.TLSKeyring) {
	t.Helper()
	key, err := keyring.GenerateTLSKeyWithGoca(config.PKIModeSelfSigned, "key-1", "org", nil, nil, time.Hour, nil, time.Now())
	if err != nil {
		t.Fatal(err)
	}
	key.AppliedIndex = 1
	initial := &keyring.TLSKeyring{Keys: []*keyring.TLSKey{key}, ActiveKeyID: key.ID, Term: 1, AppliedIndex: 1}
	provider := transport.NewDynamicTLSProvider(tls.Certificate{}, nil, nil, true)
	manager, err := keyring.NewManager(keyring.ManagerConfig{
		ClusterID:      "cluster",
		Generation:     1,
		PKIMode:        config.PKIModeSelfSigned,
		NodeCommonName: "node",
		Organization:   "org",
		TLSProvider:    provider,
	})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := manager.InstallTLSKeyring(initial, keyring.InstallOptions{Source: "test"}); err != nil {
		t.Fatal(err)
	}
	store := &fakeRecoveryStore{kr: initial.Clone(), identity: pki.ClusterIdentity{ClusterID: "cluster", Generation: 1}}
	n := &Node{
		clusterID:      "cluster",
		generation:     1,
		keyringManager: manager,
		keyringStore:   store,
		logger:         observ.NewNoopLogger(),
		metrics:        observ.NewNoopMetrics(),
	}
	n.started.Store(true)
	return n, manager, store, initial
}

func nextSelfSignedKeyring(t *testing.T, term, index uint64) *keyring.TLSKeyring {
	t.Helper()
	key, err := keyring.GenerateTLSKeyWithGoca(config.PKIModeSelfSigned, fmt.Sprintf("key-%d", term), "org", nil, nil, time.Hour, nil, time.Now())
	if err != nil {
		t.Fatal(err)
	}
	key.AppliedIndex = index
	return &keyring.TLSKeyring{Keys: []*keyring.TLSKey{key}, ActiveKeyID: key.ID, Term: term, AppliedIndex: index}
}

func TestRecoveryRefreshEnforcesIdentityGenerationAndDrain(t *testing.T) {
	n, manager, store, _ := newRefreshTestNode(t)
	ctx := context.Background()
	newer := nextSelfSignedKeyring(t, 2, 2)

	store.mu.Lock()
	store.kr = newer.Clone()
	store.identity = pki.ClusterIdentity{ClusterID: "other-cluster", Generation: 1}
	store.mu.Unlock()
	if err := n.refreshRecoveryKeyring(ctx, time.Second); err != nil {
		t.Fatalf("cluster mismatch refresh: %v", err)
	}
	if manager.CurrentKeyring().Term != 1 {
		t.Fatal("refresh installed a foreign cluster keyring")
	}

	store.mu.Lock()
	store.identity = pki.ClusterIdentity{ClusterID: "cluster", Generation: 2}
	store.mu.Unlock()
	if err := n.refreshRecoveryKeyring(ctx, time.Second); err != nil {
		t.Fatalf("generation mismatch refresh: %v", err)
	}
	if manager.CurrentKeyring().Term != 1 {
		t.Fatal("refresh repaired a generation mismatch")
	}

	store.mu.Lock()
	store.identity = pki.ClusterIdentity{ClusterID: "cluster", Generation: 1}
	store.mu.Unlock()
	if err := n.refreshRecoveryKeyring(ctx, time.Second); err != nil {
		t.Fatalf("newer refresh: %v", err)
	}
	if manager.CurrentKeyring().Term != 2 || !n.keyringReady.Load() {
		t.Fatalf("newer Secret was not installed: term=%d ready=%v", manager.CurrentKeyring().Term, n.keyringReady.Load())
	}

	// Drain is terminal and must skip refresh entirely.
	n.draining.Store(true)
	newest := nextSelfSignedKeyring(t, 3, 3)
	store.mu.Lock()
	store.kr = newest.Clone()
	store.mu.Unlock()
	if err := n.refreshRecoveryKeyring(ctx, time.Second); err != nil {
		t.Fatalf("draining refresh: %v", err)
	}
	if manager.CurrentKeyring().Term != 2 {
		t.Fatal("refresh ran while draining")
	}
	n.draining.Store(false)

	// A transient read failure leaves the provider unchanged.
	store.mu.Lock()
	store.loadErr = errors.New("secret API outage")
	store.mu.Unlock()
	if err := n.refreshRecoveryKeyring(ctx, time.Second); err == nil {
		t.Fatal("expected transient read failure")
	}
	if manager.CurrentKeyring().Term != 2 || manager.InstallError() != "" {
		t.Fatalf("transient read changed provider: term=%d err=%q", manager.CurrentKeyring().Term, manager.InstallError())
	}
}

func TestRecoveryRefreshDivergenceCannotBeClearedByOlderFSM(t *testing.T) {
	n, manager, store, _ := newRefreshTestNode(t)
	ctx := context.Background()
	current := manager.CurrentKeyring()

	divergent := nextSelfSignedKeyring(t, current.Term, current.AppliedIndex)
	store.mu.Lock()
	store.kr = divergent.Clone()
	store.mu.Unlock()
	if err := n.refreshRecoveryKeyring(ctx, time.Second); err == nil {
		t.Fatal("expected equal-version divergence")
	}
	if !n.recoveryBlocked() || n.effectiveKeyringInstallError() == "" {
		t.Fatal("divergence did not remain required")
	}
	if manager.CurrentKeyring().AppliedIndex != current.AppliedIndex {
		t.Fatal("divergence changed the installed keyring")
	}

	// An older FSM retry of the currently installed state may succeed, but it
	// must not clear the newer required Secret state.
	if err := n.onKeyring(current.Clone()); err != nil {
		t.Fatalf("older FSM retry: %v", err)
	}
	if !n.recoveryBlocked() || n.effectiveKeyringInstallError() == "" {
		t.Fatal("older FSM retry cleared the required recovery state")
	}
	if n.keyringReady.Load() {
		t.Fatal("older FSM retry made the node keyring-ready")
	}

	// A Secret that again matches the installed state clears the requirement.
	store.mu.Lock()
	store.kr = current.Clone()
	store.mu.Unlock()
	if err := n.refreshRecoveryKeyring(ctx, time.Second); err != nil {
		t.Fatalf("matching Secret refresh: %v", err)
	}
	if n.recoveryBlocked() || n.effectiveKeyringInstallError() != "" {
		t.Fatalf("matching Secret did not clear recovery: %q", n.effectiveKeyringInstallError())
	}
	if !n.keyringReady.Load() {
		t.Fatal("matching Secret did not restore keyring readiness")
	}
}

// A Secret older than the locally committed FSM keyring must not clear a
// newer installation error or restore readiness. Only the retry loop may
// reconcile the newer committed state.
func TestRecoveryRefreshOlderSecretCannotClearNewerFSMError(t *testing.T) {
	n, manager, store, initial := newRefreshTestNode(t)
	divergent := initial.Clone()
	divergent.Keys[0].KeyPEM = "different"
	if _, err := manager.InstallTLSKeyring(divergent, keyring.InstallOptions{Source: "test"}); err == nil {
		t.Fatal("expected equal-version divergence to record an error")
	}
	if manager.InstallError() == "" {
		t.Fatal("missing manager install error")
	}

	// The FSM has already committed a newer ACTIVE_DUAL keyring while the
	// Secret still serves an older STAGED view.
	newer := nextSelfSignedKeyring(t, 3, 3)
	envelope := fsm.NewEnvelopeFSM(fsm.NewMemoryKVFSM(nil), nil, nil, nil)
	payload, err := json.Marshal(newer)
	if err != nil {
		t.Fatal(err)
	}
	command := append([]byte{0xFF, 'R', 'S', 'Y', fsm.SysKindSetKeyring}, payload...)
	if resp := envelope.Apply(&hraft.Log{Index: 3, Data: command}); resp != nil {
		t.Fatalf("apply committed keyring: %v", resp)
	}
	n.fsm = envelope

	older := nextSelfSignedKeyring(t, 2, 2)
	store.mu.Lock()
	store.kr = older.Clone()
	store.mu.Unlock()
	if err := n.refreshRecoveryKeyring(context.Background(), time.Second); err != nil {
		t.Fatalf("refresh with older Secret: %v", err)
	}
	if manager.CurrentKeyring().Term != initial.Term {
		t.Fatalf("older Secret replaced the provider: term=%d", manager.CurrentKeyring().Term)
	}
	if manager.InstallError() == "" {
		t.Fatal("older Secret cleared the newer installation error")
	}
	if n.keyringReady.Load() {
		t.Fatal("older Secret restored readiness")
	}
}

func metricValueForTest(t *testing.T, reg *prometheus.Registry, name string, labels map[string]string) float64 {
	t.Helper()
	families, err := reg.Gather()
	if err != nil {
		t.Fatal(err)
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

type selfDesired struct{}

func (selfDesired) ResolveDesiredPeers(context.Context) ([]discovery.Peer, int64, error) {
	return []discovery.Peer{{ID: "node-0", Address: "127.0.0.1:1"}}, 1, nil
}

func TestDrainIsTerminalAndPublishesReadinessAndMetrics(t *testing.T) {
	reg := prometheus.NewRegistry()
	metrics := observ.NewPrometheusMetrics(reg)
	n := &Node{
		cfg:     &config.Config{},
		logger:  observ.NewNoopLogger(),
		metrics: metrics,
		nodeID:  "node-0",
		desired: selfDesired{},
	}
	metrics.SetReadiness(true)
	ctx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
	defer cancel()
	mode, err := n.DrainForShutdown(ctx)
	if err != nil {
		t.Fatalf("drain: %v", err)
	}
	if mode != ShutdownRestart {
		t.Fatalf("mode = %q", mode)
	}
	if !n.draining.Load() {
		t.Fatal("drain-requested state was reset")
	}
	if n.IsCleanState() {
		t.Fatal("readiness returned true after drain")
	}
	if got := metricValueForTest(t, reg, "raft_ready", nil); got != 0 {
		t.Fatalf("raft_ready = %v during drain", got)
	}
	if got := metricValueForTest(t, reg, "raft_drain_mode", map[string]string{"mode": string(ShutdownRestart)}); got <= 0 {
		t.Fatalf("restart drain metric = %v", got)
	}
	if err := n.Close(); err != nil {
		t.Fatal(err)
	}
	if got := metricValueForTest(t, reg, "raft_ready", nil); got != 0 {
		t.Fatalf("raft_ready = %v after close", got)
	}
}

type failingDesired struct{}

func (failingDesired) ResolveDesiredPeers(context.Context) ([]discovery.Peer, int64, error) {
	return nil, 0, errors.New("desired read outage")
}

type excludingDesired struct{}

func (excludingDesired) ResolveDesiredPeers(context.Context) ([]discovery.Peer, int64, error) {
	return []discovery.Peer{{ID: "other", Address: "127.0.0.1:1"}}, 1, nil
}

func TestDrainErrorAndTimeoutMetricsIncludeEmptyMode(t *testing.T) {
	reg := prometheus.NewRegistry()
	metrics := observ.NewPrometheusMetrics(reg)
	n := &Node{
		cfg:     &config.Config{Join: config.JoinConfig{ReconcileTimeout: time.Second}},
		logger:  observ.NewNoopLogger(),
		metrics: metrics,
		nodeID:  "node-0",
		desired: failingDesired{},
	}
	mode, err := n.DrainForShutdown(context.Background())
	if err == nil || mode != "" {
		t.Fatalf("mode=%q err=%v", mode, err)
	}
	if !n.draining.Load() {
		t.Fatal("drain error reset the terminal drain state")
	}
	if got := metricValueForTest(t, reg, "raft_drain_mode", map[string]string{"mode": "error"}); got <= 0 {
		t.Fatalf("error drain metric = %v", got)
	}

	reg = prometheus.NewRegistry()
	metrics = observ.NewPrometheusMetrics(reg)
	n = &Node{
		cfg:     &config.Config{Join: config.JoinConfig{ReconcileTimeout: time.Second}},
		logger:  observ.NewNoopLogger(),
		metrics: metrics,
		nodeID:  "node-0",
		desired: excludingDesired{},
	}
	ctx, cancel := context.WithTimeout(context.Background(), 100*time.Millisecond)
	defer cancel()
	mode, err = n.DrainForShutdown(ctx)
	if err == nil || mode != "" {
		t.Fatalf("timeout mode=%q err=%v", mode, err)
	}
	if got := metricValueForTest(t, reg, "raft_drain_mode", map[string]string{"mode": "timeout"}); got <= 0 {
		t.Fatalf("timeout drain metric = %v", got)
	}
	if !n.draining.Load() {
		t.Fatal("drain timeout reset the terminal drain state")
	}
}

func TestKeyringInstallFailurePublishesReadinessFalse(t *testing.T) {
	reg := prometheus.NewRegistry()
	metrics := observ.NewPrometheusMetrics(reg)
	metrics.SetReadiness(true)
	dir := t.TempDir()
	file := filepath.Join(dir, "file")
	if err := os.WriteFile(file, []byte("x"), 0o600); err != nil {
		t.Fatal(err)
	}
	provider := transport.NewDynamicTLSProvider(tls.Certificate{}, nil, nil, true)
	manager, err := keyring.NewManager(keyring.ManagerConfig{
		ClusterID:      "cluster",
		Generation:     1,
		PKIMode:        config.PKIModeSelfSigned,
		NodeCommonName: "node",
		Organization:   "org",
		TLSProvider:    provider,
		CachePath:      filepath.Join(file, keyring.CacheFileName),
	})
	if err != nil {
		t.Fatal(err)
	}
	n := &Node{
		keyringManager: manager,
		metrics:        metrics,
		logger:         observ.NewNoopLogger(),
		readinessWake:  make(chan struct{}, 1),
	}
	key := nextSelfSignedKeyring(t, 1, 1)
	if err := n.onKeyring(key); err == nil {
		t.Fatal("expected cache failure")
	}
	if n.keyringReady.Load() {
		t.Fatal("keyring-ready remained true after install failure")
	}
	if got := metricValueForTest(t, reg, "raft_ready", nil); got != 0 {
		t.Fatalf("raft_ready = %v after install failure", got)
	}
}

// A local keyring cache belonging to a different cluster identity must be
// deleted when a valid recovery source exists (plan §3.4), not merely ignored.
func TestResolveRecoverySourceDeletesForeignClusterCache(t *testing.T) {
	dir := t.TempDir()
	tlsDir := filepath.Join(dir, "tls")
	if err := os.MkdirAll(tlsDir, 0o700); err != nil {
		t.Fatal(err)
	}
	foreignKey, err := keyring.GenerateTLSKeyWithGoca(config.PKIModeSelfSigned, "foreign", "org", nil, nil, time.Hour, nil, time.Now())
	if err != nil {
		t.Fatal(err)
	}
	foreign := &keyring.TLSKeyring{Keys: []*keyring.TLSKey{foreignKey}, ActiveKeyID: foreignKey.ID, Term: 9, AppliedIndex: 9}
	if err := keyring.SaveCache(keyring.CachePath(tlsDir), "other-cluster", 1, foreign); err != nil {
		t.Fatal(err)
	}
	store := &fakeRecoveryStore{}
	currentKey, err := keyring.GenerateTLSKeyWithGoca(config.PKIModeSelfSigned, "current", "org", nil, nil, time.Hour, nil, time.Now())
	if err != nil {
		t.Fatal(err)
	}
	store.kr = &keyring.TLSKeyring{Keys: []*keyring.TLSKey{currentKey}, ActiveKeyID: currentKey.ID, Term: 2, AppliedIndex: 2}
	store.identity = pki.ClusterIdentity{ClusterID: "my-cluster", BootstrapState: "ready"}

	n := &Node{
		cfg:     &config.Config{Dir: dir, TLS: config.TLSConfig{Dir: tlsDir, Enabled: true}},
		logger:  observ.NewNoopLogger(),
		nodeID:  "node-0",
		desired: fixedDesired{peers: []discovery.Peer{{ID: "node-0", Address: "127.0.0.1:1"}}},
	}
	n.keyringStore = store
	if err := n.resolveRecoverySource(context.Background(), false); err != nil {
		t.Fatalf("resolve recovery source: %v", err)
	}
	if _, statErr := os.Stat(keyring.CachePath(tlsDir)); !os.IsNotExist(statErr) {
		t.Fatal("foreign-cluster cache was not deleted")
	}
	if n.clusterID != "my-cluster" || n.preloadedKeyring == nil || n.preloadedKeyring.Term != 2 {
		t.Fatalf("selected = cluster %q preloaded %+v", n.clusterID, n.preloadedKeyring)
	}
}
