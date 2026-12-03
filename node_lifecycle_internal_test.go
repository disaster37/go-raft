package raft

import (
	"context"
	"encoding/json"
	"net"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/disaster37/go-raft/config"
	"github.com/disaster37/go-raft/discovery"
	"github.com/disaster37/go-raft/keyring"
	"github.com/disaster37/go-raft/observ"
	"github.com/disaster37/go-raft/pki"
)

type fakeRecoveryStore struct {
	mu         sync.Mutex
	kr         *keyring.TLSKeyring
	identity   pki.ClusterIdentity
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
	f.identity = identity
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
	if err := n.persistTombstone(); err != nil {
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
