package raft

import (
	"context"
	"crypto/tls"
	"errors"
	"net"
	"os"
	"path/filepath"
	"testing"
	"time"

	hraft "github.com/hashicorp/raft"

	"github.com/disaster37/go-raft/autopilot"
	"github.com/disaster37/go-raft/config"
	"github.com/disaster37/go-raft/discovery"
	"github.com/disaster37/go-raft/keyring"
	"github.com/disaster37/go-raft/observ"
	"github.com/disaster37/go-raft/pki"
	"github.com/disaster37/go-raft/storage"
	"github.com/disaster37/go-raft/transport"
)

type erroringPeerResolver struct {
	selfErr    error
	resolveErr error
	self       discovery.Peer
	peers      []discovery.Peer
}

func (r erroringPeerResolver) Self() (discovery.Peer, error) {
	if r.selfErr != nil {
		return discovery.Peer{}, r.selfErr
	}
	return r.self, nil
}

func (r erroringPeerResolver) Resolve() ([]discovery.Peer, error) {
	if r.resolveErr != nil {
		return nil, r.resolveErr
	}
	return r.peers, nil
}

func TestResolveBootstrapStateWithDesiredBranches(t *testing.T) {
	n := &Node{
		cfg:     &config.Config{NodeID: "node-0"},
		logger:  observ.NewNoopLogger(),
		desired: failingDesired{},
	}
	if _, _, err := n.resolveBootstrapStateWithDesired(context.Background()); err == nil {
		t.Fatal("expected desired read error")
	}

	n.desired = fixedDesired{peers: []discovery.Peer{{Address: "a:1"}}}
	if _, _, err := n.resolveBootstrapStateWithDesired(context.Background()); err == nil {
		t.Fatal("expected canonical peer error")
	}

	// The resolver's self ID fills an unset configured node ID.
	n = &Node{
		cfg:     &config.Config{},
		logger:  observ.NewNoopLogger(),
		desired: fixedDesired{peers: []discovery.Peer{{ID: "self", Address: "a:1"}, {ID: "zz", Address: "z:1"}}},
		resolver: discovery.NewPeerResolver(&discovery.Config{
			NodeID:        "self",
			BindAddr:      "127.0.0.1:1",
			AdvertiseAddr: "127.0.0.1:1",
		}),
	}
	nodeID, bootstrap, err := n.resolveBootstrapStateWithDesired(context.Background())
	if err != nil || nodeID != "self" || !bootstrap {
		t.Fatalf("resolver self id=%q bootstrap=%v err=%v", nodeID, bootstrap, err)
	}

	// A failing self lookup falls back to the hostname.
	hostname, err := os.Hostname()
	if err != nil {
		t.Fatal(err)
	}
	n = &Node{
		cfg:      &config.Config{},
		logger:   observ.NewNoopLogger(),
		desired:  fixedDesired{peers: []discovery.Peer{{ID: hostname, Address: "a:1"}, {ID: "zzz", Address: "z:1"}}},
		resolver: erroringPeerResolver{selfErr: errors.New("self")},
	}
	nodeID, bootstrap, err = n.resolveBootstrapStateWithDesired(context.Background())
	if err != nil || nodeID != hostname || !bootstrap {
		t.Fatalf("hostname fallback id=%q bootstrap=%v err=%v", nodeID, bootstrap, err)
	}

	// A resolver-less node uses the hostname as well.
	n.resolver = nil
	if nodeID, _, err = n.resolveBootstrapStateWithDesired(context.Background()); err != nil || nodeID != hostname {
		t.Fatalf("resolver-less id=%q err=%v", nodeID, err)
	}

	n.desired = fixedDesired{peers: []discovery.Peer{{ID: "other", Address: "a:1"}}}
	if _, _, err := n.resolveBootstrapStateWithDesired(context.Background()); err == nil {
		t.Fatal("expected self-not-present error")
	}
}

type plainStore struct {
	kr       *keyring.TLSKeyring
	identity pki.ClusterIdentity
	err      error
}

func (s *plainStore) LoadKeyring(context.Context) (*keyring.TLSKeyring, pki.ClusterIdentity, error) {
	if s.err != nil {
		return nil, s.identity, s.err
	}
	if s.kr == nil {
		return nil, s.identity, pki.ErrRecoverySourceNotFound
	}
	return s.kr.Clone(), s.identity, nil
}

func (s *plainStore) PublishKeyring(context.Context, *keyring.TLSKeyring, pki.ClusterIdentity) error {
	return nil
}

func newRecoveryCoverageNode(dir string) *Node {
	return &Node{
		cfg: &config.Config{
			Dir: dir,
			TLS: config.TLSConfig{Enabled: true, Dir: filepath.Join(dir, "tls")},
		},
		logger:  observ.NewNoopLogger(),
		metrics: observ.NewNoopMetrics(),
		nodeID:  "node-0",
		desired: fixedDesired{peers: []discovery.Peer{{ID: "node-0", Address: "127.0.0.1:1"}}},
	}
}

func testKeyringForNode(t *testing.T, term, index uint64) *keyring.TLSKeyring {
	t.Helper()
	key, err := keyring.GenerateTLSKeyWithGoca(config.PKIModeSelfSigned, "node", "org", []string{"localhost"}, []net.IP{net.ParseIP("127.0.0.1")}, time.Hour, nil, time.Now())
	if err != nil {
		t.Fatal(err)
	}
	key.AppliedIndex = index
	return &keyring.TLSKeyring{Keys: []*keyring.TLSKey{key}, ActiveKeyID: key.ID, Term: term, AppliedIndex: index}
}

func TestResolveRecoverySourceBranches(t *testing.T) {
	ctx := context.Background()

	// TLS disabled: a local cluster identity is generated and persisted.
	dir := t.TempDir()
	n := &Node{cfg: &config.Config{Dir: dir}, logger: observ.NewNoopLogger()}
	if err := n.resolveRecoverySource(ctx, false); err != nil {
		t.Fatalf("tls-disabled resolve: %v", err)
	}
	generated := n.clusterID
	if generated == "" {
		t.Fatal("missing generated cluster id")
	}
	if err := n.resolveRecoverySource(ctx, false); err != nil || n.clusterID != generated {
		t.Fatalf("stable cluster id = %q err=%v", n.clusterID, err)
	}

	// Writing the local identity fails when the data dir is a file.
	file := filepath.Join(t.TempDir(), "file")
	if err := os.WriteFile(file, []byte("x"), 0o600); err != nil {
		t.Fatal(err)
	}
	n = &Node{cfg: &config.Config{Dir: file}, logger: observ.NewNoopLogger()}
	if err := n.resolveRecoverySource(ctx, false); err == nil {
		t.Fatal("expected local cluster id write error")
	}

	// TLS enabled without a store behaves like the plaintext path.
	n = newRecoveryCoverageNode(t.TempDir())
	if err := n.resolveRecoverySource(ctx, false); err != nil || n.clusterID == "" {
		t.Fatalf("store-less resolve club=%q err=%v", n.clusterID, err)
	}

	// A transient store failure without local cache surfaces.
	n = newRecoveryCoverageNode(t.TempDir())
	n.keyringStore = &plainStore{err: errors.New("api outage")}
	if err := n.resolveRecoverySource(ctx, false); err == nil {
		t.Fatal("expected recovery source read error")
	}

	// A cache belonging to a readable local state is used after a transient
	// failure.
	dir = t.TempDir()
	n = newRecoveryCoverageNode(dir)
	cached := testKeyringForNode(t, 2, 2)
	if err := keyring.SaveCache(keyring.CachePath(n.tlsDirPath()), "cached-cluster", 3, cached); err != nil {
		t.Fatal(err)
	}
	n.keyringStore = &plainStore{identity: pki.ClusterIdentity{ClusterID: "cached-cluster"}, err: errors.New("api outage")}
	if err := n.resolveRecoverySource(ctx, true); err != nil {
		t.Fatalf("cache fallback: %v", err)
	}
	if n.clusterID != "cached-cluster" || n.generation != 3 || n.preloadedKeyring == nil || n.preloadSource != "cache" {
		t.Fatalf("cache fallback state = cluster=%q gen=%d keyring=%+v source=%q", n.clusterID, n.generation, n.preloadedKeyring, n.preloadSource)
	}

	// An unreadable cache with no Secret fails closed.
	n = newRecoveryCoverageNode(t.TempDir())
	if err := os.MkdirAll(n.cachePath(), 0o700); err != nil {
		t.Fatal(err)
	}
	n.keyringStore = &plainStore{err: pki.ErrRecoverySourceNotFound}
	if err := n.resolveRecoverySource(ctx, false); err == nil {
		t.Fatal("expected cache read error")
	}

	// Missing Secret while not the bootstrap candidate and no cache is fatal.
	n = newRecoveryCoverageNode(t.TempDir())
	n.cfg.TLS.SecretPollTimeout = time.Millisecond
	n.keyringStore = &plainStore{err: pki.ErrRecoverySourceNotFound}
	if err := n.resolveRecoverySource(ctx, false); err == nil {
		t.Fatal("expected poll timeout error")
	}

	// A fresh bootstrap candidate claims the recovery source and loads the
	// claimed keyring.
	store := &fakeRecoveryStore{}
	n = newRecoveryCoverageNode(t.TempDir())
	n.shouldBootstrap = true
	n.keyringStore = store
	n.opts.BootstrapProvider = store
	if err := n.resolveRecoverySource(ctx, false); err != nil {
		t.Fatalf("claim bootstrap: %v", err)
	}
	if n.clusterID == "" || n.preloadedKeyring == nil || n.preloadSource != "claim" || !n.bootstrapAuthorized {
		t.Fatalf("claim state = cluster=%q keyring=%+v source=%q authorized=%v", n.clusterID, n.preloadedKeyring, n.preloadSource, n.bootstrapAuthorized)
	}

	// A provider that cannot claim fails closed.
	n = newRecoveryCoverageNode(t.TempDir())
	n.shouldBootstrap = true
	n.keyringStore = &plainStore{err: pki.ErrRecoverySourceNotFound}
	n.opts.BootstrapProvider = failingBootstrapProvider{}
	if err := n.resolveRecoverySource(ctx, false); err == nil {
		t.Fatal("expected non-claiming provider error")
	}

	// A claim rejected by the store surfaces.
	n = newRecoveryCoverageNode(t.TempDir())
	n.shouldBootstrap = true
	rejecting := &fakeRecoveryStore{identity: pki.ClusterIdentity{ClusterID: "other-cluster"}}
	n.keyringStore = rejecting
	n.opts.BootstrapProvider = rejecting
	if err := n.resolveRecoverySource(ctx, false); err == nil {
		t.Fatal("expected claim rejection")
	}

	// A readable bootstrap intent path failure surfaces before claiming.
	n = &Node{
		cfg:     &config.Config{Dir: file, TLS: config.TLSConfig{Enabled: true, Dir: filepath.Join(t.TempDir(), "tls")}},
		logger:  observ.NewNoopLogger(),
		metrics: observ.NewNoopMetrics(),
		desired: fixedDesired{peers: []discovery.Peer{{ID: "node-0", Address: "127.0.0.1:1"}}},
	}
	n.shouldBootstrap = true
	claimStore := &fakeRecoveryStore{}
	n.keyringStore = claimStore
	n.opts.BootstrapProvider = claimStore
	if err := n.resolveRecoverySource(ctx, false); err == nil {
		t.Fatal("expected bootstrap intent read error")
	}

	// Secret and equal-version cache coexist.
	dir = t.TempDir()
	n = newRecoveryCoverageNode(dir)
	secret := testKeyringForNode(t, 2, 2)
	store = &fakeRecoveryStore{kr: secret.Clone(), identity: pki.ClusterIdentity{ClusterID: "cluster-a", Generation: 4, BootstrapState: "ready"}}
	n.keyringStore = store
	if err := keyring.SaveCache(keyring.CachePath(n.tlsDirPath()), "cluster-a", 4, secret.Clone()); err != nil {
		t.Fatal(err)
	}
	if err := n.resolveRecoverySource(ctx, true); err != nil {
		t.Fatalf("secret+cache resolve: %v", err)
	}
	if n.clusterID != "cluster-a" || n.generation != 4 || n.preloadSource != "secret-cache" {
		t.Fatalf("secret+cache state = %q %d %q", n.clusterID, n.generation, n.preloadSource)
	}

	// A newer cache wins over the Secret.
	dir = t.TempDir()
	n = newRecoveryCoverageNode(dir)
	store = &fakeRecoveryStore{kr: testKeyringForNode(t, 1, 1), identity: pki.ClusterIdentity{ClusterID: "cluster-a", Generation: 1}}
	n.keyringStore = store
	newer := testKeyringForNode(t, 3, 3)
	if err := keyring.SaveCache(keyring.CachePath(n.tlsDirPath()), "cluster-a", 3, newer); err != nil {
		t.Fatal(err)
	}
	if err := n.resolveRecoverySource(ctx, true); err != nil {
		t.Fatalf("newer cache resolve: %v", err)
	}
	if n.preloadSource != "cache" || n.preloadedKeyring.Term != 3 {
		t.Fatalf("newer cache selected = %q term=%d", n.preloadSource, n.preloadedKeyring.Term)
	}

	// Equal versions with different content are divergence.
	dir = t.TempDir()
	n = newRecoveryCoverageNode(dir)
	secret = testKeyringForNode(t, 2, 2)
	n.keyringStore = &fakeRecoveryStore{kr: secret.Clone(), identity: pki.ClusterIdentity{ClusterID: "cluster-a", Generation: 1}}
	divergent := testKeyringForNode(t, 2, 2)
	if err := keyring.SaveCache(keyring.CachePath(n.tlsDirPath()), "cluster-a", 1, divergent); err != nil {
		t.Fatal(err)
	}
	if err := n.resolveRecoverySource(ctx, true); err == nil {
		t.Fatal("expected secret/cache divergence")
	}

	// An empty Secret cluster identity adopts the persisted local identity.
	dir = t.TempDir()
	n = newRecoveryCoverageNode(dir)
	if err := n.writeLocalClusterID("local-cluster"); err != nil {
		t.Fatal(err)
	}
	n.keyringStore = &fakeRecoveryStore{kr: testKeyringForNode(t, 1, 1), identity: pki.ClusterIdentity{Generation: 1}}
	if err := n.resolveRecoverySource(ctx, false); err != nil {
		t.Fatalf("local identity resolve: %v", err)
	}
	if n.clusterID != "local-cluster" {
		t.Fatalf("cluster id = %q", n.clusterID)
	}

	// Persisting the selected identity fails when the data dir is a file.
	n = &Node{
		cfg:     &config.Config{Dir: file, TLS: config.TLSConfig{Enabled: true, Dir: filepath.Join(t.TempDir(), "tls")}},
		logger:  observ.NewNoopLogger(),
		metrics: observ.NewNoopMetrics(),
		desired: fixedDesired{peers: []discovery.Peer{{ID: "node-0", Address: "127.0.0.1:1"}}},
	}
	n.keyringStore = &fakeRecoveryStore{kr: testKeyringForNode(t, 1, 1), identity: pki.ClusterIdentity{ClusterID: "cluster-a", Generation: 1}}
	if err := n.resolveRecoverySource(ctx, false); err == nil {
		t.Fatal("expected local identity write error")
	}
}

func newTombstoneCoverageNode(t *testing.T, desired discovery.DesiredPeerSource) *Node {
	t.Helper()
	dir := t.TempDir()
	n := &Node{
		cfg:       &config.Config{Dir: dir, TLS: config.TLSConfig{Dir: filepath.Join(dir, "tls")}},
		logger:    observ.NewNoopLogger(),
		metrics:   observ.NewNoopMetrics(),
		nodeID:    "node-1",
		clusterID: "cluster-a",
		desired:   desired,
	}
	if err := os.MkdirAll(n.tlsDirPath(), 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(dir, "raft.db"), []byte("state"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := n.persistTombstone(1); err != nil {
		t.Fatal(err)
	}
	return n
}

func TestCleanRejoinIfTombstonedBranches(t *testing.T) {
	ctx := context.Background()

	// A tombstone path that cannot be read surfaces.
	n := newTombstoneCoverageNode(t, fixedDesired{peers: []discovery.Peer{{ID: "node-1", Address: "127.0.0.1:1"}}})
	if err := os.Remove(n.tombstonePath()); err != nil {
		t.Fatal(err)
	}
	if err := os.MkdirAll(n.tombstonePath(), 0o700); err != nil {
		t.Fatal(err)
	}
	if err := n.cleanRejoinIfTombstoned(ctx, true); err == nil {
		t.Fatal("expected tombstone read error")
	}

	// Desired-peer resolution failure aborts before wiping.
	n = newTombstoneCoverageNode(t, failingDesired{})
	if err := n.cleanRejoinIfTombstoned(ctx, true); err == nil {
		t.Fatal("expected desired peer error")
	}

	// A node that is no longer desired keeps its data.
	n = newTombstoneCoverageNode(t, excludingDesired{})
	if err := n.cleanRejoinIfTombstoned(ctx, true); err != nil {
		t.Fatalf("undesired clean rejoin: %v", err)
	}
	if _, err := os.Stat(filepath.Join(n.cfg.Dir, "raft.db")); err != nil {
		t.Fatal("undesired node state was wiped")
	}

	// A store read failure after state removal surfaces.
	n = newTombstoneCoverageNode(t, fixedDesired{peers: []discovery.Peer{{ID: "node-1", Address: "127.0.0.1:1"}}})
	n.keyringStore = &fakeRecoveryStore{loadErr: errors.New("api outage")}
	if err := n.cleanRejoinIfTombstoned(ctx, true); err == nil {
		t.Fatal("expected reload error")
	}

	// A changed recovery-source cluster identity surfaces.
	n = newTombstoneCoverageNode(t, fixedDesired{peers: []discovery.Peer{{ID: "node-1", Address: "127.0.0.1:1"}}})
	n.keyringStore = &fakeRecoveryStore{kr: testKeyringForNode(t, 1, 1), identity: pki.ClusterIdentity{ClusterID: "cluster-b"}}
	if err := n.cleanRejoinIfTombstoned(ctx, true); err == nil {
		t.Fatal("expected cluster identity change error")
	}

	// A successful clean rejoin reloads the keyring and clears the tombstone.
	n = newTombstoneCoverageNode(t, fixedDesired{peers: []discovery.Peer{{ID: "node-1", Address: "127.0.0.1:1"}}})
	reloaded := testKeyringForNode(t, 5, 5)
	n.keyringStore = &fakeRecoveryStore{kr: reloaded.Clone(), identity: pki.ClusterIdentity{ClusterID: "cluster-a"}}
	if err := n.cleanRejoinIfTombstoned(ctx, true); err != nil {
		t.Fatalf("clean rejoin: %v", err)
	}
	if !n.cleanRejoined || n.preloadedKeyring == nil || n.preloadSource != "clean-rejoin" {
		t.Fatalf("clean rejoin state = %v %+v %q", n.cleanRejoined, n.preloadedKeyring, n.preloadSource)
	}
	if _, err := os.Stat(n.tombstonePath()); !os.IsNotExist(err) {
		t.Fatal("tombstone survived clean rejoin")
	}

	// State removal failures surface.
	n = newTombstoneCoverageNode(t, fixedDesired{peers: []discovery.Peer{{ID: "node-1", Address: "127.0.0.1:1"}}})
	raftDB := filepath.Join(n.cfg.Dir, "raft.db")
	if err := os.Remove(raftDB); err != nil {
		t.Fatal(err)
	}
	if err := os.MkdirAll(filepath.Join(raftDB, "child"), 0o700); err != nil {
		t.Fatal(err)
	}
	if err := n.cleanRejoinIfTombstoned(ctx, true); err == nil {
		t.Fatal("expected raft state clear error")
	}

	// Cache/leaf removal failures surface.
	for _, name := range []string{keyring.CacheFileName, pki.LeafFileName} {
		n = newTombstoneCoverageNode(t, fixedDesired{peers: []discovery.Peer{{ID: "node-1", Address: "127.0.0.1:1"}}})
		target := filepath.Join(n.tlsDirPath(), name)
		if name == keyring.CacheFileName {
			target = n.cachePath()
		}
		if err := os.MkdirAll(target, 0o700); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(filepath.Join(target, "child"), []byte("x"), 0o600); err != nil {
			t.Fatal(err)
		}
		if err := n.cleanRejoinIfTombstoned(ctx, true); err == nil {
			t.Fatalf("expected %s removal error", name)
		}
	}
}

func TestEnsureRemovalSafeBranches(t *testing.T) {
	n := &Node{nodeID: "local", logger: observ.NewNoopLogger()}
	lastVoter := hraft.Configuration{Servers: []hraft.Server{{ID: "local", Suffrage: hraft.Voter}}}
	if err := n.ensureRemovalSafe(lastVoter, lastVoter.Servers[0]); err == nil {
		t.Fatal("expected last-voter rejection")
	}
	nonVoter := hraft.Configuration{Servers: []hraft.Server{{ID: "local", Suffrage: hraft.Nonvoter}}}
	if err := n.ensureRemovalSafe(nonVoter, nonVoter.Servers[0]); err != nil {
		t.Fatalf("non-voter removal: %v", err)
	}

	target := hraft.Server{ID: "target", Suffrage: hraft.Voter}
	configWithRemotes := hraft.Configuration{Servers: []hraft.Server{
		target,
		{ID: "r1", Suffrage: hraft.Voter},
		{ID: "r2", Suffrage: hraft.Voter},
		{ID: "r3", Suffrage: hraft.Voter},
	}}
	ap := autopilot.New(config.AutopilotConfig{Enabled: true}, nil, "local", nil, nil, nil)
	n.autopilotPtr.Store(ap)
	if err := n.ensureRemovalSafe(configWithRemotes, target); err == nil {
		t.Fatal("expected quorum rejection without healthy followers")
	}
	ap.RecordEcho(autopilot.EchoUpdate{NodeID: "r1", AppliedIndex: 1})
	ap.RecordEcho(autopilot.EchoUpdate{NodeID: "r2", AppliedIndex: 1})
	ap.RecordEcho(autopilot.EchoUpdate{NodeID: "r3", AppliedIndex: 1})
	if err := n.ensureRemovalSafe(configWithRemotes, target); err != nil {
		t.Fatalf("healthy removal: %v", err)
	}
}

func startGateNode(t *testing.T) *Node {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = ln.Close() })
	cfg := config.DefaultConfig()
	cfg.Dir = t.TempDir()
	cfg.NodeID = "internal-node"
	cfg.BindAddr = ln.Addr().String()
	cfg.AdvertiseAddr = ln.Addr().String()
	cfg.Storage.Backend = config.StorageBackendInmem
	cfg.Autopilot.Enabled = false
	cfg.Join.Interval = time.Hour
	n, err := NewNode(context.Background(), &cfg, NodeOptions{CustomListener: ln})
	if err != nil {
		t.Fatal(err)
	}
	if err := n.Start(context.Background()); err != nil {
		t.Fatalf("start gate node: %v", err)
	}
	waitCtx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	if err := n.WaitForLeader(waitCtx); err != nil {
		t.Fatalf("gate node leader: %v", err)
	}
	t.Cleanup(func() { _ = n.Close() })
	return n
}

func TestKeyringInstalledMultiServerGate(t *testing.T) {
	live := startGateNode(t)
	if err := live.raft.AddVoter("remote-1", "127.0.0.1:1", 0, 5*time.Second).Error(); err != nil {
		t.Fatal(err)
	}

	provider := transport.NewDynamicTLSProvider(tls.Certificate{}, nil, nil, true)
	manager, err := keyring.NewManager(keyring.ManagerConfig{
		ClusterID:      "cluster",
		PKIMode:        config.PKIModeSelfSigned,
		NodeCommonName: "node",
		Organization:   "org",
		TLSProvider:    provider,
	})
	if err != nil {
		t.Fatal(err)
	}
	n := &Node{raft: live.raft, nodeID: "internal-node", keyringManager: manager, metrics: observ.NewNoopMetrics()}
	if ok, err := n.KeyringInstalled(context.Background(), testKeyringForNode(t, 1, 1), "digest"); err != nil || ok {
		t.Fatalf("gate without installed keyring = %v err=%v", ok, err)
	}

	kr := testKeyringForNode(t, 1, 1)
	if _, err := manager.InstallTLSKeyring(kr, keyring.InstallOptions{Source: "test", SkipCache: true}); err != nil {
		t.Fatal(err)
	}
	digest, err := kr.CanonicalDigest("cluster")
	if err != nil {
		t.Fatal(err)
	}
	if ok, err := n.KeyringInstalled(context.Background(), testKeyringForNode(t, 2, 2), digest); err != nil || ok {
		t.Fatalf("version mismatch gate = %v err=%v", ok, err)
	}
	if ok, err := n.KeyringInstalled(context.Background(), kr, "wrong-digest"); err != nil || ok {
		t.Fatalf("digest mismatch gate = %v err=%v", ok, err)
	}

	// A recorded install error blocks the gate even when the digest matches.
	divergent := kr.Clone()
	divergent.Keys[0].KeyPEM = "different"
	if _, err := manager.InstallTLSKeyring(divergent, keyring.InstallOptions{Source: "test", SkipCache: true}); err == nil {
		t.Fatal("expected divergence installation error")
	}
	if ok, err := n.KeyringInstalled(context.Background(), kr, digest); err != nil || ok {
		t.Fatalf("install-error gate = %v err=%v", ok, err)
	}
	if _, err := manager.InstallTLSKeyring(kr, keyring.InstallOptions{Source: "retry", SkipCache: true}); err != nil {
		t.Fatal(err)
	}

	// Without autopilot state every remote server blocks the gate.
	n.autopilotPtr.Store(nil)
	if ok, err := n.KeyringInstalled(context.Background(), kr, digest); err != nil || ok {
		t.Fatalf("missing autopilot gate = %v err=%v", ok, err)
	}
	ap := autopilot.New(config.AutopilotConfig{Enabled: true}, nil, "internal-node", nil, nil, nil)
	n.autopilotPtr.Store(ap)
	if ok, err := n.KeyringInstalled(context.Background(), kr, digest); err != nil || ok {
		t.Fatalf("unknown remote gate = %v err=%v", ok, err)
	}
	ap.RecordEcho(autopilot.EchoUpdate{NodeID: "remote-1", KeyringInstallError: "boom"})
	if ok, err := n.KeyringInstalled(context.Background(), kr, digest); err != nil || ok {
		t.Fatalf("remote install-error gate = %v err=%v", ok, err)
	}
	ap.RecordEcho(autopilot.EchoUpdate{NodeID: "remote-1", InstalledTerm: 9, InstalledLogIndex: 9, InstalledDigest: digest})
	if ok, err := n.KeyringInstalled(context.Background(), kr, digest); err != nil || ok {
		t.Fatalf("remote mismatch gate = %v err=%v", ok, err)
	}
	ap.RecordEcho(autopilot.EchoUpdate{NodeID: "remote-1", InstalledTerm: kr.Term, InstalledLogIndex: kr.AppliedIndex, InstalledDigest: digest})
	if ok, err := n.KeyringInstalled(context.Background(), kr, digest); err != nil || !ok {
		t.Fatalf("satisfied remote gate = %v err=%v", ok, err)
	}

	// A node without a running Raft instance surfaces the configuration error.
	isolated := &Node{keyringManager: manager, metrics: observ.NewNoopMetrics(), nodeID: "internal-node"}
	if _, err := isolated.KeyringInstalled(context.Background(), kr, digest); err == nil {
		t.Fatal("expected configuration error without raft")
	}
}

type staticBootstrapProvider struct {
	mat *pki.BootstrapMaterial
	err error
}

func (p staticBootstrapProvider) EnsureBootstrapMaterial(context.Context) (*pki.BootstrapMaterial, error) {
	return p.mat, p.err
}

type failingBootstrapProvider struct{}

func (failingBootstrapProvider) EnsureBootstrapMaterial(context.Context) (*pki.BootstrapMaterial, error) {
	return nil, errors.New("bootstrap unavailable")
}

func validBootstrapMaterial(t *testing.T, clusterID string) *pki.BootstrapMaterial {
	t.Helper()
	ca, err := pki.NewMintingCA("ca", "org", 365*24*time.Hour)
	if err != nil {
		t.Fatal(err)
	}
	certPEM, keyPEM, err := ca.EncodePEM()
	if err != nil {
		t.Fatal(err)
	}
	return &pki.BootstrapMaterial{ClusterID: clusterID, CACertPEM: certPEM, CAKeyPEM: keyPEM}
}

func newSetupTLSNode(t *testing.T, cfg *config.Config, opts NodeOptions) *Node {
	t.Helper()
	n, err := NewNode(context.Background(), cfg, opts)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = n.Close() })
	return n
}

func TestSetupTLSCoverageBranches(t *testing.T) {
	base := func() *config.Config {
		cfg := config.DefaultConfig()
		cfg.Dir = t.TempDir()
		cfg.NodeID = "tls-node"
		cfg.TLS.Enabled = true
		cfg.TLS.KeyringRotationEnabled = false
		cfg.Autopilot.Enabled = false
		return &cfg
	}

	// Successful local bootstrap installs the keyring and notifies.
	notified := make(chan uint64, 1)
	n := newSetupTLSNode(t, base(), NodeOptions{
		OnKeyringInstalled: func(kr *keyring.TLSKeyring) { notified <- kr.Term },
	})
	if err := n.setupTLS(context.Background()); err != nil {
		t.Fatalf("setupTLS: %v", err)
	}
	select {
	case <-notified:
	case <-time.After(2 * time.Second):
		t.Fatal("setupTLS did not notify the installed keyring")
	}

	// Bootstrap provider failures surface.
	n = newSetupTLSNode(t, base(), NodeOptions{BootstrapProvider: failingBootstrapProvider{}})
	if err := n.setupTLS(context.Background()); err == nil {
		t.Fatal("expected bootstrap material error")
	}

	// A provider-supplied cluster identity is adopted.
	cfg := base()
	n = newSetupTLSNode(t, cfg, NodeOptions{BootstrapProvider: staticBootstrapProvider{mat: validBootstrapMaterial(t, "material-cluster")}})
	if err := n.setupTLS(context.Background()); err != nil {
		t.Fatalf("material cluster setup: %v", err)
	}
	if n.clusterID != "material-cluster" {
		t.Fatalf("cluster id = %q", n.clusterID)
	}

	// Without a material cluster identity the digest of the CA is used.
	n = newSetupTLSNode(t, base(), NodeOptions{BootstrapProvider: staticBootstrapProvider{mat: validBootstrapMaterial(t, "")}})
	if err := n.setupTLS(context.Background()); err != nil {
		t.Fatalf("derived cluster setup: %v", err)
	}
	if n.clusterID == "" {
		t.Fatal("missing derived cluster identity")
	}

	// Persisting the local cluster identity can fail.
	fileDir := t.TempDir()
	file := filepath.Join(fileDir, "file")
	if err := os.WriteFile(file, []byte("x"), 0o600); err != nil {
		t.Fatal(err)
	}
	cfg = base()
	cfg.Dir = file
	cfg.TLS.Dir = filepath.Join(t.TempDir(), "tls")
	n = newSetupTLSNode(t, cfg, NodeOptions{BootstrapProvider: staticBootstrapProvider{mat: validBootstrapMaterial(t, "material-cluster")}})
	if err := n.setupTLS(context.Background()); err == nil {
		t.Fatal("expected local cluster id write error")
	}

	// Invalid leaf material is rejected.
	mat := validBootstrapMaterial(t, "cluster")
	mat.LeafCertPEM = []byte("bad")
	mat.LeafKeyPEM = []byte("bad")
	n = newSetupTLSNode(t, base(), NodeOptions{BootstrapProvider: staticBootstrapProvider{mat: mat}})
	if err := n.setupTLS(context.Background()); err == nil {
		t.Fatal("expected leaf parse error")
	}

	// Missing leaf and CA key is rejected.
	mat = validBootstrapMaterial(t, "cluster")
	mat.CAKeyPEM = nil
	n = newSetupTLSNode(t, base(), NodeOptions{BootstrapProvider: staticBootstrapProvider{mat: mat}})
	if err := n.setupTLS(context.Background()); err == nil {
		t.Fatal("expected missing leaf/CA key error")
	}

	// An invalid CA private key is rejected.
	mat = validBootstrapMaterial(t, "cluster")
	mat.CAKeyPEM = []byte("bad")
	n = newSetupTLSNode(t, base(), NodeOptions{BootstrapProvider: staticBootstrapProvider{mat: mat}})
	if err := n.setupTLS(context.Background()); err == nil {
		t.Fatal("expected CA load error")
	}

	// Sealing the bootstrap CA key fails.
	n = newSetupTLSNode(t, base(), NodeOptions{
		BootstrapProvider: staticBootstrapProvider{mat: validBootstrapMaterial(t, "cluster")},
		Sealer:            &keyringFailingSealer{},
	})
	if err := n.setupTLS(context.Background()); err == nil {
		t.Fatal("expected seed sealing error")
	}

	// A preloaded keyring that cannot be installed surfaces.
	cfg = base()
	cfg.TLS.PKIMode = config.PKIModeSharedCA
	badPreload := testKeyringForNode(t, 1, 1)
	badPreload.Keys[0].PKIMode = string(config.PKIModeSharedCA)
	badPreload.Keys[0].KeyPEM = "bad"
	n = newSetupTLSNode(t, cfg, NodeOptions{})
	n.preloadedKeyring = badPreload
	if err := n.setupTLS(context.Background()); err == nil {
		t.Fatal("expected preloaded keyring install error")
	}

	// Persistence failure during the static bootstrap install surfaces.
	cfg = base()
	brokenTLS := filepath.Join(t.TempDir(), "tls-file")
	if err := os.WriteFile(brokenTLS, []byte("x"), 0o600); err != nil {
		t.Fatal(err)
	}
	cfg.TLS.Dir = brokenTLS
	n = newSetupTLSNode(t, cfg, NodeOptions{BootstrapProvider: staticBootstrapProvider{mat: validBootstrapMaterial(t, "cluster")}})
	if err := n.setupTLS(context.Background()); err == nil {
		t.Fatal("expected static keyring install error")
	}
}

// keyringFailingSealer fails sealing while remaining a storage.Sealer.
type keyringFailingSealer struct{}

func (keyringFailingSealer) Seal([]byte) (storage.EncryptedValue, error) {
	return storage.EncryptedValue{}, errors.New("seal")
}

func (keyringFailingSealer) Open(storage.EncryptedValue) ([]byte, error) {
	return nil, errors.New("open")
}

func (keyringFailingSealer) SealString(string) (string, error) { return "", errors.New("seal") }

func (keyringFailingSealer) OpenString(string) (string, error) { return "", errors.New("open") }

func TestStartErrorBranches(t *testing.T) {
	// Starting a closed node fails.
	n := &Node{cfg: &config.Config{}, logger: observ.NewNoopLogger()}
	n.closed.Store(true)
	if err := n.Start(context.Background()); !errors.Is(err, ErrAlreadyClosed) {
		t.Fatalf("closed Start err = %v", err)
	}

	// Desired-peer resolution failure aborts Start.
	cfg := config.DefaultConfig()
	cfg.Dir = t.TempDir()
	cfg.NodeID = "start-node"
	cfg.Autopilot.Enabled = false
	cfg.Join.Interval = time.Hour
	n, err := NewNode(context.Background(), &cfg, NodeOptions{DesiredPeers: failingDesired{}})
	if err != nil {
		t.Fatal(err)
	}
	if err := n.Start(context.Background()); err == nil {
		t.Fatal("expected desired peer Start error")
	}

	// A bind conflict surfaces from the transport constructor.
	occupied, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer occupied.Close()
	cfg = config.DefaultConfig()
	cfg.Dir = t.TempDir()
	cfg.NodeID = "conflict-node"
	cfg.BindAddr = occupied.Addr().String()
	cfg.AdvertiseAddr = occupied.Addr().String()
	cfg.Autopilot.Enabled = false
	cfg.Join.Interval = time.Hour
	n, err = NewNode(context.Background(), &cfg, NodeOptions{})
	if err != nil {
		t.Fatal(err)
	}
	if err := n.Start(context.Background()); err == nil {
		t.Fatal("expected bind conflict error")
	}
}

func TestStartAdditionalErrorBranches(t *testing.T) {
	base := func() *config.Config {
		cfg := config.DefaultConfig()
		cfg.Dir = t.TempDir()
		cfg.NodeID = "start-branch"
		cfg.Autopilot.Enabled = false
		cfg.Join.Interval = time.Hour
		return &cfg
	}
	start := func(t *testing.T, cfg *config.Config, opts NodeOptions) error {
		t.Helper()
		n, err := NewNode(context.Background(), cfg, opts)
		if err != nil {
			t.Fatalf("NewNode: %v", err)
		}
		return n.Start(context.Background())
	}

	// Mkdir failure.
	parent := filepath.Join(t.TempDir(), "file")
	if err := os.WriteFile(parent, []byte("x"), 0o600); err != nil {
		t.Fatal(err)
	}
	cfg := base()
	cfg.Dir = filepath.Join(parent, "data")
	if err := start(t, cfg, NodeOptions{}); err == nil {
		t.Fatal("expected data dir creation error")
	}

	// Recovery-source read failure.
	cfg = base()
	cfg.TLS.Enabled = true
	store := &fakeRecoveryStore{loadErr: errors.New("api outage")}
	if err := start(t, cfg, NodeOptions{BootstrapProvider: store}); err == nil {
		t.Fatal("expected recovery source error")
	}

	// TLS setup failure after the recovery identity is established.
	cfg = base()
	cfg.TLS.Enabled = true
	if err := start(t, cfg, NodeOptions{BootstrapProvider: failingBootstrapProvider{}}); err == nil {
		t.Fatal("expected TLS setup error")
	}

	// Recovery mode cannot clear a non-empty raft.db directory.
	cfg = base()
	cfg.RecoveryMode = true
	raftDB := filepath.Join(cfg.Dir, "raft.db")
	if err := os.MkdirAll(filepath.Join(raftDB, "child"), 0o700); err != nil {
		t.Fatal(err)
	}
	if err := start(t, cfg, NodeOptions{}); err == nil {
		t.Fatal("expected raft state clear error")
	}

	// Recovery mode surfaces a cache removal failure.
	cfg = base()
	cfg.RecoveryMode = true
	cacheDir := keyring.CachePath(filepath.Join(cfg.Dir, "tls"))
	if err := os.MkdirAll(filepath.Join(cacheDir, "child"), 0o700); err != nil {
		t.Fatal(err)
	}
	if err := start(t, cfg, NodeOptions{}); err == nil {
		t.Fatal("expected keyring cache removal error")
	}

	// Snapshot-store creation failure surfaces from OpenBackend.
	cfg = base()
	if err := os.WriteFile(filepath.Join(cfg.Dir, "snapshots"), []byte("x"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := start(t, cfg, NodeOptions{}); err == nil {
		t.Fatal("expected snapshot store error")
	}
}
