package integration

import (
	"bytes"
	"context"
	"crypto/tls"
	"crypto/x509"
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
	"github.com/sirupsen/logrus"

	raft "github.com/disaster37/go-raft"
	"github.com/disaster37/go-raft/config"
	"github.com/disaster37/go-raft/discovery"
	"github.com/disaster37/go-raft/fsm"
	"github.com/disaster37/go-raft/keyring"
	"github.com/disaster37/go-raft/observ"
	"github.com/disaster37/go-raft/pki"
	"github.com/disaster37/go-raft/testutil"
)

var (
	errStoreConflict    = errors.New("keyring store conflict")
	errSnapshotSentinel = errors.New("snapshot unavailable")
)

type publishRecord struct {
	keyring  *keyring.TLSKeyring
	identity pki.ClusterIdentity
}

// fakeKeyringStore is one synchronized keyring.Store shared by every node in a
// test cluster. It keeps one cluster identity/generation, rejects older
// publications, records every accepted bundle, and exposes independent read,
// NotFound, conflict, and publish failures.
type fakeKeyringStore struct {
	mu sync.Mutex

	clusterID      string
	generation     uint64
	bootstrapToken string
	bootstrapState string
	kr             *keyring.TLSKeyring
	records        []publishRecord

	loadErr      error
	notFound     bool
	publishErr   error
	conflictOnce bool

	claimMaterial *pki.BootstrapMaterial
	onPublish     func(*keyring.TLSKeyring, pki.ClusterIdentity) error
	pkiMode       config.PKIMode
	claimCalls    int
}

func newFakeKeyringStore(clusterID string) *fakeKeyringStore {
	return newFakeKeyringStoreMode(clusterID, config.PKIModeSharedCA)
}

func newFakeKeyringStoreMode(clusterID string, mode config.PKIMode) *fakeKeyringStore {
	if mode == "" {
		mode = config.PKIModeSharedCA
	}
	return &fakeKeyringStore{clusterID: clusterID, generation: 1, pkiMode: mode}
}

func (s *fakeKeyringStore) identityLocked() pki.ClusterIdentity {
	return pki.ClusterIdentity{
		ClusterID:      s.clusterID,
		BootstrapToken: s.bootstrapToken,
		BootstrapState: s.bootstrapState,
		Generation:     s.generation,
	}
}

func (s *fakeKeyringStore) materialLocked() *pki.BootstrapMaterial {
	mat := &pki.BootstrapMaterial{
		ClusterID:      s.clusterID,
		BootstrapToken: s.bootstrapToken,
		BootstrapState: s.bootstrapState,
		Generation:     s.generation,
	}
	if s.kr == nil {
		return mat
	}
	if active := s.kr.GetActive(); active != nil {
		mat.CACertPEM = append([]byte(nil), active.CertPEM...)
		mat.CAKeyPEM = []byte(active.KeyPEM)
		mat.KeyringTerm = s.kr.Term
		mat.KeyringIndex = s.kr.AppliedIndex
	}
	if raw, err := json.Marshal(s.kr); err == nil {
		mat.KeyringJSON = raw
	}
	return mat
}

func (s *fakeKeyringStore) EnsureBootstrapMaterial(context.Context) (*pki.BootstrapMaterial, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.claimMaterial != nil {
		copied := *s.claimMaterial
		return &copied, nil
	}
	if s.kr == nil {
		return nil, pki.ErrRecoverySourceNotFound
	}
	return s.materialLocked(), nil
}

func (s *fakeKeyringStore) LoadKeyring(context.Context) (*keyring.TLSKeyring, pki.ClusterIdentity, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.loadErr != nil {
		return nil, s.identityLocked(), s.loadErr
	}
	if s.notFound || s.kr == nil {
		return nil, s.identityLocked(), pki.ErrRecoverySourceNotFound
	}
	return s.kr.Clone(), s.identityLocked(), nil
}

func (s *fakeKeyringStore) ClaimBootstrap(_ context.Context, intent *pki.BootstrapIntent) (*pki.BootstrapMaterial, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.claimCalls++
	if s.clusterID != "" && s.clusterID != intent.ClusterID {
		return nil, fmt.Errorf("bootstrap claim cluster mismatch: %q != %q", intent.ClusterID, s.clusterID)
	}
	if s.kr == nil {
		key, err := keyring.GenerateTLSKeyWithGoca(
			s.pkiMode, "raft-ca", "test-org",
			[]string{"localhost"}, []net.IP{net.ParseIP("127.0.0.1")}, time.Hour, nil, time.Now(),
		)
		if err != nil {
			return nil, err
		}
		s.kr = &keyring.TLSKeyring{Keys: []*keyring.TLSKey{key}, ActiveKeyID: key.ID, Term: 1, AppliedIndex: 1}
	}
	s.clusterID = intent.ClusterID
	s.bootstrapToken = intent.BootstrapToken
	s.bootstrapState = "claimed"
	return s.materialLocked(), nil
}

func (s *fakeKeyringStore) MarkBootstrapReady(_ context.Context, identity pki.ClusterIdentity) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	if identity.ClusterID != "" && s.clusterID != "" && identity.ClusterID != s.clusterID {
		return fmt.Errorf("mark bootstrap ready: cluster mismatch")
	}
	s.bootstrapState = "ready"
	return nil
}

// PublishKeyring never regresses and rejects equal-version divergence. This is
// the shared publication contract every node observes.
func (s *fakeKeyringStore) PublishKeyring(_ context.Context, kr *keyring.TLSKeyring, identity pki.ClusterIdentity) error {
	s.mu.Lock()
	publishErr := s.publishErr
	conflict := s.conflictOnce
	s.conflictOnce = false
	onPublish := s.onPublish
	s.mu.Unlock()

	if publishErr != nil {
		return publishErr
	}
	if conflict {
		return errStoreConflict
	}
	if kr == nil {
		return fmt.Errorf("publish nil keyring")
	}
	if identity.ClusterID != "" && s.clusterID != "" && identity.ClusterID != s.clusterID {
		return fmt.Errorf("publish cluster mismatch: %q != %q", identity.ClusterID, s.clusterID)
	}

	cloned := kr.Clone()
	if onPublish != nil {
		if err := onPublish(cloned, identity); err != nil {
			return err
		}
	}

	s.mu.Lock()
	defer s.mu.Unlock()
	if s.kr != nil {
		switch cloned.CompareVersion(s.kr) {
		case -1:
			return fmt.Errorf("publish older keyring term=%d index=%d", cloned.Term, cloned.AppliedIndex)
		case 0:
			existingDigest, err := s.kr.CanonicalDigest(s.clusterID)
			if err != nil {
				return err
			}
			incomingDigest, err := cloned.CanonicalDigest(s.clusterID)
			if err != nil {
				return err
			}
			if existingDigest != incomingDigest {
				return fmt.Errorf("publish equal-version divergence")
			}
			s.records = append(s.records, publishRecord{keyring: cloned, identity: identity})
			return nil
		}
	}
	s.kr = cloned
	if identity.Generation > s.generation {
		s.generation = identity.Generation
	}
	if identity.ClusterID != "" {
		s.clusterID = identity.ClusterID
	}
	s.records = append(s.records, publishRecord{keyring: cloned, identity: identity})
	return nil
}

func (s *fakeKeyringStore) setLoadError(err error) {
	s.mu.Lock()
	s.loadErr = err
	s.mu.Unlock()
}

func (s *fakeKeyringStore) setNotFound(notFound bool) {
	s.mu.Lock()
	s.notFound = notFound
	s.mu.Unlock()
}

func (s *fakeKeyringStore) setPublishError(err error) {
	s.mu.Lock()
	s.publishErr = err
	s.mu.Unlock()
}

func (s *fakeKeyringStore) failNextPublishWithConflict() {
	s.mu.Lock()
	s.conflictOnce = true
	s.mu.Unlock()
}

func (s *fakeKeyringStore) published() []publishRecord {
	s.mu.Lock()
	defer s.mu.Unlock()
	out := make([]publishRecord, len(s.records))
	copy(out, s.records)
	return out
}

func (s *fakeKeyringStore) current() *keyring.TLSKeyring {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.kr.Clone()
}

func (s *fakeKeyringStore) clusterIdentity() pki.ClusterIdentity {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.identityLocked()
}

func (s *fakeKeyringStore) claims() int {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.claimCalls
}

// denyGate is a nonblocking transition gate. It never holds the cluster
// transition lock while waiting.
type denyGate struct {
	mu    sync.Mutex
	allow bool
	calls int
}

func (g *denyGate) KeyringInstalled(context.Context, *keyring.TLSKeyring, string) (bool, error) {
	g.mu.Lock()
	defer g.mu.Unlock()
	g.calls++
	return g.allow, nil
}

func (g *denyGate) setAllowed(allow bool) {
	g.mu.Lock()
	g.allow = allow
	g.mu.Unlock()
}

func (g *denyGate) callCount() int {
	g.mu.Lock()
	defer g.mu.Unlock()
	return g.calls
}

type safeBuffer struct {
	mu  sync.Mutex
	buf bytes.Buffer
}

func (b *safeBuffer) Write(p []byte) (int, error) {
	b.mu.Lock()
	defer b.mu.Unlock()
	return b.buf.Write(p)
}

func (b *safeBuffer) String() string {
	b.mu.Lock()
	defer b.mu.Unlock()
	return b.buf.String()
}

func newCaptureLogger() (observ.Logger, *safeBuffer) {
	buf := &safeBuffer{}
	logger := logrus.New()
	logger.SetOutput(buf)
	logger.SetLevel(logrus.DebugLevel)
	return observ.NewLogrusAdapter(logger), buf
}

func newNodeMetricsAndRegistry() (*observ.PrometheusMetrics, *prometheus.Registry) {
	reg := prometheus.NewRegistry()
	return observ.NewPrometheusMetrics(reg), reg
}

// newStoreCluster builds a SharedCA cluster backed by one fake keyring store.
// startCount controls how many nodes start immediately; remaining nodes are
// started later with startTestNode.
func newStoreCluster(t *testing.T, count, startCount int, store *fakeKeyringStore, mutate func(i int, cfg *config.Config, opts *raft.NodeOptions)) []*testNode {
	t.Helper()
	return newStoreClusterWithListenerWrap(t, count, startCount, store, nil, mutate)
}

func newStoreClusterWithListenerWrap(t *testing.T, count, startCount int, store *fakeKeyringStore, wrap func(i int, ln net.Listener) net.Listener, mutate func(i int, cfg *config.Config, opts *raft.NodeOptions)) []*testNode {
	t.Helper()
	ctx := context.Background()
	listeners := make([]net.Listener, count)
	addrs := make([]string, count)
	for i := 0; i < count; i++ {
		listeners[i] = testutil.FreeListener(t)
		addrs[i] = listeners[i].Addr().String()
	}
	peers := make([]config.PeerConfig, count)
	for i := 0; i < count; i++ {
		peers[i] = config.PeerConfig{ID: nodeID(i), Address: addrs[i]}
	}
	nodes := make([]*testNode, count)
	for i := 0; i < count; i++ {
		dir := t.TempDir()
		cfg := config.DefaultConfig()
		cfg.Dir = dir
		cfg.NodeID = nodeID(i)
		cfg.BindAddr = addrs[i]
		cfg.AdvertiseAddr = addrs[i]
		cfg.Discovery.Peers = peers
		cfg.Discovery.Replicas = count
		cfg.PerformanceMultiplier = 0.2
		cfg.ApplyTimeout = 5 * time.Second
		cfg.SnapshotThreshold = 20
		cfg.SnapshotInterval = 200 * time.Millisecond
		cfg.Join.Interval = 100 * time.Millisecond
		cfg.Join.ReconcileTimeout = 2 * time.Second
		cfg.Autopilot.Enabled = false
		cfg.TLS.Enabled = true
		cfg.AllowInsecureMultiNode = true
		cfg.TLS.PKIMode = config.PKIModeSharedCA
		cfg.TLS.AllowAutoCAMultiNode = true
		cfg.TLS.CASecret = "test-ca"
		cfg.TLS.KeyringRotationEnabled = true
		cfg.TLS.RotationPeriod = time.Hour
		cfg.TLS.RotationCheckInterval = 50 * time.Millisecond
		cfg.TLS.Validity = time.Hour
		cfg.TLS.SafetyMargin = time.Minute
		logger, logs := newCaptureLogger()
		metrics, registry := newNodeMetricsAndRegistry()
		ln := listeners[i]
		if wrap != nil {
			ln = wrap(i, ln)
		}
		opts := raft.NodeOptions{
			CustomListener:    ln,
			Logger:            logger,
			Metrics:           metrics,
			BootstrapProvider: store,
		}
		if mutate != nil {
			mutate(i, &cfg, &opts)
		}
		node, err := raft.NewNode(ctx, &cfg, opts)
		if err != nil {
			t.Fatalf("NewNode %d: %v", i, err)
		}
		nodes[i] = &testNode{node: node, addr: addrs[i], dir: dir, listener: ln, cfg: &cfg, opts: opts, logs: logs, metrics: metrics, registry: registry}
		if i < startCount {
			if err := node.Start(ctx); err != nil {
				t.Fatalf("Start %d: %v", i, err)
			}
		}
	}
	t.Cleanup(func() {
		for _, n := range nodes {
			if n != nil && n.node != nil {
				_ = n.node.Close()
			}
		}
	})
	waitCtx, cancel := context.WithTimeout(ctx, 45*time.Second)
	defer cancel()
	for i := 0; i < startCount; i++ {
		if err := nodes[i].node.WaitForLeader(waitCtx); err != nil {
			t.Fatalf("node %d WaitForLeader: %v", i, err)
		}
	}
	for i := 0; i < startCount; i++ {
		if err := nodes[i].node.WaitForCleanState(waitCtx); err != nil {
			t.Fatalf("node %d WaitForCleanState: %v", i, err)
		}
	}
	return nodes
}

func tryStartNode(n *testNode) error {
	if n == nil || n.node == nil {
		return fmt.Errorf("start: nil node")
	}
	return n.node.Start(context.Background())
}

func tryRestartNode(n *testNode) error {
	if n == nil {
		return fmt.Errorf("restart: nil node")
	}
	ln, err := net.Listen("tcp", n.addr)
	if err != nil {
		return fmt.Errorf("rebind %s: %w", n.addr, err)
	}
	opts := n.opts
	opts.CustomListener = ln
	node, err := raft.NewNode(context.Background(), n.cfg, opts)
	if err != nil {
		_ = ln.Close()
		return fmt.Errorf("restart NewNode %s: %w", n.addr, err)
	}
	if err := node.Start(context.Background()); err != nil {
		_ = ln.Close()
		return fmt.Errorf("restart Start %s: %w", n.addr, err)
	}
	n.node = node
	n.listener = ln
	return nil
}

func waitForKeyringPhase(t *testing.T, n *testNode, phase keyring.RotationPhase, timeout time.Duration) *keyring.TLSKeyring {
	t.Helper()
	deadline := time.Now().Add(timeout)
	for time.Now().Before(deadline) {
		if n != nil && n.node != nil && n.node.KeyringManager() != nil {
			if kr := n.node.KeyringManager().CurrentKeyring(); kr != nil && kr.Phase() == phase {
				return kr
			}
		}
		time.Sleep(20 * time.Millisecond)
	}
	t.Fatalf("node %s did not reach keyring phase %s", n.addr, phase)
	return nil
}

// breakKeyringCache makes the next cache write fail deterministically by
// placing a directory where keyring.json must be. The returned function heals
// the cache.
func breakKeyringCache(t *testing.T, tlsDir string) func() {
	t.Helper()
	path := keyring.CachePath(tlsDir)
	_ = os.Remove(path)
	if err := os.Mkdir(path, 0o700); err != nil {
		t.Fatalf("break keyring cache: %v", err)
	}
	return func() {
		_ = os.RemoveAll(path)
	}
}

type desiredServer struct {
	ID       string
	Address  string
	Suffrage hraft.ServerSuffrage
}

// assertConverged waits until every desired node reports the exact membership,
// a stable shared cluster ID, a converged keyring, readiness, and a successful
// fresh full-mesh TLS exchange.
func assertConverged(t *testing.T, nodes []*testNode, desired []discovery.Peer, clusterID string, timeout time.Duration) {
	t.Helper()
	want := make(map[string]desiredServer, len(desired))
	for _, peer := range desired {
		suffrage := hraft.Voter
		if peer.NonVoter {
			suffrage = hraft.Nonvoter
		}
		want[peer.ID] = desiredServer{ID: peer.ID, Address: peer.Address, Suffrage: suffrage}
	}
	deadline := time.Now().Add(timeout)
	var last string
	for time.Now().Before(deadline) {
		last = ""
		ok := true
		for _, n := range nodes {
			if n == nil || n.node == nil || n.node.RawRaft() == nil {
				ok = false
				last = "node is not started"
				break
			}
			got, err := n.node.GetConfiguration()
			if err != nil {
				ok = false
				last = err.Error()
				break
			}
			if len(got.Servers) != len(want) {
				ok = false
				last = fmt.Sprintf("node %s configuration has %d servers, want %d", n.node.NodeID(), len(got.Servers), len(want))
				break
			}
			for _, srv := range got.Servers {
				expected, exists := want[string(srv.ID)]
				if !exists || expected.Address != string(srv.Address) || expected.Suffrage != srv.Suffrage {
					ok = false
					last = fmt.Sprintf("node %s unexpected server %+v", n.node.NodeID(), srv)
					break
				}
			}
			if !ok {
				break
			}
			if raw, err := os.ReadFile(filepath.Join(n.dir, "cluster-id")); err != nil || string(raw) != clusterID {
				ok = false
				last = fmt.Sprintf("node %s cluster id mismatch: %q err=%v", n.node.NodeID(), raw, err)
				break
			}
			if !n.node.IsCleanState() {
				ok = false
				last = fmt.Sprintf("node %s is not ready", n.node.NodeID())
				break
			}
		}
		if ok {
			break
		}
		time.Sleep(50 * time.Millisecond)
	}
	if last != "" {
		t.Fatalf("cluster did not converge: %s", last)
	}

	// A unique write is visible on every node.
	leader := leaderOf(t, nodes)
	key := fmt.Sprintf("convergence-%d", time.Now().UnixNano())
	if _, err := leader.node.ApplyCommand(context.Background(), fsm.KindSet, fsm.KVEntry{Bucket: "convergence", Key: key, Value: []byte("yes")}); err != nil {
		t.Fatalf("convergence write: %v", err)
	}
	writeDeadline := time.Now().Add(10 * time.Second)
	for _, n := range nodes {
		for {
			value, found, err := n.node.KV().Get("convergence", key)
			if err == nil && found && string(value) == "yes" {
				break
			}
			if time.Now().After(writeDeadline) {
				t.Fatalf("node %s did not observe the convergence write: value=%q found=%v err=%v", n.node.NodeID(), value, found, err)
			}
			time.Sleep(20 * time.Millisecond)
		}
	}

	// Keyring identity and exact installed state agree everywhere. A rolling
	// rotation may still be settling, so allow the same timeout for all nodes
	// to reach the same committed term/digest.
	keyringDeadline := time.Now().Add(timeout)
	var keyringFailure string
	for {
		var (
			term        uint64
			index       uint64
			activeID    string
			digest      string
			haveKeyring bool
		)
		keyringFailure = ""
		for _, n := range nodes {
			manager := n.node.KeyringManager()
			if manager == nil {
				continue
			}
			kr := manager.CurrentKeyring()
			if kr == nil {
				keyringFailure = fmt.Sprintf("node %s has no installed keyring", n.node.NodeID())
				break
			}
			installed := manager.InstalledDigest()
			if manager.InstallError() != "" {
				keyringFailure = fmt.Sprintf("node %s install error: %s", n.node.NodeID(), manager.InstallError())
				break
			}
			if !haveKeyring {
				haveKeyring = true
				term, index, activeID, digest = kr.Term, kr.AppliedIndex, kr.ActiveKeyID, installed
				continue
			}
			if kr.Term != term || kr.AppliedIndex != index || kr.ActiveKeyID != activeID || installed != digest {
				keyringFailure = fmt.Sprintf("node %s keyring diverged: term=%d index=%d active=%s digest=%s", n.node.NodeID(), kr.Term, kr.AppliedIndex, kr.ActiveKeyID, installed)
				break
			}
		}
		if keyringFailure == "" {
			break
		}
		if time.Now().After(keyringDeadline) {
			t.Fatalf("cluster keyring did not converge: %s", keyringFailure)
		}
		time.Sleep(20 * time.Millisecond)
	}

	assertFullMeshTLS(t, nodes)
}

func assertFullMeshTLS(t *testing.T, nodes []*testNode) {
	t.Helper()
	enabled := false
	for _, n := range nodes {
		if n != nil && n.cfg != nil && n.cfg.TLS.Enabled {
			enabled = true
			break
		}
	}
	if !enabled {
		return
	}
	for _, source := range nodes {
		if source == nil || source.node == nil || source.node.TLSProvider() == nil {
			continue
		}
		for _, target := range nodes {
			if target == nil || target == source {
				continue
			}
			host, _, err := net.SplitHostPort(target.addr)
			if err != nil {
				t.Fatal(err)
			}
			var lastErr error
			connected := false
			for attempt := 0; attempt < 100; attempt++ {
				// Rebuild the client config for every attempt: a rotation may
				// swap the trust pool or self-signed pin between retries.
				dialer := &tls.Dialer{Config: source.node.TLSProvider().DialTLSConfig(host)}
				ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
				conn, err := dialer.DialContext(ctx, "tcp", target.addr)
				cancel()
				if err == nil {
					_ = conn.Close()
					connected = true
					break
				}
				lastErr = err
				// A key swap intentionally disconnects existing transports;
				// allow the fresh exchange a bounded retry window.
				time.Sleep(50 * time.Millisecond)
			}
			if !connected {
				srcKR := source.node.KeyringManager().CurrentKeyring()
				dstKR := target.node.KeyringManager().CurrentKeyring()
				t.Fatalf("fresh TLS exchange %s -> %s failed: %v\nsource keyring=%+v leaf=%s presentation=%s\ntarget keyring=%+v leaf=%s presentation=%s",
					source.addr, target.addr, lastErr,
					srcKR, leafIssuer(t, source), presentationIssuer(source),
					dstKR, leafIssuer(t, target), presentationIssuer(target))
			}
		}
	}
}

func leafIssuer(t *testing.T, n *testNode) string {
	t.Helper()
	raw, err := os.ReadFile(filepath.Join(n.dir, "tls", pki.LeafFileName))
	if err != nil {
		return fmt.Sprintf("leaf read error: %v", err)
	}
	pair, err := tls.X509KeyPair(raw, raw)
	if err != nil {
		return fmt.Sprintf("leaf parse error: %v", err)
	}
	cert, err := x509.ParseCertificate(pair.Certificate[0])
	if err != nil {
		return fmt.Sprintf("cert parse error: %v", err)
	}
	return fmt.Sprintf("%s serial=%s notAfter=%s", cert.Issuer.CommonName, cert.SerialNumber, cert.NotAfter)
}

func presentationIssuer(n *testNode) string {
	if n == nil || n.node == nil || n.node.TLSProvider() == nil {
		return "none"
	}
	view := n.node.TLSProvider().CurrentKeyringView()
	if view == nil || len(view.Presentation.Certificate) == 0 {
		return "none"
	}
	cert, err := x509.ParseCertificate(view.Presentation.Certificate[0])
	if err != nil {
		return fmt.Sprintf("parse error: %v", err)
	}
	return fmt.Sprintf("%s serial=%s notAfter=%s", cert.Issuer.CommonName, cert.SerialNumber, cert.NotAfter)
}

func assertNoPersistentTLSErrors(t *testing.T, buffers map[string]*safeBuffer, forbidden ...string) {
	t.Helper()
	for id, buf := range buffers {
		text := buf.String()
		for _, marker := range forbidden {
			if strings.Contains(text, marker) {
				t.Fatalf("node %s logs contain persistent %q: %s", id, marker, text)
			}
		}
	}
}

func TestDynamicDesiredFailureAndView(t *testing.T) {
	source := &dynamicDesired{}
	peer := discovery.Peer{ID: "node-0", Address: "127.0.0.1:1"}
	source.setPeers(peer)
	if peers, generation := source.view(); len(peers) != 1 || peers[0].ID != peer.ID || generation == 0 {
		t.Fatalf("view = %v generation=%d", peers, generation)
	}
	source.failWith(errors.New("desired read outage"))
	if _, _, err := source.ResolveDesiredPeers(context.Background()); err == nil {
		t.Fatal("desired read outage was ignored")
	}
	source.clearFailure()
	if peers, _, err := source.ResolveDesiredPeers(context.Background()); err != nil || len(peers) != 1 {
		t.Fatalf("desired peers after heal = %v err=%v", peers, err)
	}
}

func TestDenyGateIsNonBlocking(t *testing.T) {
	gate := &denyGate{}
	gate.setAllowed(false)
	result := make(chan bool, 1)
	go func() {
		allowed, err := gate.KeyringInstalled(context.Background(), nil, "")
		if err != nil {
			result <- false
			return
		}
		result <- allowed
	}()
	select {
	case allowed := <-result:
		if allowed {
			t.Fatal("deny gate unexpectedly allowed the transition")
		}
	case <-time.After(time.Second):
		t.Fatal("deny gate blocked")
	}
	gate.setAllowed(true)
	if allowed, _ := gate.KeyringInstalled(context.Background(), nil, ""); !allowed {
		t.Fatal("released gate did not allow the transition")
	}
	if gate.callCount() != 2 {
		t.Fatalf("gate calls = %d", gate.callCount())
	}
}

func TestFakeKeyringStoreContract(t *testing.T) {
	store := newFakeKeyringStore("")
	ctx := context.Background()
	if _, _, err := store.LoadKeyring(ctx); !errors.Is(err, pki.ErrRecoverySourceNotFound) {
		t.Fatalf("empty store load = %v, want NotFound", err)
	}
	intent := &pki.BootstrapIntent{ClusterID: "shared-cluster", BootstrapToken: "token"}
	if _, err := store.ClaimBootstrap(ctx, intent); err != nil {
		t.Fatalf("claim: %v", err)
	}
	current := store.current()
	if current == nil {
		t.Fatal("claim did not seed a keyring")
	}
	identity := pki.ClusterIdentity{ClusterID: "shared-cluster", Generation: 1}

	next := current.Clone()
	next.Term++
	if err := store.PublishKeyring(ctx, next, identity); err != nil {
		t.Fatalf("publish newer: %v", err)
	}
	if err := store.PublishKeyring(ctx, current, identity); err == nil {
		t.Fatal("older publication was accepted")
	}
	if err := store.PublishKeyring(ctx, next, identity); err != nil {
		t.Fatalf("idempotent publication: %v", err)
	}
	divergent := next.Clone()
	divergent.Keys[0].KeyPEM = "different"
	if err := store.PublishKeyring(ctx, divergent, identity); err == nil {
		t.Fatal("equal-version divergence was accepted")
	}

	store.failNextPublishWithConflict()
	if err := store.PublishKeyring(ctx, next, identity); !errors.Is(err, errStoreConflict) {
		t.Fatalf("conflict = %v", err)
	}
	store.setPublishError(errors.New("outage"))
	if err := store.PublishKeyring(ctx, next, identity); err == nil {
		t.Fatal("publish outage was ignored")
	}
	store.setPublishError(nil)
	store.setNotFound(true)
	if _, _, err := store.LoadKeyring(ctx); !errors.Is(err, pki.ErrRecoverySourceNotFound) {
		t.Fatalf("forced NotFound = %v", err)
	}
	store.setNotFound(false)
	store.setLoadError(errors.New("read outage"))
	if _, _, err := store.LoadKeyring(ctx); err == nil {
		t.Fatal("read outage was ignored")
	}
	store.setLoadError(nil)
	if len(store.published()) == 0 {
		t.Fatal("store did not record accepted bundles")
	}
}

func TestStoreBackedClusterConvergesAndPublishes(t *testing.T) {
	store := newFakeKeyringStore("")
	gate := &denyGate{}
	nodes := newStoreCluster(t, 3, 1, store, func(_ int, _ *config.Config, opts *raft.NodeOptions) {
		opts.ConfigureRotator = func(cfg *keyring.RotatorConfig) {
			// Decorations preserve the real applier, transition lock, and
			// publication hooks while denying the (not-yet-due) gate.
			cfg.Gate = gate
			cfg.SnapshotNow = func() error { return errSnapshotSentinel }
		}
	})
	leader := leaderOf(t, nodes[:1])
	if _, err := leader.node.ApplyCommand(context.Background(), fsm.KindSet, fsm.KVEntry{Bucket: "b", Key: "initial", Value: []byte("v")}); err != nil {
		t.Fatalf("initial write: %v", err)
	}
	startTestNode(t, nodes[1])
	startTestNode(t, nodes[2])
	waitNodeConfiguration(t, nodes, 3, 30*time.Second)

	desired := make([]discovery.Peer, len(nodes))
	for i, n := range nodes {
		desired[i] = discovery.Peer{ID: nodeID(i), Address: n.addr}
	}
	raw, err := os.ReadFile(filepath.Join(nodes[0].dir, "cluster-id"))
	if err != nil {
		t.Fatal(err)
	}
	clusterID := string(raw)
	assertConverged(t, nodes, desired, clusterID, 30*time.Second)
	if got := store.current(); got == nil {
		t.Fatal("store lost its published keyring")
	}
	logs := make(map[string]*safeBuffer, len(nodes))
	for i, n := range nodes {
		logs[nodeID(i)] = n.logs
	}
	assertNoPersistentTLSErrors(t, logs, "bad certificate")
}

func TestWaitForKeyringPhaseAndCacheBreaker(t *testing.T) {
	store := newFakeKeyringStore("")
	nodes := newStoreCluster(t, 1, 1, store, func(_ int, cfg *config.Config, _ *raft.NodeOptions) {
		cfg.TLS.KeyringRotationEnabled = false
	})
	n := nodes[0]
	waitForKeyringPhase(t, n, keyring.PhaseStable, 10*time.Second)
	heal := breakKeyringCache(t, filepath.Join(n.dir, "tls"))
	heal()
	if _, err := os.Stat(keyring.CachePath(filepath.Join(n.dir, "tls"))); !os.IsNotExist(err) {
		t.Fatalf("cache breaker did not heal: %v", err)
	}
	if err := tryStartNode(n); err != nil {
		t.Fatalf("tryStart on a started node: %v", err)
	}
	if err := n.node.Close(); err != nil {
		t.Fatalf("close before restart: %v", err)
	}
	if err := tryRestartNode(n); err != nil {
		t.Fatalf("tryRestart: %v", err)
	}
	waitForKeyringPhase(t, n, keyring.PhaseStable, 10*time.Second)
}
