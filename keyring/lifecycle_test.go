package keyring

import (
	"bytes"
	"context"
	"crypto/tls"
	"crypto/x509"
	"errors"
	"fmt"
	"net"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/disaster37/go-raft/config"
	"github.com/disaster37/go-raft/pki"
	"github.com/disaster37/go-raft/transport"
)

func selfSignedKey(t *testing.T, cn string, now time.Time) *TLSKey {
	t.Helper()
	key, err := GenerateTLSKeyWithGoca(config.PKIModeSelfSigned, cn, "org", []string{"localhost"}, []net.IP{net.ParseIP("127.0.0.1")}, time.Hour, nil, now)
	if err != nil {
		t.Fatalf("generate self-signed key: %v", err)
	}
	return key
}

func TestCanonicalDigestStableAndVersioned(t *testing.T) {
	now := time.Now().UTC().Truncate(time.Second)
	k1 := selfSignedKey(t, "a", now)
	k2 := selfSignedKey(t, "b", now)
	kr := &TLSKeyring{Keys: []*TLSKey{k1, k2}, ActiveKeyID: k1.ID, Term: 2, AppliedIndex: 7}
	digest1, err := kr.CanonicalDigest("cluster")
	if err != nil {
		t.Fatal(err)
	}
	reordered := &TLSKeyring{Keys: []*TLSKey{k2.CloneKey(), k1.CloneKey()}, ActiveKeyID: k1.ID, Term: 2, AppliedIndex: 7}
	digest2, err := reordered.CanonicalDigest("cluster")
	if err != nil {
		t.Fatal(err)
	}
	if digest1 != digest2 {
		t.Fatalf("map/slice ordering changed digest: %s vs %s", digest1, digest2)
	}
	otherCluster, _ := kr.CanonicalDigest("other")
	if otherCluster == digest1 {
		t.Fatal("cluster id must affect the digest")
	}
	tampered := kr.Clone()
	tampered.Keys[0].KeyPEM = "tampered"
	tamperedDigest, _ := tampered.CanonicalDigest("cluster")
	if tamperedDigest == digest1 {
		t.Fatal("key material must affect the digest")
	}
	if kr.Phase() != PhaseStaged {
		t.Fatalf("phase = %s", kr.Phase())
	}
	kr.ActiveKeyID = k2.ID
	if kr.Phase() != PhaseActiveDual {
		t.Fatalf("phase = %s", kr.Phase())
	}
	if kr.PresentationKey().ID != k2.ID {
		t.Fatal("presentation key should be active in ACTIVE_DUAL")
	}
	kr.ActiveKeyID = k1.ID
	if kr.PresentationKey().ID != k2.ID {
		t.Fatal("presentation key should be newest pending in STAGED")
	}
	if kr.CompareVersion(&TLSKeyring{Term: 1, AppliedIndex: 99}) <= 0 {
		t.Fatal("term must dominate index")
	}
}

func TestCacheRoundTripAndValidation(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, CacheFileName)
	now := time.Now().UTC()
	key := selfSignedKey(t, "cache", now)
	kr := &TLSKeyring{Keys: []*TLSKey{key}, ActiveKeyID: key.ID, Term: 3, AppliedIndex: 11}
	if err := SaveCache(path, "cluster-a", 4, kr); err != nil {
		t.Fatalf("SaveCache: %v", err)
	}
	info, err := os.Stat(path)
	if err != nil {
		t.Fatal(err)
	}
	if info.Mode().Perm() != 0o600 {
		t.Fatalf("cache mode = %o", info.Mode().Perm())
	}
	loaded, clusterID, generation, err := LoadCacheState(path, "cluster-a")
	if err != nil {
		t.Fatalf("LoadCacheState: %v", err)
	}
	if clusterID != "cluster-a" || generation != 4 || loaded.Term != 3 || loaded.AppliedIndex != 11 {
		t.Fatalf("loaded = %+v cluster=%q gen=%d", loaded, clusterID, generation)
	}
	if _, _, _, err := LoadCacheState(path, "cluster-b"); err == nil {
		t.Fatal("expected cluster mismatch")
	}
	// Corrupt the checksum.
	raw, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	corrupt := bytes.Replace(raw, []byte(`"checksum":"`), []byte(`"checksum":"00`), 1)
	if err := os.WriteFile(path, corrupt, 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := LoadCache(path, "cluster-a"); err == nil {
		t.Fatal("expected corrupt cache error")
	}
	// Oversized input is rejected before JSON decoding.
	if err := os.WriteFile(path, bytes.Repeat([]byte("x"), MaxCacheSize+1), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := LoadCache(path, "cluster-a"); err == nil {
		t.Fatal("expected oversized cache error")
	}
}

func TestSelectNewestAndDivergence(t *testing.T) {
	now := time.Now().UTC()
	k1 := selfSignedKey(t, "a", now)
	k2 := selfSignedKey(t, "b", now)
	old := &TLSKeyring{Keys: []*TLSKey{k1}, ActiveKeyID: k1.ID, Term: 1, AppliedIndex: 5}
	newer := &TLSKeyring{Keys: []*TLSKey{k2}, ActiveKeyID: k2.ID, Term: 2, AppliedIndex: 1}
	selected, err := SelectNewest("c", old, newer)
	if err != nil || selected.Term != 2 {
		t.Fatalf("selected = %+v err=%v", selected, err)
	}
	divergent := newer.Clone()
	divergent.AppliedIndex = 1
	divergent.Keys[0].KeyPEM = "different"
	if _, err := SelectNewest("c", newer, divergent); err == nil {
		t.Fatal("expected equal-version divergence")
	}
}

func newTestManager(t *testing.T, dir, clusterID string) (*Manager, *transport.DynamicTLSProvider) {
	t.Helper()
	provider := transport.NewDynamicTLSProvider(tls.Certificate{}, nil, nil, true)
	manager, err := NewManager(ManagerConfig{
		Dir:            dir,
		CachePath:      filepath.Join(dir, CacheFileName),
		ClusterID:      clusterID,
		Generation:     1,
		PKIMode:        config.PKIModeSelfSigned,
		NodeCommonName: "node",
		Organization:   "org",
		TLSProvider:    provider,
	})
	if err != nil {
		t.Fatal(err)
	}
	return manager, provider
}

func sharedCAKeyForTest(t *testing.T, ca *pki.MintingCA, id string) *TLSKey {
	t.Helper()
	certPEM, keyPEM, err := ca.EncodePEM()
	if err != nil {
		t.Fatal(err)
	}
	cert, err := pki.ParsePEMCert(certPEM)
	if err != nil {
		t.Fatal(err)
	}
	return &TLSKey{
		ID:          id,
		PKIMode:     string(config.PKIModeSharedCA),
		CertPEM:     certPEM,
		KeyPEM:      string(keyPEM),
		CreatedTime: time.Now().UTC(),
		NotAfter:    cert.NotAfter,
		IsCA:        true,
	}
}

func writeLeafForTest(t *testing.T, dir string, ca *pki.MintingCA) []byte {
	t.Helper()
	certPEM, keyPEM, err := ca.IssuePeerCertificate("node", "org", nil, nil, time.Hour)
	if err != nil {
		t.Fatal(err)
	}
	raw := append(append([]byte(nil), certPEM...), keyPEM...)
	if err := os.WriteFile(filepath.Join(dir, pki.LeafFileName), raw, 0o600); err != nil {
		t.Fatal(err)
	}
	return raw
}

func assertCachedLeafSignedBy(t *testing.T, dir string, ca *pki.MintingCA) {
	t.Helper()
	raw, err := os.ReadFile(filepath.Join(dir, pki.LeafFileName))
	if err != nil {
		t.Fatalf("read leaf.pem: %v", err)
	}
	pair, err := tls.X509KeyPair(raw, raw)
	if err != nil {
		t.Fatalf("leaf.pem is not a valid pair: %v", err)
	}
	cert, err := x509.ParseCertificate(pair.Certificate[0])
	if err != nil {
		t.Fatal(err)
	}
	if !pki.ReusableNodeCert(cert, ca, "node", nil, nil, time.Minute, time.Now()) {
		t.Fatal("leaf.pem was not revalidated against the selected keyring CA")
	}
}

func assertPresentationSignedBy(t *testing.T, provider *transport.DynamicTLSProvider, ca *pki.MintingCA) {
	t.Helper()
	view := provider.CurrentKeyringView()
	if view == nil || len(view.Presentation.Certificate) == 0 {
		t.Fatal("provider has no presentation leaf")
	}
	cert, err := x509.ParseCertificate(view.Presentation.Certificate[0])
	if err != nil {
		t.Fatal(err)
	}
	if !pki.ReusableNodeCert(cert, ca, "node", nil, nil, time.Minute, time.Now()) {
		t.Fatal("provider presentation leaf does not match the selected keyring CA")
	}
}

func TestManagerRevalidatesSharedCALeafAgainstSelectedKey(t *testing.T) {
	dir := t.TempDir()
	caOld, err := pki.NewMintingCA("old", "org", 365*24*time.Hour)
	if err != nil {
		t.Fatal(err)
	}
	caNew, err := pki.NewMintingCA("new", "org", 365*24*time.Hour)
	if err != nil {
		t.Fatal(err)
	}
	oldKey := sharedCAKeyForTest(t, caOld, "old")
	newKey := sharedCAKeyForTest(t, caNew, "new")

	provider := transport.NewDynamicTLSProvider(tls.Certificate{}, nil, nil, true)
	manager, err := NewManager(ManagerConfig{
		Dir:            dir,
		CachePath:      filepath.Join(dir, CacheFileName),
		ClusterID:      "cluster",
		Generation:     1,
		PKIMode:        config.PKIModeSharedCA,
		NodeCommonName: "node",
		Organization:   "org",
		TLSProvider:    provider,
	})
	if err != nil {
		t.Fatal(err)
	}

	// Newer leaf, older cache: the selected keyring is authoritative and the
	// leaf is reissued from the old CA.
	writeLeafForTest(t, dir, caNew)
	if _, err := manager.InstallTLSKeyring(&TLSKeyring{Keys: []*TLSKey{oldKey}, ActiveKeyID: oldKey.ID, Term: 1}, InstallOptions{Source: "test"}); err != nil {
		t.Fatalf("install older cache: %v", err)
	}
	assertCachedLeafSignedBy(t, dir, caOld)
	assertPresentationSignedBy(t, provider, caOld)

	// Older leaf, newer cache: again the selected keyring wins.
	writeLeafForTest(t, dir, caOld)
	if _, err := manager.InstallTLSKeyring(&TLSKeyring{Keys: []*TLSKey{newKey}, ActiveKeyID: newKey.ID, Term: 2}, InstallOptions{Source: "test"}); err != nil {
		t.Fatalf("install newer cache: %v", err)
	}
	assertCachedLeafSignedBy(t, dir, caNew)
	assertPresentationSignedBy(t, provider, caNew)

	// STAGED: presentation is the pending key, not merely ActiveKeyID. An
	// old-active leaf in the cache must be replaced by a pending-key leaf.
	writeLeafForTest(t, dir, caOld)
	staged := &TLSKeyring{
		Keys:        []*TLSKey{oldKey.CloneKey(), newKey.CloneKey()},
		ActiveKeyID: oldKey.ID,
		Term:        3,
	}
	if _, err := manager.InstallTLSKeyring(staged, InstallOptions{Source: "test"}); err != nil {
		t.Fatalf("install staged: %v", err)
	}
	view := provider.CurrentKeyringView()
	if view == nil || view.PresentationKeyID != newKey.ID {
		t.Fatalf("presentation = %+v, want pending key", view)
	}
	assertCachedLeafSignedBy(t, dir, caNew)
	assertPresentationSignedBy(t, provider, caNew)

	// Restarting over the same staged keyring reuses the pending leaf.
	restartedProvider := transport.NewDynamicTLSProvider(tls.Certificate{}, nil, nil, true)
	restarted, err := NewManager(ManagerConfig{
		Dir:            dir,
		CachePath:      filepath.Join(dir, CacheFileName),
		ClusterID:      "cluster",
		Generation:     1,
		PKIMode:        config.PKIModeSharedCA,
		NodeCommonName: "node",
		Organization:   "org",
		TLSProvider:    restartedProvider,
	})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := restarted.InstallTLSKeyring(staged.Clone(), InstallOptions{Source: "restart"}); err != nil {
		t.Fatalf("staged restart: %v", err)
	}
	assertCachedLeafSignedBy(t, dir, caNew)
	if view := restartedProvider.CurrentKeyringView(); view == nil || view.PresentationKeyID != newKey.ID {
		t.Fatalf("restarted presentation = %+v", view)
	}
}

func TestManagerPreservesOldViewAndRejectsPrunedTrust(t *testing.T) {
	dir := t.TempDir()
	caOld, err := pki.NewMintingCA("old", "org", 365*24*time.Hour)
	if err != nil {
		t.Fatal(err)
	}
	caNew, err := pki.NewMintingCA("new", "org", 365*24*time.Hour)
	if err != nil {
		t.Fatal(err)
	}
	provider := transport.NewDynamicTLSProvider(tls.Certificate{}, nil, nil, true)
	manager, err := NewManager(ManagerConfig{
		Dir:            dir,
		CachePath:      filepath.Join(dir, CacheFileName),
		ClusterID:      "cluster",
		Generation:     1,
		PKIMode:        config.PKIModeSharedCA,
		NodeCommonName: "node",
		Organization:   "org",
		TLSProvider:    provider,
	})
	if err != nil {
		t.Fatal(err)
	}
	oldKey := sharedCAKeyForTest(t, caOld, "old")
	newKey := sharedCAKeyForTest(t, caNew, "new")
	if _, err := manager.InstallTLSKeyring(&TLSKeyring{Keys: []*TLSKey{oldKey}, ActiveKeyID: oldKey.ID, Term: 1}, InstallOptions{Source: "test"}); err != nil {
		t.Fatal(err)
	}
	oldView := provider.CurrentKeyringView()
	if oldView == nil {
		t.Fatal("old view missing")
	}
	oldCert, err := x509.ParseCertificate(oldView.Presentation.Certificate[0])
	if err != nil {
		t.Fatal(err)
	}
	if _, err := manager.InstallTLSKeyring(&TLSKeyring{Keys: []*TLSKey{newKey}, ActiveKeyID: newKey.ID, Term: 2}, InstallOptions{Source: "test"}); err != nil {
		t.Fatal(err)
	}
	newView := provider.CurrentKeyringView()
	if newView == nil {
		t.Fatal("new view missing")
	}
	newCert, err := x509.ParseCertificate(newView.Presentation.Certificate[0])
	if err != nil {
		t.Fatal(err)
	}
	// The old view remains usable for its own trust root.
	if _, err := oldCert.Verify(x509.VerifyOptions{Roots: oldView.CAPool, KeyUsages: []x509.ExtKeyUsage{x509.ExtKeyUsageAny}}); err != nil {
		t.Fatalf("old view no longer verifies old trust: %v", err)
	}
	// Pruned trust is not silently accepted.
	if _, err := newCert.Verify(x509.VerifyOptions{Roots: oldView.CAPool, KeyUsages: []x509.ExtKeyUsage{x509.ExtKeyUsageAny}}); err == nil {
		t.Fatal("pruned trust accepted the new certificate")
	}
}

func TestManagerManualCertsPreserveLegacyFiles(t *testing.T) {
	dir := t.TempDir()
	ca, err := pki.NewMintingCA("ca", "org", 365*24*time.Hour)
	if err != nil {
		t.Fatal(err)
	}
	certPEM, keyPEM, err := ca.IssuePeerCertificate("node", "org", nil, nil, time.Hour)
	if err != nil {
		t.Fatal(err)
	}
	certPath := filepath.Join(dir, pki.LegacyCertFileName)
	keyPath := filepath.Join(dir, pki.LegacyKeyFileName)
	if err := os.WriteFile(certPath, certPEM, 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(keyPath, keyPEM, 0o600); err != nil {
		t.Fatal(err)
	}
	provider := transport.NewDynamicTLSProvider(tls.Certificate{}, nil, nil, true)
	manager, err := NewManager(ManagerConfig{
		Dir:            dir,
		CachePath:      filepath.Join(dir, CacheFileName),
		ClusterID:      "cluster",
		PKIMode:        config.PKIModeSharedCA,
		NodeCommonName: "node",
		Organization:   "org",
		TLSProvider:    provider,
		ManualCerts:    true,
	})
	if err != nil {
		t.Fatal(err)
	}
	key := sharedCAKeyForTest(t, ca, "ca")
	if _, err := manager.InstallTLSKeyring(&TLSKeyring{Keys: []*TLSKey{key}, ActiveKeyID: key.ID, Term: 1}, InstallOptions{Source: "manual"}); err != nil {
		t.Fatal(err)
	}
	if got, err := os.ReadFile(certPath); err != nil || !bytes.Equal(got, certPEM) {
		t.Fatalf("manual node.crt changed: err=%v", err)
	}
	if got, err := os.ReadFile(keyPath); err != nil || !bytes.Equal(got, keyPEM) {
		t.Fatalf("manual node.key changed: err=%v", err)
	}
	if _, err := os.Stat(filepath.Join(dir, pki.LeafFileName)); !os.IsNotExist(err) {
		t.Fatalf("manual mode wrote leaf.pem: %v", err)
	}
}

func TestManagerNonRegressingInstall(t *testing.T) {
	dir := t.TempDir()
	manager, provider := newTestManager(t, dir, "cluster")
	now := time.Now().UTC()
	k2 := selfSignedKey(t, "two", now)
	term2 := &TLSKeyring{Keys: []*TLSKey{k2}, ActiveKeyID: k2.ID, Term: 2, AppliedIndex: 2}
	if _, err := manager.InstallTLSKeyring(term2, InstallOptions{Source: "test"}); err != nil {
		t.Fatal(err)
	}
	k1 := selfSignedKey(t, "one", now)
	term1 := &TLSKeyring{Keys: []*TLSKey{k1}, ActiveKeyID: k1.ID, Term: 1, AppliedIndex: 1}
	result, err := manager.InstallTLSKeyring(term1, InstallOptions{Source: "stale"})
	if err != nil {
		t.Fatalf("stale install should be ignored: %v", err)
	}
	if result.Installed {
		t.Fatal("stale install must not install")
	}
	if manager.CurrentKeyring().Term != 2 {
		t.Fatal("stale install downgraded transport state")
	}
	divergent := term2.Clone()
	divergent.AppliedIndex = 2
	divergent.Keys[0].KeyPEM = "different"
	if _, err := manager.InstallTLSKeyring(divergent, InstallOptions{Source: "divergent"}); err == nil {
		t.Fatal("expected divergence error")
	}
	if manager.InstallError() == "" {
		t.Fatal("install error not recorded")
	}
	if provider.CurrentKeyringView() == nil || provider.CurrentKeyringView().PresentationKeyID != k2.ID {
		t.Fatal("provider switched on divergence")
	}
}

func TestManagerPersistsLeafAndCache(t *testing.T) {
	dir := t.TempDir()
	manager, _ := newTestManager(t, dir, "cluster")
	key := selfSignedKey(t, "leaf", time.Now().UTC())
	kr := &TLSKeyring{Keys: []*TLSKey{key}, ActiveKeyID: key.ID, Term: 1, AppliedIndex: 1}
	if _, err := manager.InstallTLSKeyring(kr, InstallOptions{Source: "test"}); err != nil {
		t.Fatal(err)
	}
	leafPEM, err := os.ReadFile(filepath.Join(dir, "leaf.pem"))
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(string(leafPEM), "PRIVATE KEY") {
		t.Fatal("leaf.pem does not contain a private key")
	}
	if _, err := tls.X509KeyPair(leafPEM, leafPEM); err != nil {
		t.Fatalf("leaf.pem is not a valid certificate/key pair: %v", err)
	}
	if _, err := LoadCache(filepath.Join(dir, CacheFileName), "cluster"); err != nil {
		t.Fatalf("cache not persisted: %v", err)
	}
}

func TestManagerCacheFailureLeavesProviderUnchanged(t *testing.T) {
	dir := t.TempDir()
	file := filepath.Join(dir, "file")
	if err := os.WriteFile(file, []byte("x"), 0o600); err != nil {
		t.Fatal(err)
	}
	provider := transport.NewDynamicTLSProvider(tls.Certificate{}, nil, nil, true)
	manager, err := NewManager(ManagerConfig{
		Dir:            dir,
		CachePath:      filepath.Join(file, CacheFileName),
		ClusterID:      "cluster",
		PKIMode:        config.PKIModeSelfSigned,
		NodeCommonName: "node",
		Organization:   "org",
		TLSProvider:    provider,
	})
	if err != nil {
		t.Fatal(err)
	}
	key := selfSignedKey(t, "leaf", time.Now().UTC())
	kr := &TLSKeyring{Keys: []*TLSKey{key}, ActiveKeyID: key.ID, Term: 1, AppliedIndex: 1}
	if _, err := manager.InstallTLSKeyring(kr, InstallOptions{Source: "test"}); err == nil {
		t.Fatal("expected cache write failure")
	}
	if manager.CurrentKeyring() != nil || manager.InstallError() == "" {
		t.Fatal("failed installation modified state")
	}
	if provider.CurrentKeyringView() != nil {
		t.Fatal("failed installation updated the provider")
	}
}

func TestManagerStagedPresentationUsesPendingKey(t *testing.T) {
	dir := t.TempDir()
	manager, _ := newTestManager(t, dir, "cluster")
	now := time.Now().UTC()
	oldKey := selfSignedKey(t, "old", now)
	newKey := selfSignedKey(t, "new", now)
	staged := &TLSKeyring{Keys: []*TLSKey{oldKey, newKey}, ActiveKeyID: oldKey.ID, Term: 2, AppliedIndex: 2}
	if _, err := manager.InstallTLSKeyring(staged, InstallOptions{Source: "test"}); err != nil {
		t.Fatal(err)
	}
	view := manager.cfg.TLSProvider.CurrentKeyringView()
	if view == nil || view.PresentationKeyID != newKey.ID {
		t.Fatalf("presentation = %+v, want pending key", view)
	}
	if len(view.Leaves) != 2 || view.Leaves[0].KeyID != newKey.ID {
		t.Fatalf("leaves not ordered presentation-first: %+v", view.Leaves)
	}
}

func stagedKeyringForTest(t *testing.T) *TLSKeyring {
	t.Helper()
	now := time.Now().UTC()
	oldKey := selfSignedKey(t, "old", now)
	newKey := selfSignedKey(t, "new", now)
	oldKey.AppliedIndex = 5
	newKey.AppliedIndex = 7
	return &TLSKeyring{Keys: []*TLSKey{oldKey, newKey}, ActiveKeyID: oldKey.ID, Term: 2, AppliedIndex: 7}
}

type recordingGate struct {
	mu      sync.Mutex
	allowed bool
	calls   int
}

func (g *recordingGate) KeyringInstalled(context.Context, *TLSKeyring, string) (bool, error) {
	g.mu.Lock()
	defer g.mu.Unlock()
	g.calls++
	return g.allowed, nil
}

func (g *recordingGate) callCount() int {
	g.mu.Lock()
	defer g.mu.Unlock()
	return g.calls
}

// The staged recovery bundle must be published while the gate is still
// blocked: a node restarting mid-rotation can only obtain the dual-trust
// STAGED view from the published bundle, and it needs that view before it can
// receive the STAGED entry and acknowledge it. Publishing only after the gate
// passes deadlocks the gate on any lagging or restarted server.
func TestPhasedRotatorPublishesStagedBundleBeforeGatePass(t *testing.T) {
	applier := &fakeApplier{leader: true, kr: stagedKeyringForTest(t)}
	gate := &recordingGate{}
	var publishCalls struct {
		mu    sync.Mutex
		count int
		fail  bool
		terms []uint64
	}
	rotator := NewPhasedRotator(RotatorConfig{
		PKIMode:        config.PKIModeSelfSigned,
		CommonName:     "node",
		Organization:   "org",
		Validity:       time.Hour,
		RotationPeriod: time.Hour,
		Applier:        applier,
		Gate:           gate,
		BeforeActivate: func(_ context.Context, kr *TLSKeyring) error {
			publishCalls.mu.Lock()
			defer publishCalls.mu.Unlock()
			publishCalls.count++
			publishCalls.terms = append(publishCalls.terms, kr.Term)
			if publishCalls.fail {
				return fmt.Errorf("store outage")
			}
			return nil
		},
	})

	// Gate blocked: the bundle is still published, exactly once.
	if _, err := rotator.RotateOnce(context.Background()); err != nil {
		t.Fatalf("rotate while blocked: %v", err)
	}
	publishCalls.mu.Lock()
	if publishCalls.count != 1 || applier.kr.Phase() != PhaseStaged {
		t.Fatalf("publishes=%d phase=%s", publishCalls.count, applier.kr.Phase())
	}
	publishCalls.mu.Unlock()
	if _, err := rotator.RotateOnce(context.Background()); err != nil {
		t.Fatal(err)
	}
	publishCalls.mu.Lock()
	if publishCalls.count != 1 {
		t.Fatalf("repeated ticks republished: %d", publishCalls.count)
	}
	publishCalls.mu.Unlock()

	// Gate passes: activation commits without another publish.
	gate.mu.Lock()
	gate.allowed = true
	gate.mu.Unlock()
	if _, err := rotator.RotateOnce(context.Background()); err != nil {
		t.Fatalf("activate: %v", err)
	}
	if applier.kr.Phase() != PhaseActiveDual {
		t.Fatalf("phase = %s", applier.kr.Phase())
	}
	publishCalls.mu.Lock()
	if publishCalls.count != 1 {
		t.Fatalf("activation republished: %d", publishCalls.count)
	}
	publishCalls.mu.Unlock()
}

// A publication failure aborts only that transition and is retried on the
// next tick; the STAGED state is never activated without a published bundle.
func TestPhasedRotatorStagedPublishFailureRetriesAndBlocksActivation(t *testing.T) {
	applier := &fakeApplier{leader: true, kr: stagedKeyringForTest(t)}
	gate := &recordingGate{allowed: true}
	var publishes int
	rotator := NewPhasedRotator(RotatorConfig{
		PKIMode:        config.PKIModeSelfSigned,
		CommonName:     "node",
		Organization:   "org",
		Validity:       time.Hour,
		RotationPeriod: time.Hour,
		Applier:        applier,
		Gate:           gate,
		BeforeActivate: func(context.Context, *TLSKeyring) error {
			publishes++
			if publishes == 1 {
				return fmt.Errorf("store outage")
			}
			return nil
		},
	})
	if _, err := rotator.RotateOnce(context.Background()); err == nil {
		t.Fatal("expected publish failure to surface")
	}
	if applier.kr.Phase() != PhaseStaged {
		t.Fatalf("activated without a published bundle: %s", applier.kr.Phase())
	}
	if _, err := rotator.RotateOnce(context.Background()); err != nil {
		t.Fatalf("retry: %v", err)
	}
	if applier.kr.Phase() != PhaseActiveDual {
		t.Fatalf("phase = %s", applier.kr.Phase())
	}
	if publishes != 2 {
		t.Fatalf("publishes = %d", publishes)
	}
}

// Phase and presentation must be derived from the durable version metadata,
// not slice position: a reordered otherwise-identical keyring passes digest
// validation (the digest sorts keys by ID) and must not flip STAGED to
// ACTIVE_DUAL or change which key presents.
func stableKeyringForTest(t *testing.T, created time.Time) *TLSKeyring {
	t.Helper()
	key := selfSignedKey(t, "stable", created)
	return &TLSKeyring{Keys: []*TLSKey{key}, ActiveKeyID: key.ID, Term: 1, AppliedIndex: 1}
}

func activeDualKeyringForTest(t *testing.T, created time.Time) *TLSKeyring {
	t.Helper()
	oldKey := selfSignedKey(t, "old", created)
	newKey := selfSignedKey(t, "new", created)
	oldKey.AppliedIndex = 5
	newKey.AppliedIndex = 8
	return &TLSKeyring{Keys: []*TLSKey{oldKey, newKey}, ActiveKeyID: newKey.ID, Term: 3, AppliedIndex: 8}
}

// The committed STAGED keyring is re-read by exact index and published before
// the rotator returns, without consulting the installation gate.
func TestPhasedRotatorPublishesExactCommittedStagedBeforeGate(t *testing.T) {
	now := time.Now().UTC()
	applier := &fakeApplier{leader: true, kr: stableKeyringForTest(t, now.Add(-2*time.Hour))}
	gate := &recordingGate{allowed: false}
	var published *TLSKeyring
	rotator := NewPhasedRotator(RotatorConfig{
		PKIMode:        config.PKIModeSelfSigned,
		CommonName:     "node",
		Organization:   "org",
		Validity:       time.Hour,
		RotationPeriod: time.Hour,
		CheckInterval:  500 * time.Millisecond,
		Applier:        applier,
		Gate:           gate,
		NowFunc:        func() time.Time { return now },
		BeforeActivate: func(_ context.Context, kr *TLSKeyring) error {
			published = kr.Clone()
			return nil
		},
	})
	if _, err := rotator.RotateOnce(context.Background()); err != nil {
		t.Fatalf("stage: %v", err)
	}
	committed := applier.kr
	if committed == nil || committed.Phase() != PhaseStaged || committed.AppliedIndex == 0 {
		t.Fatalf("committed keyring = %+v", committed)
	}
	if published == nil {
		t.Fatal("STAGED bundle was not published during the staging transition")
	}
	if published.Term != committed.Term || published.AppliedIndex != committed.AppliedIndex {
		t.Fatalf("published term/index = %d/%d, committed = %d/%d", published.Term, published.AppliedIndex, committed.Term, committed.AppliedIndex)
	}
	if gate.callCount() != 0 {
		t.Fatalf("gate consulted during staging: %d", gate.callCount())
	}
}

// A failed STAGED publication retains committed STAGED and retries from the
// exact committed state on the next tick.
func TestPhasedRotatorStagedPublicationFailureRetriesCommittedState(t *testing.T) {
	now := time.Now().UTC()
	applier := &fakeApplier{leader: true, kr: stableKeyringForTest(t, now.Add(-2*time.Hour))}
	gate := &recordingGate{allowed: false}
	publishes := 0
	var publishedIndex uint64
	rotator := NewPhasedRotator(RotatorConfig{
		PKIMode:        config.PKIModeSelfSigned,
		CommonName:     "node",
		Organization:   "org",
		Validity:       time.Hour,
		RotationPeriod: time.Hour,
		CheckInterval:  500 * time.Millisecond,
		Applier:        applier,
		Gate:           gate,
		NowFunc:        func() time.Time { return now },
		BeforeActivate: func(_ context.Context, kr *TLSKeyring) error {
			publishes++
			publishedIndex = kr.AppliedIndex
			if publishes == 1 {
				return fmt.Errorf("store outage")
			}
			return nil
		},
	})
	if _, err := rotator.RotateOnce(context.Background()); err == nil {
		t.Fatal("expected the staging publication failure to surface")
	}
	staged := applier.kr
	if staged == nil || staged.Phase() != PhaseStaged || staged.AppliedIndex == 0 {
		t.Fatalf("STAGED was not retained: %+v", staged)
	}
	if _, err := rotator.RotateOnce(context.Background()); err != nil {
		t.Fatalf("retry: %v", err)
	}
	if publishedIndex != staged.AppliedIndex {
		t.Fatalf("retry published index %d, want committed %d", publishedIndex, staged.AppliedIndex)
	}
	if publishes != 2 {
		t.Fatalf("publishes = %d", publishes)
	}
	if applier.kr.Phase() != PhaseStaged {
		t.Fatalf("blocked gate advanced phase to %s", applier.kr.Phase())
	}
}

// Settled publication failures do not roll back a committed prune; the next
// tick reconciles the committed STABLE bundle, and a failure blocks another
// rotation until it recovers.
func TestPhasedRotatorSettledPublicationRetriesAndBlocksRotation(t *testing.T) {
	now := time.Now().UTC()
	applier := &fakeApplier{leader: true, kr: activeDualKeyringForTest(t, now)}
	gate := &recordingGate{allowed: true}
	publishes := 0
	fail := true
	rotator := NewPhasedRotator(RotatorConfig{
		PKIMode:        config.PKIModeSelfSigned,
		CommonName:     "node",
		Organization:   "org",
		Validity:       time.Hour,
		RotationPeriod: time.Hour,
		CheckInterval:  500 * time.Millisecond,
		Applier:        applier,
		Gate:           gate,
		NowFunc:        func() time.Time { return now },
		AfterPrune: func(context.Context, *TLSKeyring) error {
			publishes++
			if fail {
				return fmt.Errorf("store outage")
			}
			return nil
		},
	})
	if _, err := rotator.RotateOnce(context.Background()); err == nil {
		t.Fatal("expected the settled publication failure")
	}
	pruned := applier.kr
	if pruned == nil || pruned.Term != 4 || pruned.Phase() != PhaseStable || len(pruned.Keys) != 1 {
		t.Fatalf("prune was rolled back or not committed: %+v", pruned)
	}
	fail = false
	if _, err := rotator.RotateOnce(context.Background()); err != nil {
		t.Fatalf("settled reconciliation: %v", err)
	}
	if publishes != 2 {
		t.Fatalf("publishes = %d", publishes)
	}

	// A restarted/new leader must reconcile the committed STABLE bundle before
	// starting another rotation.
	fail = true
	later := now.Add(2 * time.Hour)
	newLeader := NewPhasedRotator(RotatorConfig{
		PKIMode:        config.PKIModeSelfSigned,
		CommonName:     "node",
		Organization:   "org",
		Validity:       time.Hour,
		RotationPeriod: time.Hour,
		CheckInterval:  500 * time.Millisecond,
		Applier:        applier,
		Gate:           gate,
		NowFunc:        func() time.Time { return later },
		AfterPrune: func(context.Context, *TLSKeyring) error {
			publishes++
			if fail {
				return fmt.Errorf("store outage")
			}
			return nil
		},
	})
	if _, err := newLeader.RotateOnce(context.Background()); err == nil {
		t.Fatal("expected reconciliation failure to block rotation")
	}
	if applier.kr.Term != 4 || len(applier.kr.Keys) != 1 {
		t.Fatalf("rotation started despite unpublished settled state: %+v", applier.kr)
	}
	fail = false
	if _, err := newLeader.RotateOnce(context.Background()); err != nil {
		t.Fatalf("reconcile then rotate: %v", err)
	}
	if applier.kr.Term != 5 || len(applier.kr.Keys) != 2 {
		t.Fatalf("rotation did not start after recovery: %+v", applier.kr)
	}
}

func TestPhasedRotatorPublicationContextIsBounded(t *testing.T) {
	applier := &fakeApplier{leader: true, kr: stagedKeyringForTest(t)}
	gate := &recordingGate{allowed: false}
	rotator := NewPhasedRotator(RotatorConfig{
		PKIMode:        config.PKIModeSelfSigned,
		CommonName:     "node",
		Organization:   "org",
		Validity:       time.Hour,
		RotationPeriod: time.Hour,
		CheckInterval:  25 * time.Millisecond,
		Applier:        applier,
		Gate:           gate,
		BeforeActivate: func(ctx context.Context, _ *TLSKeyring) error {
			<-ctx.Done()
			return ctx.Err()
		},
	})
	start := time.Now()
	if _, err := rotator.RotateOnce(context.Background()); err == nil {
		t.Fatal("expected a bounded publication timeout")
	}
	if elapsed := time.Since(start); elapsed > time.Second {
		t.Fatalf("publication was not bounded: %s", elapsed)
	}
	if applier.kr.Phase() != PhaseStaged {
		t.Fatalf("bounded publication failure changed phase: %s", applier.kr.Phase())
	}
}

// A new leader reconciliation republishes the committed settled bundle even
// though the previous leader already published the same digest.
func TestPhasedRotatorNewLeaderRepublishesSettled(t *testing.T) {
	now := time.Now().UTC()
	applier := &fakeApplier{leader: true, kr: stableKeyringForTest(t, now)}
	publishes := 0
	rotator := NewPhasedRotator(RotatorConfig{
		PKIMode:        config.PKIModeSelfSigned,
		CommonName:     "node",
		Organization:   "org",
		Validity:       time.Hour,
		RotationPeriod: time.Hour,
		CheckInterval:  500 * time.Millisecond,
		Applier:        applier,
		NowFunc:        func() time.Time { return now },
		AfterPrune: func(context.Context, *TLSKeyring) error {
			publishes++
			return nil
		},
	})
	if _, err := rotator.RotateOnce(context.Background()); err != nil {
		t.Fatal(err)
	}
	if _, err := rotator.RotateOnce(context.Background()); err != nil {
		t.Fatal(err)
	}
	if publishes != 1 {
		t.Fatalf("equal settled digest republished: %d", publishes)
	}
	applier.leader = false
	if _, err := rotator.RotateOnce(context.Background()); err != nil {
		t.Fatal(err)
	}
	applier.leader = true
	if _, err := rotator.RotateOnce(context.Background()); err != nil {
		t.Fatal(err)
	}
	if publishes != 2 {
		t.Fatalf("new leader did not reconcile settled bundle: %d", publishes)
	}
}

func TestPhasedRotatorStopsTransitionsWhileDraining(t *testing.T) {
	now := time.Now().UTC()
	applier := &fakeApplier{leader: true, kr: stableKeyringForTest(t, now.Add(-2*time.Hour))}
	draining := false
	rotator := NewPhasedRotator(RotatorConfig{
		PKIMode:        config.PKIModeSelfSigned,
		CommonName:     "node",
		Organization:   "org",
		Validity:       time.Hour,
		RotationPeriod: time.Hour,
		CheckInterval:  time.Millisecond,
		Applier:        applier,
		NowFunc:        func() time.Time { return now },
		IsDraining:     func() bool { return draining },
	})
	draining = true
	if _, err := rotator.RotateOnce(context.Background()); err != nil {
		t.Fatal(err)
	}
	if _, err := rotator.CheckCommitted(context.Background()); err != nil {
		t.Fatal(err)
	}
	if applier.kr.Term != 1 || len(applier.kr.Keys) != 1 {
		t.Fatalf("rotation transitioned while draining: %+v", applier.kr)
	}
}

// A post-prune snapshot failure must not roll back the committed STABLE
// keyring or prevent settled publication. Snapshot errors are diagnostic.
func TestPhasedRotatorSnapshotFailureDoesNotRollback(t *testing.T) {
	applier := &fakeApplier{leader: true, kr: activeDualKeyringForTest(t, time.Now().UTC().Add(-2*time.Hour))}
	gate := &recordingGate{allowed: true}
	published := 0
	rotator := NewPhasedRotator(RotatorConfig{
		PKIMode:        config.PKIModeSelfSigned,
		CommonName:     "node",
		Organization:   "org",
		Validity:       time.Hour,
		RotationPeriod: 1000 * time.Hour,
		CheckInterval:  time.Second,
		Applier:        applier,
		Gate:           gate,
		AfterPrune: func(context.Context, *TLSKeyring) error {
			published++
			return nil
		},
		SnapshotNow: func() error { return errors.New("snapshot unavailable") },
	})
	before := applier.kr.Term
	if _, err := rotator.RotateOnce(context.Background()); err != nil {
		t.Fatalf("rotate: %v", err)
	}
	if applier.kr.Term != before+1 || len(applier.kr.Keys) != 1 {
		t.Fatalf("snapshot failure rolled back the committed prune: %+v", applier.kr)
	}
	if published != 1 {
		t.Fatalf("settled publication count = %d", published)
	}
	// The next stable tick reconciles the settled digest and does not retry
	// publication merely because the snapshot failed.
	if _, err := rotator.RotateOnce(context.Background()); err != nil {
		t.Fatalf("repeat stable tick: %v", err)
	}
	if published != 1 || applier.kr.Term != before+1 {
		t.Fatalf("snapshot failure affected later reconciliation: publishes=%d term=%d", published, applier.kr.Term)
	}
}

func TestPhaseAndPresentationAreOrderInsensitive(t *testing.T) {
	now := time.Now().UTC()
	oldKey := selfSignedKey(t, "old", now)
	newKey := selfSignedKey(t, "new", now)
	oldKey.AppliedIndex = 5
	newKey.AppliedIndex = 7
	ordered := &TLSKeyring{Keys: []*TLSKey{oldKey, newKey}, ActiveKeyID: oldKey.ID, Term: 2, AppliedIndex: 7}
	reordered := &TLSKeyring{Keys: []*TLSKey{newKey.CloneKey(), oldKey.CloneKey()}, ActiveKeyID: oldKey.ID, Term: 2, AppliedIndex: 7}

	if ordered.Phase() != PhaseStaged || reordered.Phase() != PhaseStaged {
		t.Fatalf("phases = %s / %s, want STAGED for both", ordered.Phase(), reordered.Phase())
	}
	if id := reordered.PresentationKey().ID; id != newKey.ID {
		t.Fatalf("reordered presentation = %s, want pending key", id)
	}
	digestOrdered, err := ordered.CanonicalDigest("cluster")
	if err != nil {
		t.Fatal(err)
	}
	digestReordered, err := reordered.CanonicalDigest("cluster")
	if err != nil {
		t.Fatal(err)
	}
	if digestOrdered != digestReordered {
		t.Fatal("reordering must not change the digest (validation cannot catch it)")
	}
	// ACTIVE_DUAL is equally order-insensitive.
	dual := &TLSKeyring{Keys: []*TLSKey{oldKey.CloneKey(), newKey.CloneKey()}, ActiveKeyID: newKey.ID, Term: 3, AppliedIndex: 9}
	dualReordered := &TLSKeyring{Keys: []*TLSKey{newKey.CloneKey(), oldKey.CloneKey()}, ActiveKeyID: newKey.ID, Term: 3, AppliedIndex: 9}
	if dual.Phase() != PhaseActiveDual || dualReordered.Phase() != PhaseActiveDual {
		t.Fatalf("dual phases = %s / %s", dual.Phase(), dualReordered.Phase())
	}
	if id := dualReordered.PresentationKey().ID; id != newKey.ID {
		t.Fatalf("dual reordered presentation = %s, want active key", id)
	}
}
