package keyring

import (
	"bytes"
	"crypto/tls"
	"net"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/disaster37/go-raft/config"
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
