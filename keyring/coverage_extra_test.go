package keyring

import (
	"context"
	"crypto/tls"
	"encoding/json"
	"errors"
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

func TestKeyringHelperEdgeCases(t *testing.T) {
	var nilKey *TLSKey
	if nilKey.CloneKey() != nil {
		t.Fatal("nil key clone")
	}
	var nilKeyring *TLSKeyring
	if nilKeyring.CompareVersion(nil) != 0 || nilKeyring.CompareVersion(&TLSKeyring{Term: 1}) != -1 {
		t.Fatal("nil keyring version comparison")
	}
	if (&TLSKeyring{Term: 1}).CompareVersion(nil) != 1 {
		t.Fatal("non-nil keyring must be newer than nil")
	}
	nilKeyring.NormalizeIndexes(7)
	if nilKeyring.PendingKey() != nil || nilKeyring.PresentationKey() != nil {
		t.Fatal("nil keyring helper returned a key")
	}
	if _, err := nilKeyring.CanonicalDigest("cluster"); err == nil {
		t.Fatal("expected nil keyring digest error")
	}
	if (&TLSKeyring{}).GetActive() != nil {
		t.Fatal("empty keyring has an active key")
	}

	key := selfSignedKey(t, "a", time.Now().UTC())
	single := &TLSKeyring{Keys: []*TLSKey{key}, ActiveKeyID: key.ID, Term: 1}
	if single.PendingKey() != nil {
		t.Fatal("single-key ring has a pending key")
	}
	duplicate := &TLSKeyring{
		Keys:        []*TLSKey{key.CloneKey(), key.CloneKey()},
		ActiveKeyID: key.ID,
		Term:        1,
	}
	if err := duplicate.Validate(); err == nil {
		t.Fatal("expected duplicate key ID error")
	}
	activeMissing := &TLSKeyring{
		Keys:        []*TLSKey{key.CloneKey(), selfSignedKey(t, "b", time.Now().UTC())},
		ActiveKeyID: "missing",
		Term:        1,
	}
	if activeMissing.Phase() != PhaseStable {
		t.Fatalf("phase without active key = %s", activeMissing.Phase())
	}
	withNil := &TLSKeyring{Keys: []*TLSKey{nil, key.CloneKey()}, ActiveKeyID: key.ID, Term: 1}
	digestNil, err := withNil.CanonicalDigest("cluster")
	if err != nil {
		t.Fatal(err)
	}
	digestPlain, err := single.CanonicalDigest("cluster")
	if err != nil {
		t.Fatal(err)
	}
	if digestNil != digestPlain {
		t.Fatal("nil key changed the canonical digest")
	}

	zeroTime, err := GenerateTLSKeyWithGoca(config.PKIModeSelfSigned, "zero", "org", nil, nil, time.Hour, nil, time.Time{})
	if err != nil || zeroTime.CreatedTime.IsZero() {
		t.Fatalf("zero now key = %+v err=%v", zeroTime, err)
	}
	ca, err := pki.NewMintingCA("ca", "org", time.Hour)
	if err != nil {
		t.Fatal(err)
	}
	certPEM, keyPEM, err := ca.EncodePEM()
	if err != nil {
		t.Fatal(err)
	}
	bootstrap, err := KeyringFromBootstrapCA(config.PKIModeSharedCA, &pki.BootstrapMaterial{CACertPEM: certPEM, CAKeyPEM: keyPEM}, nil, time.Time{})
	if err != nil || bootstrap.Keys[0].CreatedTime.IsZero() {
		t.Fatalf("bootstrap with zero now = %+v err=%v", bootstrap, err)
	}
}

func TestCacheEdgeCases(t *testing.T) {
	if CachePath("") != "" {
		t.Fatal("empty cache dir must produce an empty path")
	}
	if got := CachePath("/tmp/tls"); got != filepath.Join("/tmp/tls", CacheFileName) {
		t.Fatalf("cache path = %q", got)
	}
	if kr, cluster, generation, err := LoadCacheState("", ""); err != nil || kr != nil || cluster != "" || generation != 0 {
		t.Fatalf("empty load = %+v %q %d %v", kr, cluster, generation, err)
	}
	if err := DeleteCache(""); err != nil {
		t.Fatalf("empty delete: %v", err)
	}

	dir := t.TempDir()
	file := filepath.Join(dir, "file")
	if err := os.WriteFile(file, []byte("x"), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := LoadCache(filepath.Join(file, CacheFileName), ""); err == nil {
		t.Fatal("expected stat error")
	}
	readDir := filepath.Join(dir, "cache-dir")
	if err := os.MkdirAll(readDir, 0o700); err != nil {
		t.Fatal(err)
	}
	if _, err := LoadCache(readDir, ""); err == nil {
		t.Fatal("expected read error for directory")
	}

	path := filepath.Join(dir, CacheFileName)
	writeRaw := func(raw string) {
		t.Helper()
		if err := os.WriteFile(path, []byte(raw), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	writeRaw("{")
	if _, err := LoadCache(path, ""); err == nil {
		t.Fatal("expected JSON decode error")
	}
	writeRaw(`{"format":99}`)
	if _, err := LoadCache(path, ""); err == nil {
		t.Fatal("expected format error")
	}
	writeRaw(`{"format":1}`)
	if _, err := LoadCache(path, ""); err == nil {
		t.Fatal("expected missing keyring error")
	}

	key := selfSignedKey(t, "cache", time.Now().UTC())
	valid := &TLSKeyring{Keys: []*TLSKey{key}, ActiveKeyID: key.ID, Term: 1}
	writeEnvelope := func(env cacheEnvelope) {
		t.Helper()
		raw, err := json.Marshal(env)
		if err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(path, raw, 0o600); err != nil {
			t.Fatal(err)
		}
	}
	writeEnvelope(cacheEnvelope{Format: CacheFormatVersion, Keyring: &TLSKeyring{}})
	if _, err := LoadCache(path, ""); err == nil {
		t.Fatal("expected invalid keyring error")
	}
	writeEnvelope(cacheEnvelope{Format: CacheFormatVersion, ClusterID: "c", Keyring: valid, Digest: "wrong"})
	if _, err := LoadCache(path, "c"); err == nil {
		t.Fatal("expected digest mismatch error")
	}
	if err := SaveCache(path, "c", 1, valid); err != nil {
		t.Fatal(err)
	}
	raw, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	var env cacheEnvelope
	if err := json.Unmarshal(raw, &env); err != nil {
		t.Fatal(err)
	}
	env.Checksum = "corrupt"
	writeEnvelope(env)
	if _, err := LoadCache(path, "c"); err == nil {
		t.Fatal("expected checksum mismatch error")
	}

	oversized := valid.Clone()
	oversized.Keys[0].KeyPEM = strings.Repeat("x", MaxCacheSize)
	if err := SaveCache(path, "c", 1, oversized); err == nil {
		t.Fatal("expected oversized cache error")
	}
	if err := SaveCache("", "c", 1, valid); err == nil {
		t.Fatal("expected empty path error")
	}
	if err := SaveCache(path, "c", 1, nil); err == nil {
		t.Fatal("expected nil keyring error")
	}
	if err := SaveCache(path, "", 1, valid); err == nil {
		t.Fatal("expected empty cluster error")
	}
	if err := SaveCache(path, "c", 1, &TLSKeyring{}); err == nil {
		t.Fatal("expected invalid keyring error")
	}

	nonEmpty := filepath.Join(dir, "non-empty")
	if err := os.MkdirAll(nonEmpty, 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(nonEmpty, "child"), []byte("x"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := DeleteCache(nonEmpty); err == nil {
		t.Fatal("expected remove error for non-empty directory")
	}
}

func TestManagerReset(t *testing.T) {
	dir := t.TempDir()
	manager, _ := newTestManager(t, dir, "cluster")
	key := selfSignedKey(t, "reset", time.Now().UTC())
	kr := &TLSKeyring{Keys: []*TLSKey{key}, ActiveKeyID: key.ID, Term: 1, AppliedIndex: 1}
	if _, err := manager.InstallTLSKeyring(kr, InstallOptions{Source: "test"}); err != nil {
		t.Fatal(err)
	}
	if _, err := os.Stat(filepath.Join(dir, pki.LeafFileName)); err != nil {
		t.Fatalf("leaf not written: %v", err)
	}
	if _, err := os.Stat(filepath.Join(dir, CacheFileName)); err != nil {
		t.Fatalf("cache not written: %v", err)
	}
	if err := manager.Reset(); err != nil {
		t.Fatalf("Reset: %v", err)
	}
	if manager.CurrentKeyring() != nil || manager.InstalledDigest() != "" || manager.InstallError() != "" {
		t.Fatalf("reset state: keyring=%+v digest=%q err=%q", manager.CurrentKeyring(), manager.InstalledDigest(), manager.InstallError())
	}
	if _, err := os.Stat(filepath.Join(dir, pki.LeafFileName)); !os.IsNotExist(err) {
		t.Fatal("leaf survived reset")
	}
	if _, err := os.Stat(filepath.Join(dir, CacheFileName)); !os.IsNotExist(err) {
		t.Fatal("cache survived reset")
	}
	if err := manager.Reset(); err != nil {
		t.Fatalf("second Reset: %v", err)
	}

	// A cache path that cannot be removed aborts the reset before state loss.
	cacheDir := filepath.Join(t.TempDir(), "cache-dir")
	if err := os.MkdirAll(cacheDir, 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(cacheDir, "child"), []byte("x"), 0o600); err != nil {
		t.Fatal(err)
	}
	provider2 := transport.NewDynamicTLSProvider(tls.Certificate{}, nil, nil, true)
	manager2, err := NewManager(ManagerConfig{ClusterID: "cluster", CachePath: cacheDir, PKIMode: config.PKIModeSelfSigned, TLSProvider: provider2})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := manager2.InstallTLSKeyring(kr, InstallOptions{Source: "test", SkipCache: true}); err != nil {
		t.Fatal(err)
	}
	if err := manager2.Reset(); err == nil {
		t.Fatal("expected cache removal error")
	}
	if manager2.CurrentKeyring() == nil {
		t.Fatal("failed reset cleared installed state")
	}

	// A leaf path that cannot be removed also fails safely.
	leafDir := t.TempDir()
	leafPath := filepath.Join(leafDir, pki.LeafFileName)
	if err := os.MkdirAll(leafPath, 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(leafPath, "child"), []byte("x"), 0o600); err != nil {
		t.Fatal(err)
	}
	provider3 := transport.NewDynamicTLSProvider(tls.Certificate{}, nil, nil, true)
	manager3, err := NewManager(ManagerConfig{Dir: leafDir, PKIMode: config.PKIModeSelfSigned, TLSProvider: provider3})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := manager3.InstallTLSKeyring(kr, InstallOptions{Source: "test", SkipCache: true}); err != nil {
		t.Fatal(err)
	}
	if err := manager3.Reset(); err == nil {
		t.Fatal("expected leaf removal error")
	}
}

func TestManagerNotificationAndPersistFailures(t *testing.T) {
	dir := t.TempDir()
	provider := transport.NewDynamicTLSProvider(tls.Certificate{}, nil, nil, true)
	notified := make(chan uint64, 1)
	manager, err := NewManager(ManagerConfig{
		Dir:            dir,
		PKIMode:        config.PKIModeSelfSigned,
		NodeCommonName: "node",
		Organization:   "org",
		TLSProvider:    provider,
		Notification: func(kr *TLSKeyring) {
			notified <- kr.Term
		},
	})
	if err != nil {
		t.Fatal(err)
	}
	key := selfSignedKey(t, "notify", time.Now().UTC())
	kr := &TLSKeyring{Keys: []*TLSKey{key}, ActiveKeyID: key.ID, Term: 4, AppliedIndex: 4}
	if _, err := manager.InstallTLSKeyring(kr, InstallOptions{Source: "test"}); err != nil {
		t.Fatal(err)
	}
	select {
	case term := <-notified:
		if term != 4 {
			t.Fatalf("notified term = %d", term)
		}
	case <-time.After(2 * time.Second):
		t.Fatal("notification was not delivered")
	}

	// The data dir being a regular file makes EnsureDir fail before any state
	// is replaced.
	file := filepath.Join(t.TempDir(), "file")
	if err := os.WriteFile(file, []byte("x"), 0o600); err != nil {
		t.Fatal(err)
	}
	provider2 := transport.NewDynamicTLSProvider(tls.Certificate{}, nil, nil, true)
	manager2, err := NewManager(ManagerConfig{Dir: file, PKIMode: config.PKIModeSelfSigned, TLSProvider: provider2})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := manager2.InstallTLSKeyring(kr, InstallOptions{Source: "test"}); err == nil {
		t.Fatal("expected data dir creation error")
	}

	// leaf.pem being a non-empty directory makes the atomic write fail.
	leafDir := t.TempDir()
	leafPath := filepath.Join(leafDir, pki.LeafFileName)
	if err := os.MkdirAll(leafPath, 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(leafPath, "child"), []byte("x"), 0o600); err != nil {
		t.Fatal(err)
	}
	provider3 := transport.NewDynamicTLSProvider(tls.Certificate{}, nil, nil, true)
	manager3, err := NewManager(ManagerConfig{Dir: leafDir, PKIMode: config.PKIModeSelfSigned, TLSProvider: provider3})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := manager3.InstallTLSKeyring(kr, InstallOptions{Source: "test"}); err == nil {
		t.Fatal("expected leaf write error")
	}
	if manager3.CurrentKeyring() != nil {
		t.Fatal("failed leaf write installed the keyring")
	}
}

func TestManagerEncodeLeafBranches(t *testing.T) {
	realKey := selfSignedKey(t, "pair", time.Now().UTC())
	realPair, err := tls.X509KeyPair(realKey.CertPEM, []byte(realKey.KeyPEM))
	if err != nil {
		t.Fatal(err)
	}
	origPair := x509KeyPair
	t.Cleanup(func() { x509KeyPair = origPair })

	provider := transport.NewDynamicTLSProvider(tls.Certificate{}, nil, nil, true)
	manager, err := NewManager(ManagerConfig{Dir: t.TempDir(), PKIMode: config.PKIModeSelfSigned, TLSProvider: provider})
	if err != nil {
		t.Fatal(err)
	}
	kr := &TLSKeyring{Keys: []*TLSKey{realKey}, ActiveKeyID: realKey.ID, Term: 1}

	x509KeyPair = func([]byte, []byte) (tls.Certificate, error) {
		return tls.Certificate{Certificate: realPair.Certificate}, nil
	}
	if _, err := manager.InstallTLSKeyring(kr, InstallOptions{Source: "test"}); err == nil {
		t.Fatal("expected missing private key error")
	}

	manager2, err := NewManager(ManagerConfig{Dir: t.TempDir(), PKIMode: config.PKIModeSelfSigned, TLSProvider: transport.NewDynamicTLSProvider(tls.Certificate{}, nil, nil, true)})
	if err != nil {
		t.Fatal(err)
	}
	x509KeyPair = func([]byte, []byte) (tls.Certificate, error) {
		return tls.Certificate{Certificate: realPair.Certificate, PrivateKey: struct{}{}}, nil
	}
	if _, err := manager2.InstallTLSKeyring(kr, InstallOptions{Source: "test"}); err == nil {
		t.Fatal("expected private key marshal error")
	}
}

func TestManagerBuildViewAndTrustedPoolBranches(t *testing.T) {
	provider := transport.NewDynamicTLSProvider(tls.Certificate{}, nil, nil, true)
	manager, err := NewManager(ManagerConfig{PKIMode: config.PKIModeSelfSigned, TLSProvider: provider})
	if err != nil {
		t.Fatal(err)
	}
	if _, _, _, err := manager.buildView(&TLSKeyring{Keys: []*TLSKey{{ID: "a"}}, ActiveKeyID: "missing", Term: 1}); err == nil {
		t.Fatal("expected missing presentation key error")
	}

	key := selfSignedKey(t, "view", time.Now().UTC())
	withNil := &TLSKeyring{Keys: []*TLSKey{nil, key}, ActiveKeyID: key.ID, Term: 1}
	if _, _, _, err := manager.buildView(withNil); err != nil {
		t.Fatalf("nil key should be skipped: %v", err)
	}

	origPair := x509KeyPair
	t.Cleanup(func() { x509KeyPair = origPair })
	x509KeyPair = func([]byte, []byte) (tls.Certificate, error) {
		return tls.Certificate{Certificate: [][]byte{{1}}}, nil
	}
	badCert := &TLSKeyring{Keys: []*TLSKey{{ID: "bad", PKIMode: string(config.PKIModeSelfSigned), CertPEM: []byte("bad")}}, ActiveKeyID: "bad", Term: 1}
	if _, _, _, err := manager.buildView(badCert); err == nil {
		t.Fatal("expected certificate parse error")
	}
	x509KeyPair = origPair

	if _, _, err := manager.leafForKey(&TLSKey{ID: "bad", PKIMode: "unsupported"}, true); err == nil {
		t.Fatal("expected unsupported PKI mode error")
	}
	manager.cfg.Sealer = failingSealer{}
	if _, err := manager.selfSignedLeaf(&TLSKey{ID: "sealed", KeyPEM: "sealed"}); err == nil {
		t.Fatal("expected unseal error")
	}
	manager.cfg.Sealer = nil

	if _, err := manager.trustedPool(&TLSKeyring{Keys: []*TLSKey{{ID: "bad", CertPEM: []byte("bad")}}}); err == nil {
		t.Fatal("expected unparseable certificate error")
	}
	valid := &TLSKeyring{Keys: []*TLSKey{key}}
	pool, err := manager.trustedPool(valid)
	if err != nil || pool == nil {
		t.Fatalf("trusted pool = %v err=%v", pool, err)
	}

	ca, err := pki.NewMintingCA("ca", "org", time.Hour)
	if err != nil {
		t.Fatal(err)
	}
	caKey := sharedCAKeyForTest(t, ca, "ca")
	leaves, err := manager.leavesFor(&TLSKeyring{Keys: []*TLSKey{caKey}, ActiveKeyID: caKey.ID, Term: 1}, caKey)
	if err != nil || len(leaves) != 1 {
		t.Fatalf("shared CA leaves = %d err=%v", len(leaves), err)
	}
}

type errorGate struct{}

func (errorGate) KeyringInstalled(context.Context, *TLSKeyring, string) (bool, error) {
	return false, errors.New("gate unavailable")
}

type scriptedApplier struct {
	mu         sync.Mutex
	leader     bool
	kr         *TLSKeyring
	applied    uint64
	readErr    error
	applyErr   error
	failReadAt int
	readCalls  int
	staleAfter bool
}

func (m *scriptedApplier) lock()   { m.mu.Lock() }
func (m *scriptedApplier) unlock() { m.mu.Unlock() }

func (f *scriptedApplier) IsLeader() bool { return f.leader }
func (f *scriptedApplier) AppliedIndex() uint64 {
	return f.applied
}
func (f *scriptedApplier) MinFollowerAppliedIndex() uint64 { return f.applied }

func (f *scriptedApplier) ReadKeyring() (*TLSKeyring, error) {
	f.lock()
	defer f.unlock()
	f.readCalls++
	if f.readErr != nil && (f.failReadAt == 0 || f.readCalls >= f.failReadAt) {
		return nil, f.readErr
	}
	return f.kr.Clone(), nil
}

func (f *scriptedApplier) ApplyKeyring(_ context.Context, kr *TLSKeyring) (uint64, error) {
	f.lock()
	defer f.unlock()
	if f.applyErr != nil {
		return 0, f.applyErr
	}
	f.applied++
	kr.NormalizeIndexes(f.applied)
	if !f.staleAfter {
		f.kr = kr.Clone()
	}
	return f.applied, nil
}

func TestRotatorCoverageBranches(t *testing.T) {
	now := time.Now().UTC()
	stable := func(created time.Time) *TLSKeyring {
		key := selfSignedKey(t, "stable", created)
		return &TLSKeyring{Keys: []*TLSKey{key}, ActiveKeyID: key.ID, Term: 1, AppliedIndex: 1}
	}

	// Draining Start never transitions.
	drainApplier := &scriptedApplier{leader: true}
	drained := NewPhasedRotator(RotatorConfig{
		PKIMode:       config.PKIModeSelfSigned,
		CheckInterval: time.Millisecond,
		Applier:       drainApplier,
		IsDraining:    func() bool { return true },
	})
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan struct{})
	go func() {
		drained.Start(ctx)
		close(done)
	}()
	time.Sleep(20 * time.Millisecond)
	cancel()
	select {
	case <-done:
	case <-time.After(2 * time.Second):
		t.Fatal("draining rotator did not stop")
	}
	if drainApplier.kr != nil {
		t.Fatal("draining rotator seeded a keyring")
	}

	// Stable keyring with two keys but no pending key is rejected.
	key := selfSignedKey(t, "dup", now)
	dup := &TLSKeyring{Keys: []*TLSKey{key.CloneKey(), key.CloneKey()}, ActiveKeyID: key.ID, Term: 1}
	rotator := NewPhasedRotator(RotatorConfig{Applier: &scriptedApplier{leader: true, kr: dup}})
	if _, err := rotator.RotateOnce(context.Background()); err == nil {
		t.Fatal("expected stable multi-key error")
	}

	// Stage apply failure surfaces.
	stageApplier := &scriptedApplier{leader: true, kr: stable(now.Add(-2 * time.Hour)), applyErr: errors.New("apply")}
	rotator = NewPhasedRotator(RotatorConfig{
		PKIMode:        config.PKIModeSelfSigned,
		RotationPeriod: time.Nanosecond,
		Applier:        stageApplier,
		NowFunc:        func() time.Time { return now },
	})
	if _, err := rotator.RotateOnce(context.Background()); err == nil {
		t.Fatal("expected stage apply error")
	}

	// A committed keyring that does not match the applied index is rejected.
	mismatchApplier := &scriptedApplier{leader: true, kr: stable(now.Add(-2 * time.Hour)), staleAfter: true}
	rotator = NewPhasedRotator(RotatorConfig{
		PKIMode:        config.PKIModeSelfSigned,
		RotationPeriod: time.Nanosecond,
		Applier:        mismatchApplier,
		NowFunc:        func() time.Time { return now },
	})
	if _, err := rotator.RotateOnce(context.Background()); err == nil || !strings.Contains(err.Error(), "verify committed") {
		t.Fatalf("expected committed staged mismatch, got %v", err)
	}

	// Gate failures are surfaced in both staged and active-dual phases.
	rotator = NewPhasedRotator(RotatorConfig{Applier: &scriptedApplier{leader: true, kr: stagedKeyringForTest(t)}, Gate: errorGate{}})
	if _, err := rotator.RotateOnce(context.Background()); err == nil {
		t.Fatal("expected staged gate error")
	}
	rotator = NewPhasedRotator(RotatorConfig{Applier: &scriptedApplier{leader: true, kr: activeDualKeyringForTest(t, now)}, Gate: errorGate{}})
	if _, err := rotator.RotateOnce(context.Background()); err == nil {
		t.Fatal("expected active-dual gate error")
	}

	// Prune apply and committed verification failures surface.
	rotator = NewPhasedRotator(RotatorConfig{
		Applier: &scriptedApplier{leader: true, kr: activeDualKeyringForTest(t, now), applyErr: errors.New("apply")},
		Gate:    &recordingGate{allowed: true},
	})
	if _, err := rotator.RotateOnce(context.Background()); err == nil {
		t.Fatal("expected prune apply error")
	}
	rotator = NewPhasedRotator(RotatorConfig{
		Applier: &scriptedApplier{leader: true, kr: activeDualKeyringForTest(t, now), staleAfter: true},
		Gate:    &recordingGate{allowed: true},
	})
	if _, err := rotator.RotateOnce(context.Background()); err == nil {
		t.Fatal("expected committed settled mismatch")
	}

	// CheckCommitted surfaces a read error after the transition.
	checkApplier := &scriptedApplier{leader: true, kr: stagedKeyringForTest(t), readErr: errors.New("read after"), failReadAt: 3}
	rotator = NewPhasedRotator(RotatorConfig{
		Applier: checkApplier,
		Gate:    &recordingGate{allowed: true},
	})
	if _, err := rotator.CheckCommitted(context.Background()); err == nil {
		t.Fatal("expected post-transition read error")
	}

	// A seed error from the initial apply surfaces.
	seeded := stable(now)
	rotator = NewPhasedRotator(RotatorConfig{
		Applier: &scriptedApplier{leader: true, applyErr: errors.New("apply")},
		Seed:    func(context.Context) (*TLSKeyring, error) { return seeded, nil },
	})
	if _, err := rotator.RotateOnce(context.Background()); err == nil {
		t.Fatal("expected seed apply error")
	}

	// The default publication timeout is bounded.
	plain := &PhasedRotator{}
	pubCtx, pubCancel := plain.publicationContext(context.Background())
	defer pubCancel()
	if deadline, ok := pubCtx.Deadline(); !ok || time.Until(deadline) > time.Minute {
		t.Fatal("publication context has no bounded deadline")
	}

	// committedKeyring error branches.
	committedApplier := &scriptedApplier{leader: true, kr: seeded, readErr: errors.New("read")}
	rotator = NewPhasedRotator(RotatorConfig{Applier: committedApplier})
	if _, err := rotator.committedKeyring(1, 1); err == nil {
		t.Fatal("expected committed read error")
	}
	rotator = NewPhasedRotator(RotatorConfig{Applier: &scriptedApplier{leader: true}})
	if _, err := rotator.committedKeyring(1, 1); err == nil {
		t.Fatal("expected missing committed keyring error")
	}
	rotator = NewPhasedRotator(RotatorConfig{Applier: &scriptedApplier{leader: true, kr: seeded}})
	if _, err := rotator.committedKeyring(2, 2); err == nil {
		t.Fatal("expected committed version mismatch")
	}
}

func TestCompareVersionOrdering(t *testing.T) {
	base := &TLSKeyring{Term: 2, AppliedIndex: 5}
	if base.CompareVersion(&TLSKeyring{Term: 1, AppliedIndex: 9}) != 1 {
		t.Fatal("higher term must dominate")
	}
	if base.CompareVersion(&TLSKeyring{Term: 3, AppliedIndex: 0}) != -1 {
		t.Fatal("lower term must compare less")
	}
	if base.CompareVersion(&TLSKeyring{Term: 2, AppliedIndex: 4}) != 1 {
		t.Fatal("higher index must compare greater")
	}
	if base.CompareVersion(&TLSKeyring{Term: 2, AppliedIndex: 6}) != -1 {
		t.Fatal("lower index must compare less")
	}
	if base.CompareVersion(&TLSKeyring{Term: 2, AppliedIndex: 5}) != 0 {
		t.Fatal("equal versions must compare equal")
	}
}

func TestRotatorFollowerStartAndBlockedActiveDual(t *testing.T) {
	follower := &scriptedApplier{leader: false}
	rotator := NewPhasedRotator(RotatorConfig{Applier: follower, CheckInterval: time.Millisecond})
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan struct{})
	go func() {
		rotator.Start(ctx)
		close(done)
	}()
	time.Sleep(20 * time.Millisecond)
	cancel()
	select {
	case <-done:
	case <-time.After(2 * time.Second):
		t.Fatal("follower rotator did not stop")
	}

	applier := &scriptedApplier{leader: true, kr: activeDualKeyringForTest(t, time.Now().UTC())}
	blocked := NewPhasedRotator(RotatorConfig{
		Applier:      applier,
		Gate:         &recordingGate{allowed: false},
		TransitionMu: &sync.Mutex{},
	})
	before := applier.kr.Term
	if _, err := blocked.RotateOnce(context.Background()); err != nil {
		t.Fatalf("blocked active-dual rotate: %v", err)
	}
	if applier.kr.Term != before {
		t.Fatalf("blocked gate advanced term to %d", applier.kr.Term)
	}
	managerLess := &PhasedRotator{}
	if managerLess.clusterID() != "" {
		t.Fatal("missing manager must produce an empty cluster ID")
	}
}

func TestCacheMissingAndSelectNewestNilCandidate(t *testing.T) {
	if kr, err := LoadCache(filepath.Join(t.TempDir(), "missing.json"), ""); err != nil || kr != nil {
		t.Fatalf("missing cache = %+v err=%v", kr, err)
	}
	key := selfSignedKey(t, "select", time.Now().UTC())
	kr := &TLSKeyring{Keys: []*TLSKey{key}, ActiveKeyID: key.ID, Term: 1}
	selected, err := SelectNewest("cluster", nil, kr)
	if err != nil || selected != kr {
		t.Fatalf("select newest = %+v err=%v", selected, err)
	}
}
