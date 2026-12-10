package keyring

import (
	"bytes"
	"context"
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/hex"
	"encoding/json"
	"encoding/pem"
	"math/big"
	"testing"
	"time"

	"github.com/disaster37/go-raft/config"
	"github.com/disaster37/go-raft/pki"
	"github.com/disaster37/go-raft/transport"
)

func testCA(t *testing.T, cn string) (*pki.MintingCA, []byte) {
	t.Helper()
	ca, err := pki.NewMintingCA(cn, "org", time.Hour)
	if err != nil {
		t.Fatalf("create CA: %v", err)
	}
	certPEM, _, err := ca.EncodePEM()
	if err != nil {
		t.Fatalf("encode CA: %v", err)
	}
	return ca, certPEM
}

func testFullKey(t *testing.T, cn string, now time.Time) *TLSKey {
	t.Helper()
	key, err := GenerateTLSKeyWithGoca(config.PKIModeSharedCA, cn, "org", nil, nil, time.Hour, nil, now)
	if err != nil {
		t.Fatalf("generate full key: %v", err)
	}
	return key
}

func testStagedTrustOnlyKeyring(t *testing.T, clusterID string) (*TLSKeyring, *TLSKey) {
	t.Helper()
	_, legacyPEM := testCA(t, "legacy-ca")
	anchor, err := NewTrustOnlyKeyFromCAPEM(legacyPEM)
	if err != nil {
		t.Fatalf("trust-only key: %v", err)
	}
	full := testFullKey(t, "managed-ca", time.Now())
	kr := &TLSKeyring{Keys: []*TLSKey{anchor, full}, ActiveKeyID: anchor.ID, Term: 1}
	if err := kr.Validate(); err != nil {
		t.Fatalf("staged trust-only keyring: %v", err)
	}
	return kr, full
}

func TestNewTrustOnlyKeyFromCAPEM(t *testing.T) {
	_, certPEM := testCA(t, "legacy-ca")
	key, err := NewTrustOnlyKeyFromCAPEM(certPEM)
	if err != nil {
		t.Fatalf("NewTrustOnlyKeyFromCAPEM: %v", err)
	}
	if !key.TrustOnly || key.KeyPEM != "" || !key.IsCA || key.PKIMode != string(config.PKIModeSharedCA) {
		t.Fatalf("trust-only key = %+v", key)
	}
	if len(key.ID) != len("raft-trust-")+32 || key.ID[:11] != "raft-trust-" {
		t.Fatalf("deterministic ID = %q", key.ID)
	}
	again, err := NewTrustOnlyKeyFromCAPEM(certPEM)
	if err != nil {
		t.Fatal(err)
	}
	if again.ID != key.ID || !bytes.Equal(again.CertPEM, key.CertPEM) {
		t.Fatal("trust-only construction is not deterministic")
	}
	// Formatting differences must not change the canonical certificate bytes.
	block, _ := pem.Decode(certPEM)
	reformatted := append([]byte("\n"), pem.EncodeToMemory(block)...)
	reformatted = append(reformatted, []byte("\n\n")...)
	normalized, err := NewTrustOnlyKeyFromCAPEM(reformatted)
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(normalized.CertPEM, key.CertPEM) || normalized.ID != key.ID {
		t.Fatal("trust-only certificate was not canonicalized")
	}

	if _, err := NewTrustOnlyKeyFromCAPEM(nil); err == nil {
		t.Fatal("expected error for empty PEM")
	}
	if _, err := NewTrustOnlyKeyFromCAPEM([]byte("not a certificate")); err == nil {
		t.Fatal("expected error for malformed PEM")
	}
	extra := append(append([]byte(nil), certPEM...), certPEM...)
	if _, err := NewTrustOnlyKeyFromCAPEM(extra); err == nil {
		t.Fatal("expected error for multiple certificates")
	}
	if _, err := NewTrustOnlyKeyFromCAPEM(append(append([]byte(nil), certPEM...), []byte("trailing")...)); err == nil {
		t.Fatal("expected error for trailing data")
	}
	notCert := pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: []byte("x")})
	if _, err := NewTrustOnlyKeyFromCAPEM(notCert); err == nil {
		t.Fatal("expected error for a non-certificate block")
	}
	expired := testCertificatePEM(t, time.Now().Add(-2*time.Hour), time.Now().Add(-time.Hour), true)
	if _, err := NewTrustOnlyKeyFromCAPEM(expired); err == nil {
		t.Fatal("expected error for expired certificate")
	}
	notCA := testCertificatePEM(t, time.Now().Add(-time.Hour), time.Now().Add(time.Hour), false)
	if _, err := NewTrustOnlyKeyFromCAPEM(notCA); err == nil {
		t.Fatal("expected error for non-CA certificate")
	}
}

func testCertificatePEM(t *testing.T, notBefore, notAfter time.Time, isCA bool) []byte {
	t.Helper()
	priv, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatal(err)
	}
	tmpl := &x509.Certificate{
		SerialNumber:          big.NewInt(1),
		Subject:               pkix.Name{CommonName: "test"},
		NotBefore:             notBefore,
		NotAfter:              notAfter,
		IsCA:                  isCA,
		BasicConstraintsValid: true,
		KeyUsage:              x509.KeyUsageCertSign,
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &priv.PublicKey, priv)
	if err != nil {
		t.Fatal(err)
	}
	return pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der})
}

func TestTrustOnlyValidation(t *testing.T) {
	_, legacyPEM := testCA(t, "legacy-ca")
	anchor, err := NewTrustOnlyKeyFromCAPEM(legacyPEM)
	if err != nil {
		t.Fatal(err)
	}
	full := testFullKey(t, "managed-ca", time.Now())

	valid := &TLSKeyring{Keys: []*TLSKey{anchor.CloneKey(), full.CloneKey()}, ActiveKeyID: anchor.ID, Term: 1}
	if err := valid.Validate(); err != nil {
		t.Fatalf("active trust-only STAGED keyring: %v", err)
	}
	if valid.Phase() != PhaseStaged {
		t.Fatalf("phase = %s", valid.Phase())
	}
	if valid.PresentationKey().ID != full.ID {
		t.Fatal("trust-only anchor must never be the presentation key")
	}

	activated := &TLSKeyring{Keys: []*TLSKey{full.CloneKey(), anchor.CloneKey()}, ActiveKeyID: full.ID, Term: 2}
	if err := activated.Validate(); err != nil {
		t.Fatalf("ACTIVE_DUAL trust-only keyring: %v", err)
	}
	if activated.Phase() != PhaseActiveDual || activated.PresentationKey().ID != full.ID {
		t.Fatalf("phase/presentation = %s/%q", activated.Phase(), activated.PresentationKey().ID)
	}

	cases := map[string]*TLSKeyring{
		"sole trust-only": {
			Keys: []*TLSKey{anchor.CloneKey()}, ActiveKeyID: anchor.ID, Term: 1,
		},
		"trust-only with private key": {
			Keys: func() []*TLSKey {
				k := anchor.CloneKey()
				k.KeyPEM = "private"
				return []*TLSKey{k, full.CloneKey()}
			}(), ActiveKeyID: anchor.ID, Term: 1,
		},
		"trust-only self-signed": {
			Keys: func() []*TLSKey {
				k := anchor.CloneKey()
				k.PKIMode = string(config.PKIModeSelfSigned)
				return []*TLSKey{k, full.CloneKey()}
			}(), ActiveKeyID: anchor.ID, Term: 1,
		},
		"malformed trust-only certificate": {
			Keys: func() []*TLSKey {
				k := anchor.CloneKey()
				k.CertPEM = []byte("bad")
				return []*TLSKey{k, full.CloneKey()}
			}(), ActiveKeyID: anchor.ID, Term: 1,
		},
		"two trust-only keys": {
			Keys: []*TLSKey{anchor.CloneKey(), anchor.CloneKey()}, ActiveKeyID: anchor.ID, Term: 1,
		},
		"duplicate anchors": {
			Keys: []*TLSKey{anchor.CloneKey(), {ID: "other", PKIMode: anchor.PKIMode, CertPEM: anchor.CertPEM, IsCA: true, TrustOnly: true}}, ActiveKeyID: anchor.ID, Term: 1,
		},
		"expired anchor": {
			Keys: func() []*TLSKey {
				k := anchor.CloneKey()
				k.CertPEM = testCertificatePEM(t, time.Now().Add(-2*time.Hour), time.Now().Add(-time.Hour), true)
				return []*TLSKey{k, full.CloneKey()}
			}(), ActiveKeyID: anchor.ID, Term: 1,
		},
	}
	for name, kr := range cases {
		if err := kr.Validate(); err == nil {
			t.Fatalf("%s: expected validation error", name)
		}
	}
}

func TestTrustOnlyDigestVersionAndStability(t *testing.T) {
	kr, full := testStagedTrustOnlyKeyring(t, "cluster")
	digest, err := kr.CanonicalDigest("cluster")
	if err != nil {
		t.Fatal(err)
	}
	reordered := &TLSKeyring{Keys: []*TLSKey{full.CloneKey(), kr.Keys[0].CloneKey()}, ActiveKeyID: kr.ActiveKeyID, Term: kr.Term}
	reorderedDigest, err := reordered.CanonicalDigest("cluster")
	if err != nil {
		t.Fatal(err)
	}
	if digest != reorderedDigest {
		t.Fatal("trust-only digest depends on key order")
	}
	format1, err := kr.canonicalDigest("cluster", KeyringFormatVersion)
	if err != nil {
		t.Fatal(err)
	}
	if format1 == digest {
		t.Fatal("trust-only keyring must use digest format 2")
	}
	tampered := kr.Clone()
	tampered.Keys[0].TrustOnly = false
	tamperedDigest, err := tampered.CanonicalDigest("cluster")
	if err != nil {
		t.Fatal(err)
	}
	if tamperedDigest == digest {
		t.Fatal("trust-only flag must be part of the digest")
	}

	ordinary := &TLSKeyring{Keys: []*TLSKey{full.CloneKey()}, ActiveKeyID: full.ID, Term: 1}
	if ordinary.digestFormatVersion() != KeyringFormatVersion {
		t.Fatal("ordinary keyrings must keep format 1")
	}
	ordinaryDigest, err := ordinary.CanonicalDigest("cluster")
	if err != nil {
		t.Fatal(err)
	}
	explicit, err := ordinary.canonicalDigest("cluster", KeyringFormatVersion)
	if err != nil {
		t.Fatal(err)
	}
	if ordinaryDigest != explicit {
		t.Fatal("ordinary digest must be byte-identical to format 1")
	}
}

// legacyJSONKeyring mirrors a v1.1.1 reader: it has no trust_only field.
type legacyJSONKeyring struct {
	Keys         []*legacyJSONKey `json:"keys"`
	ActiveKeyID  string           `json:"active_key_id"`
	Term         uint64           `json:"term"`
	AppliedIndex uint64           `json:"applied_index"`
}

type legacyJSONKey struct {
	ID           string    `json:"id"`
	PKIMode      string    `json:"pki_mode"`
	CertPEM      []byte    `json:"cert_pem"`
	KeyPEM       string    `json:"key_pem"`
	CreatedTime  time.Time `json:"created_time"`
	NotAfter     time.Time `json:"not_after"`
	AppliedIndex uint64    `json:"applied_index"`
	IsCA         bool      `json:"is_ca"`
}

func TestMixedVersionTrustOnlyFailsClosed(t *testing.T) {
	kr, _ := testStagedTrustOnlyKeyring(t, "cluster")
	raw, err := json.Marshal(kr)
	if err != nil {
		t.Fatal(err)
	}
	var legacy legacyJSONKeyring
	if err := json.Unmarshal(raw, &legacy); err != nil {
		t.Fatal(err)
	}
	var anchor *legacyJSONKey
	for _, key := range legacy.Keys {
		if key.KeyPEM == "" {
			anchor = key
		}
	}
	if anchor == nil {
		t.Fatal("legacy reader did not decode the trust-only key")
	}
	// A v1.1.1 reader silently drops trust_only and would try the key pairs.
	if _, err := tls.X509KeyPair(anchor.CertPEM, []byte(anchor.KeyPEM)); err == nil {
		t.Fatal("legacy reader unexpectedly accepted a certificate-only key")
	}
	// The stored digest is format 2; a v1.1.1 reader computes format 1.
	format1, err := kr.canonicalDigest("cluster", KeyringFormatVersion)
	if err != nil {
		t.Fatal(err)
	}
	format2, err := kr.CanonicalDigest("cluster")
	if err != nil {
		t.Fatal(err)
	}
	if format1 == format2 {
		t.Fatal("legacy and trust-only digests must differ")
	}
}

func TestManagerTrustOnlyViewAndRotation(t *testing.T) {
	kr, full := testStagedTrustOnlyKeyring(t, "cluster")
	provider := transport.NewDynamicTLSProvider(emptyLeaf(), nil, nil, true)
	manager, err := NewManager(ManagerConfig{
		PKIMode:        config.PKIModeSharedCA,
		NodeCommonName: "node",
		Organization:   "org",
		DNSNames:       []string{"localhost"},
		TLSProvider:    provider,
		ClusterID:      "cluster",
	})
	if err != nil {
		t.Fatal(err)
	}
	result, err := manager.InstallTLSKeyring(kr, InstallOptions{SkipCache: true})
	if err != nil {
		t.Fatalf("install trust-only keyring: %v", err)
	}
	if !result.Installed {
		t.Fatal("keyring was not installed")
	}
	view := provider.CurrentKeyringView()
	if view == nil {
		t.Fatal("no keyring view")
	}
	if view.PresentationKeyID != full.ID {
		t.Fatalf("presentation = %q, want full key %q", view.PresentationKeyID, full.ID)
	}
	if len(view.Leaves) != 1 || view.Leaves[0].KeyID != full.ID {
		t.Fatalf("leaves = %+v", view.Leaves)
	}
	for _, leaf := range view.Leaves {
		if leaf.KeyID == kr.Keys[0].ID {
			t.Fatal("trust-only anchor was added as a presentation leaf")
		}
	}
	expectedPool := x509.NewCertPool()
	if !expectedPool.AppendCertsFromPEM(kr.Keys[0].CertPEM) || !expectedPool.AppendCertsFromPEM(kr.Keys[1].CertPEM) {
		t.Fatal("build expected pool")
	}
	if !view.CAPool.Equal(expectedPool) {
		t.Fatal("CAPool does not contain exactly both trusted anchors")
	}

	activated := &TLSKeyring{Keys: []*TLSKey{full.CloneKey(), kr.Keys[0].CloneKey()}, ActiveKeyID: full.ID, Term: 2}
	if _, err := manager.InstallTLSKeyring(activated, InstallOptions{SkipCache: true}); err != nil {
		t.Fatalf("install ACTIVE_DUAL trust-only keyring: %v", err)
	}
	activeView := provider.CurrentKeyringView()
	if activeView.PresentationKeyID != full.ID || len(activeView.Leaves) != 1 || activeView.Leaves[0].KeyID != full.ID {
		t.Fatalf("active-dual view = %+v", activeView)
	}
}

func TestTrustOnlyRotationPhases(t *testing.T) {
	kr, full := testStagedTrustOnlyKeyring(t, "cluster")
	applier := &fakeApplier{leader: true, kr: kr.Clone()}
	rotator := NewPhasedRotator(RotatorConfig{
		PKIMode:        config.PKIModeSharedCA,
		CommonName:     "node",
		Organization:   "org",
		Validity:       time.Hour,
		RotationPeriod: time.Hour,
		CheckInterval:  time.Millisecond,
		Applier:        applier,
	})
	if _, err := rotator.RotateOnce(context.Background()); err != nil {
		t.Fatalf("activate trust-only staged keyring: %v", err)
	}
	activeDual := applier.kr
	if activeDual.Phase() != PhaseActiveDual || activeDual.ActiveKeyID != full.ID || activeDual.Term != 2 {
		t.Fatalf("active-dual = %+v", activeDual)
	}
	if activeDual.PresentationKey().ID != full.ID {
		t.Fatal("trust-only pending key was selected for presentation")
	}
	applier.minIndex = activeDual.AppliedIndex
	if _, err := rotator.RotateOnce(context.Background()); err != nil {
		t.Fatalf("prune trust-only anchor: %v", err)
	}
	settled := applier.kr
	if settled.Term != 3 || len(settled.Keys) != 1 || settled.Keys[0].ID != full.ID {
		t.Fatalf("settled = %+v", settled)
	}
	if settled.Phase() != PhaseStable {
		t.Fatalf("phase = %s", settled.Phase())
	}
}

type v111DigestKey struct {
	ID           string    `json:"id"`
	PKIMode      string    `json:"pki_mode"`
	CertPEM      []byte    `json:"cert_pem"`
	KeyPEM       string    `json:"key_pem"`
	CreatedTime  time.Time `json:"created_time"`
	NotAfter     time.Time `json:"not_after"`
	AppliedIndex uint64    `json:"applied_index"`
	IsCA         bool      `json:"is_ca"`
}

type v111DigestDocument struct {
	Format       int             `json:"format"`
	ClusterID    string          `json:"cluster_id"`
	Term         uint64          `json:"term"`
	AppliedIndex uint64          `json:"applied_index"`
	ActiveKeyID  string          `json:"active_key_id"`
	Keys         []v111DigestKey `json:"keys"`
}

func v111Digest(t *testing.T, kr *TLSKeyring, clusterID string) string {
	t.Helper()
	doc := v111DigestDocument{
		Format:       KeyringFormatVersion,
		ClusterID:    clusterID,
		Term:         kr.Term,
		AppliedIndex: kr.AppliedIndex,
		ActiveKeyID:  kr.ActiveKeyID,
	}
	for _, key := range kr.Keys {
		doc.Keys = append(doc.Keys, v111DigestKey{
			ID:           key.ID,
			PKIMode:      key.PKIMode,
			CertPEM:      key.CertPEM,
			KeyPEM:       key.KeyPEM,
			CreatedTime:  key.CreatedTime.UTC(),
			NotAfter:     key.NotAfter.UTC(),
			AppliedIndex: key.AppliedIndex,
			IsCA:         key.IsCA,
		})
	}
	raw, err := json.Marshal(doc)
	if err != nil {
		t.Fatal(err)
	}
	sum := sha256.Sum256(raw)
	return hex.EncodeToString(sum[:])
}

func TestOrdinaryDigestIsByteIdenticalToV111(t *testing.T) {
	now := time.Unix(1_700_000_000, 0).UTC()
	kr := &TLSKeyring{
		Keys: []*TLSKey{{
			ID: "k1", PKIMode: string(config.PKIModeSharedCA), CertPEM: []byte("cert"),
			KeyPEM: "sealed", CreatedTime: now, NotAfter: now.Add(time.Hour),
			AppliedIndex: 4, IsCA: true,
		}},
		ActiveKeyID: "k1", Term: 2, AppliedIndex: 5,
	}
	got, err := kr.CanonicalDigest("cluster")
	if err != nil {
		t.Fatal(err)
	}
	if want := v111Digest(t, kr, "cluster"); got != want {
		t.Fatalf("ordinary digest changed from v1.1.1: got %s want %s", got, want)
	}
	trust, _ := testStagedTrustOnlyKeyring(t, "cluster")
	trustDigest, err := trust.CanonicalDigest("cluster")
	if err != nil {
		t.Fatal(err)
	}
	if trustDigest == v111Digest(t, trust, "cluster") {
		t.Fatal("trust-only keyring digest must not match the v1.1.1 format")
	}
}
