package k8s

import (
	"bytes"
	"context"
	"crypto/tls"
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"testing"
	"time"

	corev1 "k8s.io/api/core/v1"
	apierrors "k8s.io/apimachinery/pkg/api/errors"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/runtime"
	"k8s.io/apimachinery/pkg/runtime/schema"
	"k8s.io/client-go/kubernetes/fake"
	k8stesting "k8s.io/client-go/testing"

	"github.com/disaster37/go-raft/config"
	"github.com/disaster37/go-raft/keyring"
	"github.com/disaster37/go-raft/pki"
	"github.com/disaster37/go-raft/storage"
)

func legacyCAPEM(t *testing.T) []byte {
	t.Helper()
	ca, err := pki.NewMintingCA("legacy-ca", "org", time.Hour)
	if err != nil {
		t.Fatal(err)
	}
	certPEM, _, err := ca.EncodePEM()
	if err != nil {
		t.Fatal(err)
	}
	return certPEM
}

func importProvider(t *testing.T, client *fake.Clientset, anchor []byte, sealer storage.Sealer) *SecretBootstrapProvider {
	t.Helper()
	return NewSecretBootstrapProvider(SecretBootstrapConfig{
		Clientset:                client,
		Namespace:                "ns",
		SecretName:               "managed",
		CABootstrap:              true,
		CACommonName:             "managed-ca",
		CAValidity:               time.Hour,
		CacheDir:                 t.TempDir(),
		PKIMode:                  config.PKIModeSharedCA,
		Organization:             "org",
		Sealer:                   sealer,
		AdditionalTrustAnchorPEM: anchor,
	})
}

func readyIdentity() pki.ClusterIdentity {
	return pki.ClusterIdentity{
		ClusterID:      "cluster-a",
		BootstrapToken: "token-a",
		BootstrapState: bootstrapStateReady,
		Generation:     3,
	}
}

func TestImportGeneratedBootstrapCertOnlyAnchor(t *testing.T) {
	client := fake.NewSimpleClientset()
	anchorPEM := legacyCAPEM(t)
	provider := importProvider(t, client, anchorPEM, nil)
	stale := filepath.Join(provider.cfg.CacheDir, secretKeyCAKey)
	if err := os.WriteFile(stale, []byte("stale"), 0o600); err != nil {
		t.Fatal(err)
	}
	ctx := context.Background()
	identity := readyIdentity()
	mat, err := provider.ImportGeneratedBootstrap(ctx, identity)
	if err != nil {
		t.Fatalf("ImportGeneratedBootstrap: %v", err)
	}
	if mat.ClusterID != identity.ClusterID || mat.Generation != identity.Generation || len(mat.CAKeyPEM) != 0 {
		t.Fatalf("material = %+v", mat)
	}
	secret, err := client.CoreV1().Secrets("ns").Get(ctx, "managed", metav1.GetOptions{})
	if err != nil {
		t.Fatal(err)
	}
	if string(secret.Data[secretKeyClusterID]) != identity.ClusterID ||
		string(secret.Data[secretKeyBootstrapTok]) != identity.BootstrapToken ||
		string(secret.Data[secretKeyBootstrapStat]) != bootstrapStateReady ||
		string(secret.Data[secretKeyGeneration]) != "3" {
		t.Fatalf("identity data = %+v", secret.Data)
	}
	if len(secret.Data[secretKeyCAKey]) != 0 {
		t.Fatalf("STAGED import exposed a raw ca.key: %q", secret.Data[secretKeyCAKey])
	}
	kr, _, err := provider.LoadKeyring(ctx)
	if err != nil {
		t.Fatal(err)
	}
	if kr.Term != 1 || len(kr.Keys) != 2 || kr.Phase() != keyring.PhaseStaged {
		t.Fatalf("imported keyring = %+v", kr)
	}
	active := kr.GetActive()
	if active == nil || !active.TrustOnly || active.KeyPEM != "" {
		t.Fatalf("active key = %+v", active)
	}
	if kr.PresentationKey() == nil || kr.PresentationKey().TrustOnly {
		t.Fatalf("presentation = %+v", kr.PresentationKey())
	}
	if !bytes.Equal(secret.Data[secretKeyCACert], active.CertPEM) {
		t.Fatal("ca.crt is not the cert-only legacy anchor")
	}
	bundle := secret.Data[secretKeyCABundle]
	anchor, err := keyring.NewTrustOnlyKeyFromCAPEM(anchorPEM)
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Contains(bundle, anchor.CertPEM) {
		t.Fatal("ca-bundle.crt is missing the legacy anchor")
	}
	if !bytes.Contains(bundle, kr.PresentationKey().CertPEM) {
		t.Fatal("ca-bundle.crt is missing the generated CA")
	}
	digest, err := kr.CanonicalDigest(identity.ClusterID)
	if err != nil {
		t.Fatal(err)
	}
	if string(secret.Data[secretKeyKeyringDigest]) != digest {
		t.Fatalf("digest metadata = %q want %q", secret.Data[secretKeyKeyringDigest], digest)
	}
	if _, err := os.Stat(stale); !os.IsNotExist(err) {
		t.Fatal("stale cached ca.key was not removed")
	}

	// Every existing Secret is refused, including one with the same identity.
	if _, err := provider.ImportGeneratedBootstrap(ctx, identity); err == nil {
		t.Fatal("expected refusal over an existing secret")
	}
}

func TestImportGeneratedBootstrapRejectsInvalidInput(t *testing.T) {
	client := fake.NewSimpleClientset()
	ctx := context.Background()
	anchor := legacyCAPEM(t)
	cases := []struct {
		name   string
		anchor []byte
		mode   config.PKIMode
		ident  pki.ClusterIdentity
	}{
		{"no cluster id", anchor, config.PKIModeSharedCA, pki.ClusterIdentity{BootstrapToken: "t", BootstrapState: bootstrapStateReady, Generation: 1}},
		{"no token", anchor, config.PKIModeSharedCA, pki.ClusterIdentity{ClusterID: "c", BootstrapState: bootstrapStateReady, Generation: 1}},
		{"not ready", anchor, config.PKIModeSharedCA, pki.ClusterIdentity{ClusterID: "c", BootstrapToken: "t", BootstrapState: "claimed", Generation: 1}},
		{"no generation", anchor, config.PKIModeSharedCA, pki.ClusterIdentity{ClusterID: "c", BootstrapToken: "t", BootstrapState: bootstrapStateReady}},
		{"self-signed", anchor, config.PKIModeSelfSigned, readyIdentity()},
		{"no anchor", nil, config.PKIModeSharedCA, readyIdentity()},
		{"bad anchor", []byte("bad"), config.PKIModeSharedCA, readyIdentity()},
	}
	for _, tc := range cases {
		provider := NewSecretBootstrapProvider(SecretBootstrapConfig{
			Clientset:                client,
			Namespace:                "ns",
			SecretName:               "managed-" + tc.name,
			PKIMode:                  tc.mode,
			CAValidity:               time.Hour,
			AdditionalTrustAnchorPEM: tc.anchor,
		})
		if _, err := provider.ImportGeneratedBootstrap(ctx, tc.ident); err == nil {
			t.Fatalf("%s: expected error", tc.name)
		}
	}
}

func TestImportGeneratedBootstrapCreateRace(t *testing.T) {
	client := fake.NewSimpleClientset()
	client.PrependReactor("create", "secrets", func(k8stesting.Action) (bool, runtime.Object, error) {
		return true, nil, apierrors.NewAlreadyExists(schema.GroupResource{Resource: "secrets"}, "managed")
	})
	provider := importProvider(t, client, legacyCAPEM(t), nil)
	if _, err := provider.ImportGeneratedBootstrap(context.Background(), readyIdentity()); err == nil {
		t.Fatal("expected AlreadyExists error")
	}
}

func TestImportGeneratedBootstrapSealsNewKey(t *testing.T) {
	client := fake.NewSimpleClientset()
	key := bytes.Repeat([]byte{7}, 32)
	keeper, err := storage.NewAESGCMKeeper("k1", map[string][]byte{"k1": key}, "test")
	if err != nil {
		t.Fatal(err)
	}
	wrong, err := storage.NewAESGCMKeeper("k1", map[string][]byte{"k1": bytes.Repeat([]byte{8}, 32)}, "test")
	if err != nil {
		t.Fatal(err)
	}
	provider := importProvider(t, client, legacyCAPEM(t), keeper)
	if _, err := provider.ImportGeneratedBootstrap(context.Background(), readyIdentity()); err != nil {
		t.Fatal(err)
	}
	secret, err := client.CoreV1().Secrets("ns").Get(context.Background(), "managed", metav1.GetOptions{})
	if err != nil {
		t.Fatal(err)
	}
	var kr keyring.TLSKeyring
	if err := json.Unmarshal(secret.Data[secretKeyKeyring], &kr); err != nil {
		t.Fatal(err)
	}
	var full *keyring.TLSKey
	for _, candidate := range kr.Keys {
		if !candidate.TrustOnly {
			full = candidate
		}
	}
	if full == nil || full.KeyPEM == "" {
		t.Fatal("generated key is not sealed in keyring.json")
	}
	if _, err := keeper.OpenString(full.KeyPEM); err != nil {
		t.Fatalf("correct KEK cannot open the generated key: %v", err)
	}
	if _, err := wrong.OpenString(full.KeyPEM); err == nil {
		t.Fatal("wrong KEK unexpectedly opened the generated key")
	}
}

func TestPublishTrustOnlyKeyringSkipsPrivateKeyPair(t *testing.T) {
	client := fake.NewSimpleClientset()
	provider := NewSecretBootstrapProvider(SecretBootstrapConfig{
		Clientset:    client,
		Namespace:    "ns",
		SecretName:   "managed",
		PKIMode:      config.PKIModeSharedCA,
		CAValidity:   time.Hour,
		CacheDir:     t.TempDir(),
		CACommonName: "managed-ca",
		Organization: "org",
	})
	anchor, err := keyring.NewTrustOnlyKeyFromCAPEM(legacyCAPEM(t))
	if err != nil {
		t.Fatal(err)
	}
	full, err := keyring.GenerateTLSKeyWithGoca(config.PKIModeSharedCA, "managed-ca", "org", nil, nil, time.Hour, nil, time.Now())
	if err != nil {
		t.Fatal(err)
	}
	full.AppliedIndex = 1
	kr := &keyring.TLSKeyring{Keys: []*keyring.TLSKey{anchor, full}, ActiveKeyID: anchor.ID, Term: 1, AppliedIndex: 1}
	if err := provider.PublishKeyring(context.Background(), kr, readyIdentity()); err != nil {
		t.Fatalf("PublishKeyring with trust-only anchor: %v", err)
	}
	secret, err := client.CoreV1().Secrets("ns").Get(context.Background(), "managed", metav1.GetOptions{})
	if err != nil {
		t.Fatal(err)
	}
	if len(secret.Data[secretKeyCAKey]) != 0 {
		t.Fatal("active trust-only key exposed a private key")
	}
	if !bytes.Contains(secret.Data[secretKeyCABundle], anchor.CertPEM) {
		t.Fatal("trust-only anchor missing from published bundle")
	}
}

func TestAdditionalTrustAnchorRejectedForLegacyRawSecret(t *testing.T) {
	client := fake.NewSimpleClientset()
	ca, err := pki.NewMintingCA("legacy", "org", time.Hour)
	if err != nil {
		t.Fatal(err)
	}
	certPEM, keyPEM, err := ca.EncodePEM()
	if err != nil {
		t.Fatal(err)
	}
	secret := &corev1.Secret{
		ObjectMeta: metav1.ObjectMeta{Name: "managed", Namespace: "ns"},
		Data: map[string][]byte{
			secretKeyCACert:    certPEM,
			secretKeyCAKey:     keyPEM,
			secretKeyClusterID: []byte("c"),
		},
	}
	if _, err := client.CoreV1().Secrets("ns").Create(context.Background(), secret, metav1.CreateOptions{}); err != nil {
		t.Fatal(err)
	}
	provider := importProvider(t, client, certPEM, nil)
	if _, err := provider.EnsureBootstrapMaterial(context.Background()); err == nil {
		t.Fatal("expected rejection of an anchor for a legacy raw secret")
	}
}

func TestTrustOnlyCertificateWithoutPairStillParses(t *testing.T) {
	client := fake.NewSimpleClientset()
	provider := importProvider(t, client, legacyCAPEM(t), nil)
	if _, err := provider.ImportGeneratedBootstrap(context.Background(), readyIdentity()); err != nil {
		t.Fatal(err)
	}
	kr, _, err := provider.LoadKeyring(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	for _, k := range kr.Keys {
		if k.TrustOnly {
			if _, err := k.ParseCert(); err != nil {
				t.Fatalf("parse trust-only certificate: %v", err)
			}
			if _, err := tls.X509KeyPair(k.CertPEM, []byte(k.KeyPEM)); err == nil {
				t.Fatal("trust-only key unexpectedly has a valid pair")
			}
		}
	}
}

func TestImportGeneratedBootstrapConfigurationAndIOErrors(t *testing.T) {
	ctx := context.Background()
	anchor := legacyCAPEM(t)
	base := SecretBootstrapConfig{Namespace: "ns", SecretName: "managed", PKIMode: config.PKIModeSharedCA, CAValidity: time.Hour}
	if _, err := NewSecretBootstrapProvider(base).ImportGeneratedBootstrap(ctx, readyIdentity()); err == nil {
		t.Fatal("expected missing clientset error")
	}
	noName := base
	noName.Clientset = fake.NewSimpleClientset()
	if _, err := NewSecretBootstrapProvider(noName).ImportGeneratedBootstrap(ctx, readyIdentity()); err == nil {
		t.Fatal("expected missing namespace/name error")
	}

	// Cache directory that cannot be created fails the import after creation.
	client := fake.NewSimpleClientset()
	broken := base
	broken.Clientset = client
	broken.CacheDir = filepath.Join(t.TempDir(), "file")
	if err := os.WriteFile(broken.CacheDir, []byte("x"), 0o600); err != nil {
		t.Fatal(err)
	}
	broken.AdditionalTrustAnchorPEM = anchor
	if _, err := NewSecretBootstrapProvider(broken).ImportGeneratedBootstrap(ctx, readyIdentity()); err == nil {
		t.Fatal("expected cache directory error")
	}

	// Non-AlreadyExists create failures are surfaced.
	client = fake.NewSimpleClientset()
	client.PrependReactor("create", "secrets", func(k8stesting.Action) (bool, runtime.Object, error) {
		return true, nil, apierrors.NewInternalError(errors.New("api down"))
	})
	provider := importProvider(t, client, anchor, nil)
	if _, err := provider.ImportGeneratedBootstrap(ctx, readyIdentity()); err == nil {
		t.Fatal("expected create error")
	}
}
