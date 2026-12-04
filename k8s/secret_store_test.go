package k8s

import (
	"bytes"
	"context"
	"errors"
	"net"
	"os"
	"path/filepath"
	"testing"
	"time"

	appsv1 "k8s.io/api/apps/v1"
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

func testKeyring(t *testing.T, mode config.PKIMode, term, index uint64) *keyring.TLSKeyring {
	t.Helper()
	key, err := keyring.GenerateTLSKeyWithGoca(mode, "test", "org", []string{"localhost"}, []net.IP{net.ParseIP("127.0.0.1")}, time.Hour, nil, time.Now())
	if err != nil {
		t.Fatal(err)
	}
	key.AppliedIndex = index
	return &keyring.TLSKeyring{Keys: []*keyring.TLSKey{key}, ActiveKeyID: key.ID, Term: term, AppliedIndex: index}
}

func newStoreProvider(t *testing.T, client *fake.Clientset, mode config.PKIMode) *SecretBootstrapProvider {
	t.Helper()
	return NewSecretBootstrapProvider(SecretBootstrapConfig{
		Clientset:    client,
		Namespace:    "ns",
		SecretName:   "ca",
		CABootstrap:  true,
		CAValidity:   time.Hour,
		CacheDir:     t.TempDir(),
		PKIMode:      mode,
		Organization: "org",
	})
}

func TestPublishKeyringVersionsAndPreservesMetadata(t *testing.T) {
	client := fake.NewSimpleClientset()
	provider := newStoreProvider(t, client, config.PKIModeSelfSigned)
	ctx := context.Background()
	identity := pki.ClusterIdentity{ClusterID: "cluster-a", BootstrapToken: "token", BootstrapState: bootstrapStateReady, Generation: 4}
	kr2 := testKeyring(t, config.PKIModeSelfSigned, 2, 10)
	if err := provider.PublishKeyring(ctx, kr2, identity); err != nil {
		t.Fatalf("PublishKeyring: %v", err)
	}
	secret, err := client.CoreV1().Secrets("ns").Get(ctx, "ca", metav1.GetOptions{})
	if err != nil {
		t.Fatal(err)
	}
	if string(secret.Data[secretKeyClusterID]) != "cluster-a" || string(secret.Data[secretKeyGeneration]) != "4" {
		t.Fatalf("secret identity = %+v", secret.Data)
	}
	if len(secret.Data[secretKeyKeyring]) == 0 || len(secret.Data[secretKeyCABundle]) == 0 {
		t.Fatal("missing keyring or trust bundle")
	}
	loaded, loadedIdentity, err := provider.LoadKeyring(ctx)
	if err != nil || loaded == nil || loaded.Term != 2 || loadedIdentity.ClusterID != "cluster-a" {
		t.Fatalf("loaded = %+v identity=%+v err=%v", loaded, loadedIdentity, err)
	}

	// Older writes are rejected and do not change the Secret.
	kr1 := testKeyring(t, config.PKIModeSelfSigned, 1, 99)
	if err := provider.PublishKeyring(ctx, kr1, identity); err == nil {
		t.Fatal("expected non-regressing rejection")
	}
	if current, _, _ := provider.LoadKeyring(ctx); current.Term != 2 {
		t.Fatal("older write regressed the Secret")
	}

	// Unrelated keys and annotations survive.
	secret.Annotations = map[string]string{"keep": "me"}
	secret.Data["unrelated"] = []byte("value")
	if _, err := client.CoreV1().Secrets("ns").Update(ctx, secret, metav1.UpdateOptions{}); err != nil {
		t.Fatal(err)
	}
	kr3 := testKeyring(t, config.PKIModeSelfSigned, 3, 11)
	if err := provider.PublishKeyring(ctx, kr3, identity); err != nil {
		t.Fatal(err)
	}
	updated, _ := client.CoreV1().Secrets("ns").Get(ctx, "ca", metav1.GetOptions{})
	if updated.Annotations["keep"] != "me" || string(updated.Data["unrelated"]) != "value" {
		t.Fatal("unrelated Secret data was lost")
	}
	if string(updated.Data[secretKeyGeneration]) != "4" {
		t.Fatal("generation was not preserved")
	}
}

func TestPublishKeyringRetriesConflict(t *testing.T) {
	client := fake.NewSimpleClientset()
	provider := newStoreProvider(t, client, config.PKIModeSelfSigned)
	ctx := context.Background()
	identity := pki.ClusterIdentity{ClusterID: "cluster", Generation: 1}
	kr := testKeyring(t, config.PKIModeSelfSigned, 1, 1)
	if err := provider.PublishKeyring(ctx, kr, identity); err != nil {
		t.Fatal(err)
	}
	var updates int
	client.PrependReactor("update", "secrets", func(k8stesting.Action) (bool, runtime.Object, error) {
		updates++
		if updates == 1 {
			return true, nil, apierrors.NewConflict(schema.GroupResource{Resource: "secrets"}, "ca", errors.New("conflict"))
		}
		return false, nil, nil
	})
	kr2 := testKeyring(t, config.PKIModeSelfSigned, 2, 2)
	if err := provider.PublishKeyring(ctx, kr2, identity); err != nil {
		t.Fatalf("conflict retry failed: %v", err)
	}
	if updates != 2 {
		t.Fatalf("updates = %d", updates)
	}
}

func TestPublishKeyringRecreatesMissingSecret(t *testing.T) {
	client := fake.NewSimpleClientset()
	provider := newStoreProvider(t, client, config.PKIModeSelfSigned)
	ctx := context.Background()
	identity := pki.ClusterIdentity{ClusterID: "cluster", Generation: 2}
	kr := testKeyring(t, config.PKIModeSelfSigned, 5, 50)
	if err := provider.PublishKeyring(ctx, kr, identity); err != nil {
		t.Fatal(err)
	}
	if err := client.CoreV1().Secrets("ns").Delete(ctx, "ca", metav1.DeleteOptions{}); err != nil {
		t.Fatal(err)
	}
	kr2 := testKeyring(t, config.PKIModeSelfSigned, 6, 60)
	if err := provider.PublishKeyring(ctx, kr2, identity); err != nil {
		t.Fatalf("recreate: %v", err)
	}
	loaded, loadedIdentity, err := provider.LoadKeyring(ctx)
	if err != nil || loaded == nil || loaded.Term != 6 || loadedIdentity.ClusterID != "cluster" {
		t.Fatalf("loaded = %+v identity=%+v err=%v", loaded, loadedIdentity, err)
	}
}

// A v1.0-style synchronized Secret has ca.crt/ca.key and metadata but no
// keyring.json. The provider must read it, expose the bootstrap material, and
// upgrade the Secret in place without replacing the CA, generation, or
// unrelated data. This is not automatic v1.0 migration: the documented
// synchronized-Secret precondition still applies.
func TestLegacySynchronizedSecretStartup(t *testing.T) {
	ca, err := pki.NewMintingCA("raft-ca", "org", time.Hour)
	if err != nil {
		t.Fatal(err)
	}
	certPEM, keyPEM, err := ca.EncodePEM()
	if err != nil {
		t.Fatal(err)
	}
	secret := &corev1.Secret{
		ObjectMeta: metav1.ObjectMeta{
			Name:        "ca",
			Namespace:   "ns",
			Annotations: map[string]string{"keep": "me"},
		},
		Data: map[string][]byte{
			secretKeyCACert:        certPEM,
			secretKeyCAKey:         keyPEM,
			secretKeyClusterID:     []byte("legacy-cluster"),
			secretKeyBootstrapStat: []byte(bootstrapStateReady),
			secretKeyGeneration:    []byte("7"),
			"unrelated":            []byte("value"),
		},
	}
	client := fake.NewSimpleClientset(secret)
	provider := newStoreProvider(t, client, config.PKIModeSharedCA)
	ctx := context.Background()

	mat, err := provider.EnsureBootstrapMaterial(ctx)
	if err != nil {
		t.Fatalf("EnsureBootstrapMaterial: %v", err)
	}
	if !bytes.Equal(mat.CACertPEM, certPEM) || mat.ClusterID != "legacy-cluster" || mat.Generation != 7 {
		t.Fatalf("legacy material = %+v", mat)
	}
	kr, identity, err := provider.LoadKeyring(ctx)
	if err != nil {
		t.Fatalf("LoadKeyring: %v", err)
	}
	if kr != nil {
		t.Fatalf("legacy Secret unexpectedly exposed a keyring: %+v", kr)
	}
	if identity.ClusterID != "legacy-cluster" || identity.Generation != 7 {
		t.Fatalf("legacy identity = %+v", identity)
	}

	seeded, err := keyring.KeyringFromBootstrapCA(config.PKIModeSharedCA, mat, nil, time.Now())
	if err != nil {
		t.Fatal(err)
	}
	if err := provider.PublishKeyring(ctx, seeded, identity); err != nil {
		t.Fatalf("upgrade publication: %v", err)
	}
	updated, err := client.CoreV1().Secrets("ns").Get(ctx, "ca", metav1.GetOptions{})
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(updated.Data[secretKeyCACert], certPEM) {
		t.Fatal("legacy startup replaced the CA certificate")
	}
	if string(updated.Data[secretKeyClusterID]) != "legacy-cluster" || string(updated.Data[secretKeyGeneration]) != "7" {
		t.Fatalf("legacy identity changed: cluster=%q generation=%q", updated.Data[secretKeyClusterID], updated.Data[secretKeyGeneration])
	}
	if string(updated.Data["unrelated"]) != "value" || updated.Annotations["keep"] != "me" {
		t.Fatal("legacy startup lost unrelated Secret fields")
	}
	if len(updated.Data[secretKeyKeyring]) == 0 {
		t.Fatal("legacy startup did not persist the seeded keyring")
	}
	loaded, loadedIdentity, err := provider.LoadKeyring(ctx)
	if err != nil || loaded == nil || loaded.Term != 1 || loadedIdentity.ClusterID != "legacy-cluster" {
		t.Fatalf("upgraded load = %+v identity=%+v err=%v", loaded, loadedIdentity, err)
	}
}

func TestClaimBootstrapIsExclusive(t *testing.T) {
	client := fake.NewSimpleClientset()
	first := newStoreProvider(t, client, config.PKIModeSelfSigned)
	second := newStoreProvider(t, client, config.PKIModeSelfSigned)
	ctx := context.Background()
	intentA, _ := pki.NewBootstrapIntent(time.Now())
	matA, err := first.ClaimBootstrap(ctx, intentA)
	if err != nil {
		t.Fatalf("claim A: %v", err)
	}
	if matA.ClusterID != intentA.ClusterID || matA.BootstrapToken != intentA.BootstrapToken {
		t.Fatalf("material identity = %+v", matA)
	}
	intentB, _ := pki.NewBootstrapIntent(time.Now())
	if _, err := second.ClaimBootstrap(ctx, intentB); err == nil {
		t.Fatal("expected claim by a second identity to fail")
	}
	if err := first.MarkBootstrapReady(ctx, pki.ClusterIdentity{ClusterID: intentA.ClusterID}); err != nil {
		t.Fatal(err)
	}
	secret, _ := client.CoreV1().Secrets("ns").Get(ctx, "ca", metav1.GetOptions{})
	if string(secret.Data[secretKeyBootstrapStat]) != bootstrapStateReady {
		t.Fatalf("state = %q", secret.Data[secretKeyBootstrapStat])
	}
}

func TestDesiredPeerResolver(t *testing.T) {
	replicas := int32(3)
	client := fake.NewSimpleClientset(&appsv1.StatefulSet{
		ObjectMeta: metav1.ObjectMeta{Name: "sts", Namespace: "ns", Generation: 3},
		Spec:       appsv1.StatefulSetSpec{Replicas: &replicas},
	})
	resolver := NewDesiredPeerResolver(client, "ns", "sts", "headless", "cluster.local", 8081)
	peers, generation, err := resolver.ResolveDesiredPeers(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	if generation != 3 || len(peers) != 3 {
		t.Fatalf("peers = %+v generation=%d", peers, generation)
	}
	if peers[0].ID != "sts-0" || peers[2].Address != "sts-2.headless.ns.svc.cluster.local:8081" {
		t.Fatalf("peers = %+v", peers)
	}
	replicas = 1
	if _, err := client.AppsV1().StatefulSets("ns").Update(context.Background(), &appsv1.StatefulSet{
		ObjectMeta: metav1.ObjectMeta{Name: "sts", Namespace: "ns", Generation: 4},
		Spec:       appsv1.StatefulSetSpec{Replicas: &replicas},
	}, metav1.UpdateOptions{}); err != nil {
		t.Fatal(err)
	}
	peers, generation, err = resolver.ResolveDesiredPeers(context.Background())
	if err != nil || generation != 4 || len(peers) != 1 {
		t.Fatalf("peers = %+v generation=%d err=%v", peers, generation, err)
	}
}

func TestDesiredPeerResolverAPIFailureIsNotEmptySet(t *testing.T) {
	client := fake.NewSimpleClientset()
	resolver := NewDesiredPeerResolver(client, "ns", "missing", "headless", "", 8081)
	if peers, _, err := resolver.ResolveDesiredPeers(context.Background()); err == nil || peers != nil {
		t.Fatalf("peers = %+v err=%v", peers, err)
	}
}

func TestGenerationReadE(t *testing.T) {
	client := fake.NewSimpleClientset(&corev1.Secret{
		ObjectMeta: metav1.ObjectMeta{Name: "ca", Namespace: "ns"},
		Data:       map[string][]byte{"generation": []byte("bad")},
	})
	store := NewGenerationStore(client, "ns", "ca")
	if _, err := store.ReadClusterGenerationE(context.Background()); err == nil {
		t.Fatal("expected parse error")
	}
	if _, err := NewGenerationStore(fake.NewSimpleClientset(), "ns", "ca").ReadClusterGenerationE(context.Background()); !errors.Is(err, storage.ErrGenerationMissing) && !apierrors.IsNotFound(err) {
		t.Fatalf("missing generation error = %v", err)
	}
}

func TestPublishKeyringValidationErrors(t *testing.T) {
	client := fake.NewSimpleClientset()
	provider := newStoreProvider(t, client, config.PKIModeSelfSigned)
	ctx := context.Background()
	identity := pki.ClusterIdentity{ClusterID: "cluster", Generation: 1}
	if err := provider.PublishKeyring(ctx, nil, identity); err == nil {
		t.Fatal("expected nil keyring error")
	}
	if err := provider.PublishKeyring(ctx, &keyring.TLSKeyring{Keys: []*keyring.TLSKey{{ID: "k"}}, ActiveKeyID: "k", Term: 1}, identity); err == nil {
		t.Fatal("expected validation error")
	}
	mismatched := testKeyring(t, config.PKIModeSelfSigned, 1, 1)
	mismatched.Keys[0].KeyPEM = "not-a-private-key"
	if err := provider.PublishKeyring(ctx, mismatched, identity); err == nil {
		t.Fatal("expected certificate/key mismatch error")
	}
}

func TestPublishKeyringRejectsForeignClusterAndDivergence(t *testing.T) {
	client := fake.NewSimpleClientset()
	provider := newStoreProvider(t, client, config.PKIModeSelfSigned)
	ctx := context.Background()
	identity := pki.ClusterIdentity{ClusterID: "cluster-a", Generation: 1}
	kr := testKeyring(t, config.PKIModeSelfSigned, 2, 10)
	if err := provider.PublishKeyring(ctx, kr, identity); err != nil {
		t.Fatal(err)
	}
	if err := provider.PublishKeyring(ctx, testKeyring(t, config.PKIModeSelfSigned, 3, 11), pki.ClusterIdentity{ClusterID: "cluster-b", Generation: 2}); err == nil {
		t.Fatal("expected foreign-cluster rejection")
	}
	divergent := testKeyring(t, config.PKIModeSelfSigned, 2, 10)
	if err := provider.PublishKeyring(ctx, divergent, identity); err == nil {
		t.Fatal("expected equal-version divergence error")
	}
	if err := provider.PublishKeyring(ctx, kr.Clone(), identity); err != nil {
		t.Fatalf("same version/digest should be a no-op: %v", err)
	}
}

func TestPublishKeyringDecodeAndCacheErrors(t *testing.T) {
	client := fake.NewSimpleClientset()
	provider := newStoreProvider(t, client, config.PKIModeSelfSigned)
	ctx := context.Background()
	identity := pki.ClusterIdentity{ClusterID: "cluster", Generation: 1}
	if err := provider.PublishKeyring(ctx, testKeyring(t, config.PKIModeSelfSigned, 1, 1), identity); err != nil {
		t.Fatal(err)
	}
	secret, err := client.CoreV1().Secrets("ns").Get(ctx, "ca", metav1.GetOptions{})
	if err != nil {
		t.Fatal(err)
	}
	secret.Data[secretKeyKeyring] = []byte("{")
	if _, err := client.CoreV1().Secrets("ns").Update(ctx, secret, metav1.UpdateOptions{}); err != nil {
		t.Fatal(err)
	}
	if err := provider.PublishKeyring(ctx, testKeyring(t, config.PKIModeSelfSigned, 2, 2), identity); err == nil {
		t.Fatal("expected corrupt keyring.json error")
	}

	client = fake.NewSimpleClientset()
	cacheFile := filepath.Join(t.TempDir(), "cache-file")
	if err := os.WriteFile(cacheFile, []byte("x"), 0o600); err != nil {
		t.Fatal(err)
	}
	provider = NewSecretBootstrapProvider(SecretBootstrapConfig{
		Clientset:  client,
		Namespace:  "ns",
		SecretName: "ca",
		CacheDir:   cacheFile,
		PKIMode:    config.PKIModeSelfSigned,
	})
	if err := provider.PublishKeyring(ctx, testKeyring(t, config.PKIModeSelfSigned, 1, 1), identity); err == nil {
		t.Fatal("expected cache write error")
	}
}

func TestPublishKeyringGetAndCreateFailures(t *testing.T) {
	ctx := context.Background()
	identity := pki.ClusterIdentity{ClusterID: "cluster", Generation: 1}

	client := fake.NewSimpleClientset()
	client.PrependReactor("get", "secrets", func(k8stesting.Action) (bool, runtime.Object, error) {
		return true, nil, apierrors.NewForbidden(schema.GroupResource{Resource: "secrets"}, "ca", errors.New("denied"))
	})
	provider := newStoreProvider(t, client, config.PKIModeSelfSigned)
	if err := provider.PublishKeyring(ctx, testKeyring(t, config.PKIModeSelfSigned, 1, 1), identity); err == nil {
		t.Fatal("expected get error")
	}

	client = fake.NewSimpleClientset()
	creates := 0
	client.PrependReactor("create", "secrets", func(k8stesting.Action) (bool, runtime.Object, error) {
		creates++
		return true, nil, apierrors.NewAlreadyExists(schema.GroupResource{Resource: "secrets"}, "ca")
	})
	provider = newStoreProvider(t, client, config.PKIModeSelfSigned)
	if err := provider.PublishKeyring(ctx, testKeyring(t, config.PKIModeSelfSigned, 1, 1), identity); err == nil {
		t.Fatal("expected create conflict error")
	}
	if creates < 2 {
		t.Fatalf("expected conflict retries, creates=%d", creates)
	}
}
