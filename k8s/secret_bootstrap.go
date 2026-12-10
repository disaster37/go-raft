package k8s

import (
	"bytes"
	"context"
	"crypto/rand"
	"crypto/tls"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strconv"
	"time"

	corev1 "k8s.io/api/core/v1"
	apierrors "k8s.io/apimachinery/pkg/api/errors"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/runtime/schema"
	"k8s.io/client-go/kubernetes"
	"k8s.io/client-go/util/retry"

	"github.com/disaster37/go-raft/config"
	"github.com/disaster37/go-raft/internal/fileutil"
	"github.com/disaster37/go-raft/keyring"
	"github.com/disaster37/go-raft/observ"
	"github.com/disaster37/go-raft/pki"
	"github.com/disaster37/go-raft/storage"
)

//nolint:gosec // G101 false positive: these are Kubernetes Secret data-key names, not credentials.
const (
	secretKeyCACert        = "ca.crt"
	secretKeyCAKey         = "ca.key"
	secretKeyCABundle      = "ca-bundle.crt"
	secretKeyKeyring       = "keyring.json"
	secretKeyClusterID     = "cluster-id"
	secretKeyBootstrapTok  = "bootstrap-token"
	secretKeyBootstrapStat = "bootstrap-state"
	secretKeyKeyringTerm   = "keyring-term"
	secretKeyKeyringIndex  = "keyring-index"
	secretKeyKeyringDigest = "keyring-digest"
	secretKeyGeneration    = "generation"

	bootstrapStateClaimed = "claimed"
	bootstrapStateReady   = "ready"
)

var errEmptySecret = errors.New("bootstrap CA secret exists but ca.crt/ca.key are empty")

// SecretBootstrapConfig configures a SecretBootstrapProvider.
type SecretBootstrapConfig struct {
	Clientset    kubernetes.Interface
	Namespace    string
	SecretName   string
	CABootstrap  bool
	CACommonName string
	Organization string
	CAValidity   time.Duration
	PollTimeout  time.Duration
	PollInterval time.Duration
	CacheDir     string
	PKIMode      config.PKIMode
	Sealer       storage.Sealer
	Logger       observ.Logger
	// AdditionalTrustAnchorPEM is a legacy CA certificate trusted by
	// certificate only. It is consumed solely while generating a new initial
	// keyring; it never acts as a mutable out-of-band trust list.
	AdditionalTrustAnchorPEM []byte
}

// SecretBootstrapProvider implements pki.BootstrapProvider and keyring.Store
// using a Kubernetes Secret.
type SecretBootstrapProvider struct {
	cfg SecretBootstrapConfig
}

// NewSecretBootstrapProvider returns a Secret-backed bootstrap provider.
func NewSecretBootstrapProvider(cfg SecretBootstrapConfig) *SecretBootstrapProvider {
	if cfg.Logger == nil {
		cfg.Logger = observ.NewNoopLogger()
	}
	if cfg.PollTimeout <= 0 {
		cfg.PollTimeout = 120 * time.Second
	}
	if cfg.PollInterval <= 0 {
		cfg.PollInterval = 500 * time.Millisecond
	}
	if cfg.CACommonName == "" {
		cfg.CACommonName = "raft-ca"
	}
	if cfg.Organization == "" {
		cfg.Organization = "raft"
	}
	if cfg.PKIMode == "" {
		cfg.PKIMode = config.PKIModeSelfSigned
	}
	return &SecretBootstrapProvider{cfg: cfg}
}

// EnsureBootstrapMaterial returns the shared bootstrap material, creating it
// on the bootstrap node and polling on followers.
func (p *SecretBootstrapProvider) EnsureBootstrapMaterial(ctx context.Context) (*pki.BootstrapMaterial, error) {
	if p.cfg.Clientset == nil {
		return nil, fmt.Errorf("secret bootstrap: clientset is required")
	}
	if p.cfg.Namespace == "" || p.cfg.SecretName == "" {
		return nil, fmt.Errorf("secret bootstrap: namespace and secret name are required")
	}
	state, err := p.readState(ctx)
	if err == nil {
		return state.material, nil
	}
	if !apierrors.IsNotFound(err) && !errors.Is(err, errEmptySecret) {
		return nil, fmt.Errorf("secret bootstrap: read secret %s: %w", p.cfg.SecretName, err)
	}
	if p.cfg.CABootstrap {
		return p.createSecret(ctx, nil)
	}
	return p.pollSecret(ctx)
}

// ClaimBootstrap atomically claims the initial bootstrap identity. It never
// overwrites a Secret claimed with a different cluster identity.
func (p *SecretBootstrapProvider) ClaimBootstrap(ctx context.Context, intent *pki.BootstrapIntent) (*pki.BootstrapMaterial, error) {
	if intent == nil {
		return nil, fmt.Errorf("secret bootstrap: claim requires an intent")
	}
	if p.cfg.Clientset == nil {
		return nil, fmt.Errorf("secret bootstrap: clientset is required")
	}
	if p.cfg.Namespace == "" || p.cfg.SecretName == "" {
		return nil, fmt.Errorf("secret bootstrap: namespace and secret name are required")
	}
	state, err := p.readState(ctx)
	if err == nil {
		if state.identity.ClusterID != "" && state.identity.ClusterID != intent.ClusterID {
			return nil, fmt.Errorf("secret bootstrap: secret %s is claimed by cluster %q, not %q", p.cfg.SecretName, state.identity.ClusterID, intent.ClusterID)
		}
		if state.identity.BootstrapToken != "" && state.identity.BootstrapToken != intent.BootstrapToken {
			return nil, fmt.Errorf("secret bootstrap: bootstrap token does not match the claimed secret")
		}
		return state.material, nil
	}
	if !apierrors.IsNotFound(err) && !errors.Is(err, errEmptySecret) {
		return nil, fmt.Errorf("secret bootstrap: read secret %s: %w", p.cfg.SecretName, err)
	}
	return p.createSecret(ctx, intent)
}

// ImportGeneratedBootstrap creates the initial managed Secret from
// provider-generated material plus one cert-only legacy anchor. It refuses
// every existing Secret, including an empty one or an identity match, so a
// resumed migration can never mint a second CA.
func (p *SecretBootstrapProvider) ImportGeneratedBootstrap(ctx context.Context, identity pki.ClusterIdentity) (*pki.BootstrapMaterial, error) {
	if p.cfg.Clientset == nil {
		return nil, fmt.Errorf("secret bootstrap: clientset is required")
	}
	if p.cfg.Namespace == "" || p.cfg.SecretName == "" {
		return nil, fmt.Errorf("secret bootstrap: namespace and secret name are required")
	}
	if identity.ClusterID == "" {
		return nil, fmt.Errorf("secret bootstrap: import requires a cluster ID")
	}
	if identity.BootstrapToken == "" {
		return nil, fmt.Errorf("secret bootstrap: import requires a bootstrap token")
	}
	if identity.BootstrapState != bootstrapStateReady {
		return nil, fmt.Errorf("secret bootstrap: import requires bootstrap-state %q", bootstrapStateReady)
	}
	if identity.Generation == 0 {
		return nil, fmt.Errorf("secret bootstrap: import requires a non-zero generation")
	}
	if p.cfg.PKIMode != config.PKIModeSharedCA {
		return nil, fmt.Errorf("secret bootstrap: import requires pki_mode %q", config.PKIModeSharedCA)
	}
	if len(p.cfg.AdditionalTrustAnchorPEM) == 0 {
		return nil, fmt.Errorf("secret bootstrap: import requires a legacy trust anchor certificate")
	}
	if _, err := p.cfg.Clientset.CoreV1().Secrets(p.cfg.Namespace).Get(ctx, p.cfg.SecretName, metav1.GetOptions{}); err == nil {
		return nil, fmt.Errorf("secret bootstrap: refusing to import over existing secret %s", p.cfg.SecretName)
	} else if !apierrors.IsNotFound(err) {
		return nil, fmt.Errorf("secret bootstrap: read secret %s: %w", p.cfg.SecretName, err)
	}
	kr, err := p.generateInitialKeyring()
	if err != nil {
		return nil, err
	}
	digest, err := kr.CanonicalDigest(identity.ClusterID)
	if err != nil {
		return nil, err
	}
	secret := &corev1.Secret{
		ObjectMeta: metav1.ObjectMeta{Name: p.cfg.SecretName, Namespace: p.cfg.Namespace},
		Data:       map[string][]byte{},
	}
	if err := p.applyKeyringToSecret(secret, kr, identity, digest); err != nil {
		return nil, err
	}
	secret.Data[secretKeyBootstrapStat] = []byte(bootstrapStateReady)
	secret.Data[secretKeyBootstrapTok] = []byte(identity.BootstrapToken)
	if _, err := p.cfg.Clientset.CoreV1().Secrets(p.cfg.Namespace).Create(ctx, secret, metav1.CreateOptions{}); err != nil {
		if apierrors.IsAlreadyExists(err) {
			return nil, fmt.Errorf("secret bootstrap: refusing to import over existing secret %s", p.cfg.SecretName)
		}
		return nil, fmt.Errorf("secret bootstrap: create secret %s: %w", p.cfg.SecretName, err)
	}
	if err := p.cacheKeyring(kr, identity); err != nil {
		return nil, err
	}
	p.cfg.Logger.Info("secret bootstrap: imported generated recovery secret", map[string]any{"secret": p.cfg.SecretName})
	mat := materialFromKeyring(kr, identity)
	if active := kr.GetActive(); active != nil {
		keyPEM, unsealErr := p.unseal(active.KeyPEM)
		if unsealErr != nil {
			return nil, unsealErr
		}
		mat.CAKeyPEM = keyPEM
	}
	return mat, nil
}

// BeforeActivate publishes the staged recovery bundle while the STAGED state
// is active and before ACTIVE_DUAL is committed.
func (p *SecretBootstrapProvider) BeforeActivate(ctx context.Context, staged *keyring.TLSKeyring) error {
	return p.publishWithStoredIdentity(ctx, staged)
}

// AfterPrune publishes the settled recovery bundle after the old key is
// pruned.
func (p *SecretBootstrapProvider) AfterPrune(ctx context.Context, settled *keyring.TLSKeyring) error {
	return p.publishWithStoredIdentity(ctx, settled)
}

func (p *SecretBootstrapProvider) publishWithStoredIdentity(ctx context.Context, kr *keyring.TLSKeyring) error {
	_, identity, err := p.LoadKeyring(ctx)
	if err != nil {
		return err
	}
	return p.PublishKeyring(ctx, kr, identity)
}

// MarkBootstrapReady records that the initial bootstrap committed.
func (p *SecretBootstrapProvider) MarkBootstrapReady(ctx context.Context, identity pki.ClusterIdentity) error {
	return retry.RetryOnConflict(retry.DefaultRetry, func() error {
		secret, err := p.cfg.Clientset.CoreV1().Secrets(p.cfg.Namespace).Get(ctx, p.cfg.SecretName, metav1.GetOptions{})
		if err != nil {
			return err
		}
		if identity.ClusterID != "" && string(secret.Data[secretKeyClusterID]) != identity.ClusterID {
			return fmt.Errorf("secret bootstrap: cluster identity changed before mark-ready")
		}
		if secret.Data == nil {
			secret.Data = map[string][]byte{}
		}
		secret.Data[secretKeyBootstrapStat] = []byte(bootstrapStateReady)
		_, err = p.cfg.Clientset.CoreV1().Secrets(p.cfg.Namespace).Update(ctx, secret, metav1.UpdateOptions{})
		return err
	})
}

// LoadKeyring implements keyring.Store.
func (p *SecretBootstrapProvider) LoadKeyring(ctx context.Context) (*keyring.TLSKeyring, pki.ClusterIdentity, error) {
	state, err := p.readState(ctx)
	if err != nil {
		if apierrors.IsNotFound(err) {
			return nil, pki.ClusterIdentity{}, fmt.Errorf("%w: secret %s", pki.ErrRecoverySourceNotFound, p.cfg.SecretName)
		}
		return nil, pki.ClusterIdentity{}, err
	}
	return state.keyring, state.identity, nil
}

// PublishKeyring implements keyring.Store with conflict-safe, non-regressing
// publication.
func (p *SecretBootstrapProvider) PublishKeyring(ctx context.Context, kr *keyring.TLSKeyring, identity pki.ClusterIdentity) error {
	if kr == nil {
		return fmt.Errorf("secret bootstrap: publish nil keyring")
	}
	if err := kr.Validate(); err != nil {
		return fmt.Errorf("secret bootstrap: invalid keyring: %w", err)
	}
	if err := p.validateKeyring(kr); err != nil {
		return err
	}
	digest, err := kr.CanonicalDigest(identity.ClusterID)
	if err != nil {
		return err
	}
	secrets := p.cfg.Clientset.CoreV1().Secrets(p.cfg.Namespace)
	err = retry.RetryOnConflict(retry.DefaultRetry, func() error {
		secret, getErr := secrets.Get(ctx, p.cfg.SecretName, metav1.GetOptions{})
		if apierrors.IsNotFound(getErr) {
			createErr := p.createFromKeyring(ctx, kr, identity, digest)
			if apierrors.IsAlreadyExists(createErr) {
				return apierrors.NewConflict(schema.GroupResource{Resource: "secrets"}, p.cfg.SecretName, createErr)
			}
			return createErr
		}
		if getErr != nil {
			return getErr
		}
		currentID := string(secret.Data[secretKeyClusterID])
		if identity.ClusterID != "" && currentID != "" && currentID != identity.ClusterID {
			return fmt.Errorf("secret bootstrap: refusing to publish to cluster %q for identity %q", currentID, identity.ClusterID)
		}
		current, parseErr := decodeKeyring(secret)
		if parseErr != nil {
			return parseErr
		}
		if current != nil {
			switch kr.CompareVersion(current) {
			case -1:
				return fmt.Errorf("secret bootstrap: refusing to regress keyring from term=%d index=%d to term=%d index=%d", current.Term, current.AppliedIndex, kr.Term, kr.AppliedIndex)
			case 0:
				currentDigest, digErr := current.CanonicalDigest(clusterIDFor(secret, identity))
				if digErr != nil {
					return digErr
				}
				if currentDigest != digest {
					return fmt.Errorf("secret bootstrap: keyring divergence at term=%d index=%d", kr.Term, kr.AppliedIndex)
				}
				return nil
			}
		}
		if err := p.applyKeyringToSecret(secret, kr, identity, digest); err != nil {
			return err
		}
		_, err := secrets.Update(ctx, secret, metav1.UpdateOptions{})
		return err
	})
	if err != nil {
		return err
	}
	if err := p.cacheKeyring(kr, identity); err != nil {
		return err
	}
	return nil
}

func (p *SecretBootstrapProvider) createSecret(ctx context.Context, intent *pki.BootstrapIntent) (*pki.BootstrapMaterial, error) {
	clusterID := ""
	bootstrapToken := ""
	if intent != nil {
		clusterID = intent.ClusterID
		bootstrapToken = intent.BootstrapToken
	}
	if clusterID == "" || bootstrapToken == "" {
		generated, err := pki.NewBootstrapIntent(time.Now())
		if err != nil {
			return nil, err
		}
		if clusterID == "" {
			clusterID = generated.ClusterID
		}
		if bootstrapToken == "" {
			bootstrapToken = generated.BootstrapToken
		}
	}
	identity := pki.ClusterIdentity{
		ClusterID:      clusterID,
		BootstrapToken: bootstrapToken,
		BootstrapState: bootstrapStateClaimed,
	}
	kr, err := p.generateInitialKeyring()
	if err != nil {
		return nil, err
	}
	digest, err := kr.CanonicalDigest(clusterID)
	if err != nil {
		return nil, err
	}
	secret := &corev1.Secret{
		ObjectMeta: metav1.ObjectMeta{Name: p.cfg.SecretName, Namespace: p.cfg.Namespace},
		Data:       map[string][]byte{},
	}
	if err := p.applyKeyringToSecret(secret, kr, identity, digest); err != nil {
		return nil, err
	}
	secret.Data[secretKeyBootstrapStat] = []byte(bootstrapStateClaimed)
	secret.Data[secretKeyBootstrapTok] = []byte(bootstrapToken)
	if _, err := p.cfg.Clientset.CoreV1().Secrets(p.cfg.Namespace).Create(ctx, secret, metav1.CreateOptions{}); err != nil {
		if !apierrors.IsAlreadyExists(err) {
			return nil, fmt.Errorf("secret bootstrap: create secret %s: %w", p.cfg.SecretName, err)
		}
		state, readErr := p.readState(ctx)
		if readErr != nil {
			if !errors.Is(readErr, errEmptySecret) {
				return nil, fmt.Errorf("secret bootstrap: read existing secret %s: %w", p.cfg.SecretName, readErr)
			}
			if err := p.replaceEmptySecret(ctx, secret); err != nil {
				return nil, err
			}
			refreshed, refreshErr := p.readState(ctx)
			if refreshErr != nil {
				return nil, refreshErr
			}
			return refreshed.material, nil
		}
		if state.identity.ClusterID != "" && state.identity.ClusterID != clusterID {
			return nil, fmt.Errorf("secret bootstrap: secret %s was claimed by another cluster", p.cfg.SecretName)
		}
		return state.material, nil
	}
	p.cfg.Logger.Info("secret bootstrap: created recovery secret", map[string]any{"secret": p.cfg.SecretName})
	if err := p.cacheKeyring(kr, identity); err != nil {
		return nil, err
	}
	mat := materialFromKeyring(kr, identity)
	if active := kr.GetActive(); active != nil {
		keyPEM, unsealErr := p.unseal(active.KeyPEM)
		if unsealErr != nil {
			return nil, unsealErr
		}
		mat.CAKeyPEM = keyPEM
	}
	return mat, nil
}

func (p *SecretBootstrapProvider) replaceEmptySecret(ctx context.Context, desired *corev1.Secret) error {
	return retry.RetryOnConflict(retry.DefaultRetry, func() error {
		current, err := p.cfg.Clientset.CoreV1().Secrets(p.cfg.Namespace).Get(ctx, p.cfg.SecretName, metav1.GetOptions{})
		if err != nil {
			return err
		}
		current.Data = desired.Data
		_, err = p.cfg.Clientset.CoreV1().Secrets(p.cfg.Namespace).Update(ctx, current, metav1.UpdateOptions{})
		return err
	})
}

func (p *SecretBootstrapProvider) createFromKeyring(ctx context.Context, kr *keyring.TLSKeyring, identity pki.ClusterIdentity, digest string) error {
	secret := &corev1.Secret{
		ObjectMeta: metav1.ObjectMeta{Name: p.cfg.SecretName, Namespace: p.cfg.Namespace},
		Data:       map[string][]byte{},
	}
	if err := p.applyKeyringToSecret(secret, kr, identity, digest); err != nil {
		return err
	}
	_, err := p.cfg.Clientset.CoreV1().Secrets(p.cfg.Namespace).Create(ctx, secret, metav1.CreateOptions{})
	return err
}

func (p *SecretBootstrapProvider) applyKeyringToSecret(secret *corev1.Secret, kr *keyring.TLSKeyring, identity pki.ClusterIdentity, digest string) error {
	active := kr.GetActive()
	if active == nil {
		return fmt.Errorf("secret bootstrap: keyring has no active key")
	}
	keyPEM, err := p.unseal(active.KeyPEM)
	if err != nil {
		return err
	}
	if secret.Data == nil {
		secret.Data = map[string][]byte{}
	}
	secret.Data[secretKeyCACert] = append([]byte(nil), active.CertPEM...)
	secret.Data[secretKeyCAKey] = keyPEM
	secret.Data[secretKeyCABundle] = trustBundle(kr)
	rawKeyring, err := json.Marshal(kr)
	if err != nil {
		return fmt.Errorf("secret bootstrap: marshal keyring: %w", err)
	}
	secret.Data[secretKeyKeyring] = rawKeyring
	secret.Data[secretKeyKeyringTerm] = []byte(strconv.FormatUint(kr.Term, 10))
	secret.Data[secretKeyKeyringIndex] = []byte(strconv.FormatUint(kr.AppliedIndex, 10))
	secret.Data[secretKeyKeyringDigest] = []byte(digest)
	if identity.ClusterID != "" {
		secret.Data[secretKeyClusterID] = []byte(identity.ClusterID)
	}
	if identity.BootstrapToken != "" {
		secret.Data[secretKeyBootstrapTok] = []byte(identity.BootstrapToken)
	}
	if identity.BootstrapState != "" {
		secret.Data[secretKeyBootstrapStat] = []byte(identity.BootstrapState)
	}
	if _, ok := secret.Data[secretKeyGeneration]; !ok {
		generation := identity.Generation
		secret.Data[secretKeyGeneration] = []byte(strconv.FormatUint(generation, 10))
	}
	return nil
}

func (p *SecretBootstrapProvider) generateInitialKeyring() (*keyring.TLSKeyring, error) {
	now := time.Now()
	if p.cfg.PKIMode == config.PKIModeSharedCA {
		ca, err := pki.NewMintingCA(p.cfg.CACommonName, p.cfg.Organization, p.cfg.CAValidity)
		if err != nil {
			return nil, err
		}
		certPEM, keyPEM, err := ca.EncodePEM()
		if err != nil {
			return nil, err
		}
		kr, err := keyring.KeyringFromBootstrapCA(config.PKIModeSharedCA, &pki.BootstrapMaterial{CACertPEM: certPEM, CAKeyPEM: keyPEM}, p.cfg.Sealer, now)
		if err != nil {
			return nil, err
		}
		if len(p.cfg.AdditionalTrustAnchorPEM) == 0 {
			return kr, nil
		}
		anchor, err := keyring.NewTrustOnlyKeyFromCAPEM(p.cfg.AdditionalTrustAnchorPEM)
		if err != nil {
			return nil, fmt.Errorf("secret bootstrap: parse additional trust anchor: %w", err)
		}
		anchorCert, err := anchor.ParseCert()
		if err != nil {
			return nil, fmt.Errorf("secret bootstrap: parse additional trust anchor: %w", err)
		}
		newCACert, err := kr.Keys[0].ParseCert()
		if err != nil {
			return nil, fmt.Errorf("secret bootstrap: parse generated CA: %w", err)
		}
		if bytes.Equal(anchorCert.Raw, newCACert.Raw) {
			return nil, fmt.Errorf("secret bootstrap: additional trust anchor is identical to the generated CA")
		}
		return &keyring.TLSKeyring{
			Keys:        []*keyring.TLSKey{anchor, kr.Keys[0]},
			ActiveKeyID: anchor.ID,
			Term:        1,
		}, nil
	}
	if len(p.cfg.AdditionalTrustAnchorPEM) > 0 {
		return nil, fmt.Errorf("secret bootstrap: additional trust anchor requires pki_mode %q", config.PKIModeSharedCA)
	}
	suffix, err := randomHex(8)
	if err != nil {
		return nil, err
	}
	key, err := keyring.GenerateTLSKeyWithGoca(config.PKIModeSelfSigned, fmt.Sprintf("raft-%s", suffix), p.cfg.Organization, nil, nil, p.cfg.CAValidity, p.cfg.Sealer, now)
	if err != nil {
		return nil, err
	}
	return &keyring.TLSKeyring{Keys: []*keyring.TLSKey{key}, ActiveKeyID: key.ID, Term: 1}, nil
}

func (p *SecretBootstrapProvider) pollSecret(ctx context.Context) (*pki.BootstrapMaterial, error) {
	deadline := time.Now().Add(p.cfg.PollTimeout)
	for {
		state, err := p.readState(ctx)
		if err == nil {
			return state.material, nil
		}
		if !apierrors.IsNotFound(err) && !errors.Is(err, errEmptySecret) {
			return nil, fmt.Errorf("secret bootstrap: read secret %s: %w", p.cfg.SecretName, err)
		}
		if time.Now().After(deadline) {
			return nil, fmt.Errorf("secret bootstrap: secret %s did not appear within %s: %w", p.cfg.SecretName, p.cfg.PollTimeout, err)
		}
		select {
		case <-ctx.Done():
			return nil, fmt.Errorf("secret bootstrap: %w", ctx.Err())
		case <-time.After(p.cfg.PollInterval):
		}
	}
}

type secretState struct {
	material *pki.BootstrapMaterial
	keyring  *keyring.TLSKeyring
	identity pki.ClusterIdentity
}

func (p *SecretBootstrapProvider) readState(ctx context.Context) (*secretState, error) {
	secret, err := p.cfg.Clientset.CoreV1().Secrets(p.cfg.Namespace).Get(ctx, p.cfg.SecretName, metav1.GetOptions{})
	if err != nil {
		return nil, err
	}
	identity := pki.ClusterIdentity{
		ClusterID:      string(secret.Data[secretKeyClusterID]),
		BootstrapToken: string(secret.Data[secretKeyBootstrapTok]),
		BootstrapState: string(secret.Data[secretKeyBootstrapStat]),
	}
	if raw, ok := secret.Data[secretKeyGeneration]; ok {
		if gen, parseErr := strconv.ParseUint(string(raw), 10, 64); parseErr == nil {
			identity.Generation = gen
		}
	}
	kr, err := decodeKeyring(secret)
	if err != nil {
		return nil, err
	}
	if kr != nil {
		if err := p.cacheKeyring(kr, identity); err != nil {
			return nil, err
		}
		mat := materialFromKeyring(kr, identity)
		if active := kr.GetActive(); active != nil {
			keyPEM, unsealErr := p.unseal(active.KeyPEM)
			if unsealErr != nil {
				return nil, unsealErr
			}
			mat.CAKeyPEM = keyPEM
		}
		return &secretState{material: mat, keyring: kr, identity: identity}, nil
	}
	certPEM, okCert := secret.Data[secretKeyCACert]
	keyPEM, okKey := secret.Data[secretKeyCAKey]
	if len(p.cfg.AdditionalTrustAnchorPEM) > 0 {
		return nil, fmt.Errorf("secret bootstrap: additional trust anchor is only valid for a generated managed keyring, not a legacy raw import")
	}
	if !okCert || !okKey || len(certPEM) == 0 || len(keyPEM) == 0 {
		return nil, errEmptySecret
	}
	mat := &pki.BootstrapMaterial{
		CACertPEM:   certPEM,
		CAKeyPEM:    keyPEM,
		ClusterID:   identity.ClusterID,
		Generation:  identity.Generation,
		KeyringJSON: nil,
	}
	if err := p.cache(mat); err != nil {
		return nil, err
	}
	return &secretState{material: mat, identity: identity}, nil
}

func decodeKeyring(secret *corev1.Secret) (*keyring.TLSKeyring, error) {
	raw, ok := secret.Data[secretKeyKeyring]
	if !ok || len(raw) == 0 {
		return nil, nil
	}
	var kr keyring.TLSKeyring
	if err := json.Unmarshal(raw, &kr); err != nil {
		return nil, fmt.Errorf("secret bootstrap: decode keyring.json: %w", err)
	}
	if err := kr.Validate(); err != nil {
		return nil, fmt.Errorf("secret bootstrap: invalid keyring.json: %w", err)
	}
	clusterID := string(secret.Data[secretKeyClusterID])
	digest, err := kr.CanonicalDigest(clusterID)
	if err != nil {
		return nil, err
	}
	if expected := string(secret.Data[secretKeyKeyringDigest]); expected != "" && expected != digest {
		return nil, fmt.Errorf("secret bootstrap: keyring digest does not match metadata")
	}
	return &kr, nil
}

func materialFromKeyring(kr *keyring.TLSKeyring, identity pki.ClusterIdentity) *pki.BootstrapMaterial {
	active := kr.GetActive()
	mat := &pki.BootstrapMaterial{
		ClusterID:      identity.ClusterID,
		BootstrapToken: identity.BootstrapToken,
		BootstrapState: identity.BootstrapState,
		Generation:     identity.Generation,
		TrustBundlePEM: trustBundle(kr),
	}
	if active != nil {
		mat.CACertPEM = append([]byte(nil), active.CertPEM...)
		if raw, err := json.Marshal(kr); err == nil {
			mat.KeyringJSON = raw
		}
		mat.KeyringTerm = kr.Term
		mat.KeyringIndex = kr.AppliedIndex
		if digest, err := kr.CanonicalDigest(identity.ClusterID); err == nil {
			mat.KeyringDigest = digest
		}
		mat.SourceVersion = sourceVersion(kr)
	}
	return mat
}

func sourceVersion(kr *keyring.TLSKeyring) uint64 {
	return kr.Term
}

func clusterIDFor(secret *corev1.Secret, fallback pki.ClusterIdentity) string {
	if id := string(secret.Data[secretKeyClusterID]); id != "" {
		return id
	}
	return fallback.ClusterID
}

func trustBundle(kr *keyring.TLSKeyring) []byte {
	var out []byte
	for _, key := range kr.Keys {
		if key == nil {
			continue
		}
		out = append(out, key.CertPEM...)
		if len(out) > 0 && out[len(out)-1] != '\n' {
			out = append(out, '\n')
		}
	}
	return out
}

func (p *SecretBootstrapProvider) validateKeyring(kr *keyring.TLSKeyring) error {
	for _, key := range kr.Keys {
		if key == nil {
			continue
		}
		if key.TrustOnly {
			// Trust-only anchors are certificate-only by definition; their
			// certificate validity is enforced by keyring.Validate.
			continue
		}
		keyPEM, err := p.unseal(key.KeyPEM)
		if err != nil {
			return fmt.Errorf("secret bootstrap: unseal key %q: %w", key.ID, err)
		}
		if _, err := tls.X509KeyPair(key.CertPEM, keyPEM); err != nil {
			return fmt.Errorf("secret bootstrap: key %q certificate/private key mismatch: %w", key.ID, err)
		}
	}
	return nil
}

func (p *SecretBootstrapProvider) unseal(stored string) ([]byte, error) {
	if stored == "" {
		return nil, nil
	}
	if p.cfg.Sealer == nil {
		return []byte(stored), nil
	}
	plain, err := p.cfg.Sealer.OpenString(stored)
	if err != nil {
		return nil, fmt.Errorf("secret bootstrap: unseal key: %w", err)
	}
	return []byte(plain), nil
}

func (p *SecretBootstrapProvider) cache(mat *pki.BootstrapMaterial) error {
	if p.cfg.CacheDir == "" {
		return nil
	}
	if err := fileutil.EnsureDir0700(p.cfg.CacheDir); err != nil {
		return err
	}
	if err := fileutil.WriteFile0600(filepath.Join(p.cfg.CacheDir, secretKeyCACert), mat.CACertPEM); err != nil {
		return err
	}
	return writeCachedCAKey(p.cfg.CacheDir, mat.CAKeyPEM)
}

func (p *SecretBootstrapProvider) cacheKeyring(kr *keyring.TLSKeyring, identity pki.ClusterIdentity) error {
	if p.cfg.CacheDir == "" {
		return nil
	}
	if err := fileutil.EnsureDir0700(p.cfg.CacheDir); err != nil {
		return err
	}
	if err := keyring.SaveCache(filepath.Join(p.cfg.CacheDir, keyring.CacheFileName), identity.ClusterID, identity.Generation, kr); err != nil {
		return err
	}
	active := kr.GetActive()
	if active == nil {
		return nil
	}
	keyPEM, err := p.unseal(active.KeyPEM)
	if err != nil {
		return err
	}
	if err := fileutil.WriteFile0600(filepath.Join(p.cfg.CacheDir, secretKeyCACert), active.CertPEM); err != nil {
		return err
	}
	return writeCachedCAKey(p.cfg.CacheDir, keyPEM)
}

// writeCachedCAKey removes a stale cached ca.key when the active key has no
// private key (a trust-only anchor). Leaving an old file behind would expose a
// CA key that no longer corresponds to the selected keyring.
func writeCachedCAKey(dir string, keyPEM []byte) error {
	path := filepath.Join(dir, secretKeyCAKey)
	if len(keyPEM) == 0 {
		if err := os.Remove(path); err != nil && !os.IsNotExist(err) {
			return fmt.Errorf("remove stale cached ca key: %w", err)
		}
		return nil
	}
	if err := fileutil.WriteFile0600(path, keyPEM); err != nil {
		return err
	}
	return nil
}

func randomHex(n int) (string, error) {
	buf := make([]byte, n)
	if _, err := rand.Read(buf); err != nil {
		return "", fmt.Errorf("secret bootstrap: random identity: %w", err)
	}
	return hex.EncodeToString(buf), nil
}

// ReadCachedMaterial loads cached CA material from dir, if present.
func ReadCachedMaterial(dir string) (*pki.BootstrapMaterial, error) {
	//nolint:gosec // fixed cache file under the configured cache dir
	certPEM, err := os.ReadFile(filepath.Join(dir, secretKeyCACert)) // #nosec G304
	if err != nil {
		return nil, err
	}
	//nolint:gosec // fixed cache file under the configured cache dir
	keyPEM, err := os.ReadFile(filepath.Join(dir, secretKeyCAKey)) // #nosec G304
	if err != nil {
		return nil, err
	}
	return &pki.BootstrapMaterial{CACertPEM: certPEM, CAKeyPEM: keyPEM}, nil
}
