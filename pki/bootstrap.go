package pki

import (
	"context"
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"time"

	"github.com/disaster37/go-raft/internal/fileutil"
)

// ErrRecoverySourceNotFound indicates the durable recovery source (for
// example a Kubernetes Secret) does not exist. API and parse failures must not
// be conflated with this error.
var ErrRecoverySourceNotFound = errors.New("recovery source not found")

// BootstrapIntentFileName is the local file that records a node's bootstrap
// claim. It is written before the Secret is claimed so a fresh replacement PVC
// cannot bootstrap.
const BootstrapIntentFileName = "bootstrap-intent.json"

// BootstrapIntent is the local record authorizing exactly one initial
// bootstrap.
type BootstrapIntent struct {
	ClusterID      string    `json:"cluster_id"`
	BootstrapToken string    `json:"bootstrap_token"`
	CreatedAt      time.Time `json:"created_at"`
}

// NewBootstrapIntent generates a random cluster identity and claim token.
func NewBootstrapIntent(now time.Time) (*BootstrapIntent, error) {
	clusterID, err := randomToken(16)
	if err != nil {
		return nil, err
	}
	token, err := randomToken(32)
	if err != nil {
		return nil, err
	}
	return &BootstrapIntent{ClusterID: clusterID, BootstrapToken: token, CreatedAt: now.UTC()}, nil
}

// ReadBootstrapIntent loads the local intent. A missing file returns
// (nil, nil).
func ReadBootstrapIntent(dir string) (*BootstrapIntent, error) {
	if dir == "" {
		return nil, nil
	}
	//nolint:gosec // fixed file under the configured data dir
	raw, err := os.ReadFile(filepath.Join(dir, BootstrapIntentFileName)) // #nosec G304
	if err != nil {
		if os.IsNotExist(err) {
			return nil, nil
		}
		return nil, fmt.Errorf("read bootstrap intent: %w", err)
	}
	var intent BootstrapIntent
	if err := json.Unmarshal(raw, &intent); err != nil {
		return nil, fmt.Errorf("decode bootstrap intent: %w", err)
	}
	if intent.ClusterID == "" || intent.BootstrapToken == "" {
		return nil, fmt.Errorf("bootstrap intent is incomplete")
	}
	return &intent, nil
}

// WriteBootstrapIntent atomically persists an intent.
func WriteBootstrapIntent(dir string, intent *BootstrapIntent) error {
	if dir == "" {
		return fmt.Errorf("write bootstrap intent: empty dir")
	}
	if intent == nil || intent.ClusterID == "" || intent.BootstrapToken == "" {
		return fmt.Errorf("write bootstrap intent: incomplete intent")
	}
	raw, err := json.Marshal(intent)
	if err != nil {
		return fmt.Errorf("marshal bootstrap intent: %w", err)
	}
	if err := fileutil.AtomicWriteFile0600(filepath.Join(dir, BootstrapIntentFileName), raw); err != nil {
		return fmt.Errorf("write bootstrap intent: %w", err)
	}
	return nil
}

// RemoveBootstrapIntent deletes the intent after it has been consumed.
func RemoveBootstrapIntent(dir string) error {
	if dir == "" {
		return nil
	}
	if err := os.Remove(filepath.Join(dir, BootstrapIntentFileName)); err != nil && !os.IsNotExist(err) {
		return fmt.Errorf("remove bootstrap intent: %w", err)
	}
	return nil
}

// BootstrapClaimer is implemented by recovery providers that can atomically
// claim the initial bootstrap identity.
type BootstrapClaimer interface {
	ClaimBootstrap(ctx context.Context, intent *BootstrapIntent) (*BootstrapMaterial, error)
	MarkBootstrapReady(ctx context.Context, identity ClusterIdentity) error
}

func randomToken(n int) (string, error) {
	b := make([]byte, n)
	if _, err := rand.Read(b); err != nil {
		return "", fmt.Errorf("generate token: %w", err)
	}
	return hex.EncodeToString(b), nil
}

// ClusterIdentity is the durable identity of a Raft cluster. ClusterID is
// immutable for the lifetime of the cluster; BootstrapToken authorizes exactly
// one initial bootstrap; Generation fences stale recovery state.
type ClusterIdentity struct {
	ClusterID      string `json:"cluster_id"`
	BootstrapToken string `json:"bootstrap_token,omitempty"`
	BootstrapState string `json:"bootstrap_state,omitempty"`
	Generation     uint64 `json:"generation,omitempty"`
}

// BootstrapMaterial holds the initial pre-Raft TLS material plus the versioned
// recovery metadata published alongside it.
type BootstrapMaterial struct {
	CACertPEM   []byte
	CAKeyPEM    []byte
	LeafCertPEM []byte
	LeafKeyPEM  []byte

	// TrustBundlePEM contains every currently trusted certificate (old and
	// new during rotation, active only when settled).
	TrustBundlePEM []byte
	// KeyringJSON is the complete versioned TLS keyring with sealed private
	// keys. It is empty for a legacy version-zero Secret.
	KeyringJSON   []byte
	KeyringTerm   uint64
	KeyringIndex  uint64
	KeyringDigest string
	// SourceVersion is the version of the recovery source, used to select the
	// newest valid state. Zero means legacy.
	SourceVersion uint64

	ClusterID      string
	BootstrapToken string
	BootstrapState string
	Generation     uint64
}

// Identity returns the cluster identity carried by this material.
func (m *BootstrapMaterial) Identity() ClusterIdentity {
	if m == nil {
		return ClusterIdentity{}
	}
	return ClusterIdentity{
		ClusterID:      m.ClusterID,
		BootstrapToken: m.BootstrapToken,
		BootstrapState: m.BootstrapState,
		Generation:     m.Generation,
	}
}

// BootstrapProvider resolves the chicken-and-egg TLS bootstrap before Raft
// exists.
type BootstrapProvider interface {
	EnsureBootstrapMaterial(ctx context.Context) (*BootstrapMaterial, error)
}

// FileBootstrapProvider loads CA and leaf material from operator-managed PEM
// files.
type FileBootstrapProvider struct {
	caCertPath string
	certPath   string
	keyPath    string
}

// NewFileBootstrapProvider returns a provider backed by PEM files.
func NewFileBootstrapProvider(caCertPath, certPath, keyPath string) BootstrapProvider {
	return &FileBootstrapProvider{caCertPath: caCertPath, certPath: certPath, keyPath: keyPath}
}

// EnsureBootstrapMaterial reads the configured PEM files.
func (p *FileBootstrapProvider) EnsureBootstrapMaterial(_ context.Context) (*BootstrapMaterial, error) {
	if p.caCertPath == "" || p.certPath == "" || p.keyPath == "" {
		return nil, fmt.Errorf("file bootstrap: ca_cert, cert, and key must all be set")
	}
	caCert, err := os.ReadFile(p.caCertPath) // #nosec G304
	if err != nil {
		return nil, fmt.Errorf("file bootstrap: read CA cert: %w", err)
	}
	leafCert, err := os.ReadFile(p.certPath) // #nosec G304
	if err != nil {
		return nil, fmt.Errorf("file bootstrap: read leaf cert: %w", err)
	}
	leafKey, err := os.ReadFile(p.keyPath) // #nosec G304
	if err != nil {
		return nil, fmt.Errorf("file bootstrap: read leaf key: %w", err)
	}
	return &BootstrapMaterial{CACertPEM: caCert, LeafCertPEM: leafCert, LeafKeyPEM: leafKey}, nil
}

// LocalBootstrapProvider loads or generates a local CA under <dir>/tls. It is
// intended for single-node deployments.
type LocalBootstrapProvider struct {
	dir          string
	caCommonName string
	organization string
	caValidity   time.Duration
}

// NewLocalBootstrapProvider returns a provider that persists a local CA.
func NewLocalBootstrapProvider(dir, caCommonName, organization string, caValidity time.Duration) BootstrapProvider {
	return &LocalBootstrapProvider{dir: dir, caCommonName: caCommonName, organization: organization, caValidity: caValidity}
}

// EnsureBootstrapMaterial loads or creates <dir>/ca.crt and <dir>/ca.key.
func (p *LocalBootstrapProvider) EnsureBootstrapMaterial(_ context.Context) (*BootstrapMaterial, error) {
	if p.dir == "" {
		return nil, fmt.Errorf("local bootstrap: dir is required")
	}
	if err := fileutil.EnsureDir0700(p.dir); err != nil {
		return nil, err
	}
	certPath := filepath.Join(p.dir, "ca.crt")
	keyPath := filepath.Join(p.dir, "ca.key")
	//nolint:gosec // paths come from operator configuration
	if certPEM, err := os.ReadFile(certPath); err == nil { // #nosec G304
		//nolint:gosec // paths come from operator configuration
		if keyPEM, keyErr := os.ReadFile(keyPath); keyErr == nil { // #nosec G304
			return &BootstrapMaterial{CACertPEM: certPEM, CAKeyPEM: keyPEM}, nil
		}
	}
	ca, err := NewMintingCA(p.caCommonName, p.organization, p.caValidity)
	if err != nil {
		return nil, err
	}
	certPEM, keyPEM, err := ca.EncodePEM()
	if err != nil {
		return nil, err
	}
	if err := fileutil.WriteFile0600(certPath, certPEM); err != nil {
		return nil, err
	}
	if err := fileutil.WriteFile0600(keyPath, keyPEM); err != nil {
		return nil, err
	}
	return &BootstrapMaterial{CACertPEM: certPEM, CAKeyPEM: keyPEM}, nil
}
