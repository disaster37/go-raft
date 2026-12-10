package keyring

import (
	"crypto/tls"
	"crypto/x509"
	"encoding/pem"
	"fmt"
	"net"
	"os"
	"path/filepath"
	"sync"
	"time"

	"github.com/disaster37/go-raft/config"
	"github.com/disaster37/go-raft/internal/fileutil"
	"github.com/disaster37/go-raft/observ"
	"github.com/disaster37/go-raft/pki"
	"github.com/disaster37/go-raft/storage"
	"github.com/disaster37/go-raft/transport"
)

var (
	newMintingCAFromPEM = pki.NewMintingCAFromPEM
	loadOrIssueLeaf     = pki.LoadOrIssueLeaf
	x509KeyPair         = tls.X509KeyPair
)

// ManagerConfig configures a keyring Manager.
type ManagerConfig struct {
	Dir              string
	CachePath        string
	ClusterID        string
	Generation       uint64
	PKIMode          config.PKIMode
	NodeCommonName   string
	Organization     string
	DNSNames         []string
	IPAddrs          []net.IP
	LeafValidity     time.Duration
	SafetyMargin     time.Duration
	Sealer           storage.Sealer
	TLSProvider      *transport.DynamicTLSProvider
	BootstrapCACert  *x509.Certificate
	DisconnectOnSwap func()
	Logger           observ.Logger
	Metrics          observ.MetricsCollector
	// ManualCerts disables derived-leaf cache writes; the manual-certificate
	// FileWatcher owns node.crt/node.key in that mode.
	ManualCerts bool
	// Notification runs after a keyring has been durably installed. It is
	// invoked asynchronously and receives the actual installed state.
	Notification func(*TLSKeyring)
}

// InstallOptions tunes one keyring installation.
type InstallOptions struct {
	// Source is a short diagnostic label (cache, secret, fsm, legacy).
	Source string
	// SkipCache disables durable cache publication (used by tests).
	SkipCache bool
}

// InstallResult reports the outcome of InstallTLSKeyring.
type InstallResult struct {
	Installed bool
	Keyring   *TLSKeyring
	Digest    string
}

// Manager bridges the replicated FSM keyring and the transport's
// DynamicTLSProvider.
type Manager struct {
	cfg ManagerConfig

	applyMu sync.Mutex
	mu      sync.RWMutex
	current *TLSKeyring
	digest  string
	err     string
	dropped bool
}

// NewManager returns a keyring manager.
func NewManager(cfg ManagerConfig) (*Manager, error) {
	if cfg.TLSProvider == nil {
		return nil, fmt.Errorf("keyring manager: TLS provider is required")
	}
	if cfg.PKIMode == "" {
		cfg.PKIMode = config.PKIModeSelfSigned
	}
	if cfg.LeafValidity <= 0 {
		cfg.LeafValidity = 365 * 24 * time.Hour
	}
	if cfg.SafetyMargin <= 0 {
		cfg.SafetyMargin = pki.DefaultSafetyMargin
	}
	if cfg.CachePath == "" && cfg.Dir != "" {
		cfg.CachePath = CachePath(cfg.Dir)
	}
	if cfg.Logger == nil {
		cfg.Logger = observ.NewNoopLogger()
	}
	if cfg.Metrics == nil {
		cfg.Metrics = observ.NewNoopMetrics()
	}
	return &Manager{cfg: cfg}, nil
}

func (m *Manager) applyKeyring(kr *TLSKeyring) error {
	_, err := m.InstallTLSKeyring(kr, InstallOptions{Source: "legacy"})
	return err
}

// SetTLSKeyring installs a replicated keyring. It is the compatibility
// wrapper around InstallTLSKeyring.
func (m *Manager) SetTLSKeyring(kr *TLSKeyring) error {
	_, err := m.InstallTLSKeyring(kr, InstallOptions{Source: "legacy"})
	return err
}

// InstallTLSKeyring durably installs kr and updates the TLS provider. A stale
// version is ignored; equal version with a different digest is divergence. A
// persistence or preparation failure leaves the previous provider state
// untouched and records an installation error.
func (m *Manager) InstallTLSKeyring(kr *TLSKeyring, opts InstallOptions) (InstallResult, error) {
	if kr == nil {
		return InstallResult{}, fmt.Errorf("install keyring: nil keyring")
	}
	if err := kr.Validate(); err != nil {
		return InstallResult{}, fmt.Errorf("install keyring: %w", err)
	}
	m.applyMu.Lock()
	defer m.applyMu.Unlock()

	digest, err := kr.CanonicalDigest(m.cfg.ClusterID)
	if err != nil {
		return InstallResult{}, err
	}

	m.mu.RLock()
	current := m.current
	currentDigest := m.digest
	currentErr := m.err
	m.mu.RUnlock()

	if current != nil {
		switch kr.CompareVersion(current) {
		case -1:
			// A stale snapshot or delayed Secret must never downgrade the
			// transport view.
			return InstallResult{Keyring: current.Clone(), Digest: currentDigest}, nil
		case 0:
			if digest != currentDigest {
				err := fmt.Errorf("keyring divergence at term=%d index=%d", kr.Term, kr.AppliedIndex)
				m.recordError(err)
				return InstallResult{Keyring: current.Clone(), Digest: currentDigest}, err
			}
			if currentErr == "" {
				return InstallResult{Keyring: current.Clone(), Digest: currentDigest}, nil
			}
			// Retry a previously failed installation of the same state.
		}
	}

	cloned := kr.Clone()
	view, activeLeaf, leafMaterial, err := m.buildView(cloned)
	if err != nil {
		m.recordError(err)
		return InstallResult{}, err
	}

	if !opts.SkipCache {
		if err := m.persist(cloned, activeLeaf, leafMaterial); err != nil {
			m.recordError(err)
			return InstallResult{}, err
		}
	}

	m.cfg.TLSProvider.UpdateKeyringViewV2(view)

	m.mu.Lock()
	previous := m.current
	m.current = cloned
	m.digest = digest
	m.err = ""
	m.mu.Unlock()

	if previous != nil && previous.ActiveKeyID != cloned.ActiveKeyID && m.cfg.DisconnectOnSwap != nil {
		m.cfg.DisconnectOnSwap()
	}
	active := cloned.GetActive()
	m.cfg.Metrics.SetKeyringTerm(cloned.Term)
	if active != nil {
		m.cfg.Metrics.SetKeyringActiveKeyAgeSeconds(time.Since(active.CreatedTime).Seconds())
	}
	if extended, ok := m.cfg.Metrics.(observ.ExtendedMetricsCollector); ok {
		extended.SetInstalledKeyring(cloned.Term, cloned.AppliedIndex, digest)
		extended.SetRotationPhase(string(cloned.Phase()))
	}
	m.cfg.Logger.Info("tls keyring installed", map[string]any{
		"term":          cloned.Term,
		"applied_index": cloned.AppliedIndex,
		"active_key_id": cloned.ActiveKeyID,
		"digest":        digest,
		"phase":         string(cloned.Phase()),
		"source":        opts.Source,
		"keys":          len(cloned.Keys),
	})
	if m.cfg.Notification != nil {
		notification := cloned.Clone()
		go m.cfg.Notification(notification)
	}
	return InstallResult{Installed: true, Keyring: cloned.Clone(), Digest: digest}, nil
}

func (m *Manager) recordError(err error) {
	m.mu.Lock()
	m.err = err.Error()
	m.mu.Unlock()
	if extended, ok := m.cfg.Metrics.(observ.ExtendedMetricsCollector); ok {
		extended.IncKeyringInstallFailures()
	}
	m.cfg.Logger.Warn("tls keyring installation failed", map[string]any{"error": err.Error()})
}

func (m *Manager) persist(kr *TLSKeyring, activeLeaf tls.Certificate, leafMaterial *pki.LeafMaterial) error {
	if m.cfg.Dir != "" && !m.cfg.ManualCerts {
		if err := fileutil.EnsureDir0700(m.cfg.Dir); err != nil {
			return err
		}
		if leafMaterial != nil {
			if err := leafMaterial.Commit(); err != nil {
				return err
			}
		} else {
			leafPEM, err := encodeLeafPEM(activeLeaf)
			if err != nil {
				return err
			}
			if err := fileutil.AtomicWriteFile0600(filepath.Join(m.cfg.Dir, pki.LeafFileName), leafPEM); err != nil {
				return fmt.Errorf("write active leaf: %w", err)
			}
		}
	}
	if m.cfg.CachePath != "" && m.cfg.ClusterID != "" {
		if err := SaveCache(m.cfg.CachePath, m.cfg.ClusterID, m.cfg.Generation, kr); err != nil {
			return err
		}
	}
	return nil
}

func encodeLeafPEM(leaf tls.Certificate) ([]byte, error) {
	if len(leaf.Certificate) == 0 || leaf.PrivateKey == nil {
		return nil, fmt.Errorf("active leaf has no certificate or private key")
	}
	var out []byte
	for _, der := range leaf.Certificate {
		out = append(out, pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der})...)
	}
	keyDER, err := x509.MarshalPKCS8PrivateKey(leaf.PrivateKey)
	if err != nil {
		return nil, fmt.Errorf("marshal active leaf key: %w", err)
	}
	out = append(out, pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: keyDER})...)
	return out, nil
}

// buildView prepares every presentation leaf and trust root before any side
// effect. SharedCA leaves are derived per CA; self-signed leaves use the
// selected replicated key directly. The presentation key (the STAGED pending
// key while staged) owns the leaf.pem cache, not merely ActiveKeyID.
func (m *Manager) buildView(kr *TLSKeyring) (transport.KeyringView, tls.Certificate, *pki.LeafMaterial, error) {
	caPool := x509.NewCertPool()
	selfSigned := make(map[string]string)
	leaves := make([]transport.KeyringLeaf, 0, len(kr.Keys))
	presentation := kr.PresentationKey()
	if presentation == nil {
		return transport.KeyringView{}, tls.Certificate{}, nil, fmt.Errorf("keyring has no presentation key")
	}
	var (
		presentationLeaf     tls.Certificate
		presentationMaterial *pki.LeafMaterial
	)
	for _, key := range kr.Keys {
		if key == nil {
			continue
		}
		parsed, parseErr := pki.ParsePEMCert(key.CertPEM)
		if parseErr != nil {
			return transport.KeyringView{}, tls.Certificate{}, nil, fmt.Errorf("parse key %q certificate: %w", key.ID, parseErr)
		}
		if key.TrustOnly {
			// A trust-only anchor contributes a verification root only. It has
			// no private key, so it never gets a leaf and can never present.
			if config.PKIMode(key.PKIMode) != config.PKIModeSharedCA {
				return transport.KeyringView{}, tls.Certificate{}, nil, fmt.Errorf("trust-only key %q must use shared-ca", key.ID)
			}
			caPool.AddCert(parsed)
			continue
		}
		isPresentation := key.ID == presentation.ID
		leaf, material, err := m.leafForKey(key, isPresentation)
		if err != nil {
			return transport.KeyringView{}, tls.Certificate{}, nil, err
		}
		switch config.PKIMode(key.PKIMode) {
		case config.PKIModeSelfSigned:
			selfSigned[string(parsed.Raw)] = key.ID
		case config.PKIModeSharedCA:
			caPool.AddCert(parsed)
		default:
			return transport.KeyringView{}, tls.Certificate{}, nil, fmt.Errorf("unsupported PKI mode %q", key.PKIMode)
		}
		leaves = append(leaves, transport.KeyringLeaf{
			KeyID:   key.ID,
			PKIMode: key.PKIMode,
			Cert:    leaf,
		})
		if isPresentation {
			presentationLeaf = leaf
			presentationMaterial = material
		}
	}
	if len(presentationLeaf.Certificate) == 0 {
		return transport.KeyringView{}, tls.Certificate{}, nil, fmt.Errorf("presentation key %q was not prepared", presentation.ID)
	}
	ordered := make([]transport.KeyringLeaf, 0, len(leaves))
	for _, leaf := range leaves {
		if leaf.KeyID == presentation.ID {
			ordered = append(ordered, leaf)
		}
	}
	for _, leaf := range leaves {
		if leaf.KeyID != presentation.ID {
			ordered = append(ordered, leaf)
		}
	}
	return transport.KeyringView{
		Presentation:      presentationLeaf,
		PresentationKeyID: presentation.ID,
		Leaves:            ordered,
		CAPool:            caPool,
		SelfSignedCerts:   selfSigned,
		SelfSigned:        len(selfSigned) > 0,
		ClientAuth:        true,
	}, presentationLeaf, presentationMaterial, nil
}

func (m *Manager) leafForKey(key *TLSKey, presentation bool) (tls.Certificate, *pki.LeafMaterial, error) {
	switch config.PKIMode(key.PKIMode) {
	case config.PKIModeSelfSigned:
		leaf, err := m.selfSignedLeaf(key)
		if err != nil {
			return tls.Certificate{}, nil, err
		}
		return leaf, nil, nil
	case config.PKIModeSharedCA:
		keyPEM, err := m.unseal(key.KeyPEM)
		if err != nil {
			return tls.Certificate{}, nil, err
		}
		if len(keyPEM) == 0 {
			return tls.Certificate{}, nil, fmt.Errorf("shared CA key %q has no private key", key.ID)
		}
		ca, err := newMintingCAFromPEM(key.CertPEM, keyPEM, m.cfg.LeafValidity)
		if err != nil {
			return tls.Certificate{}, nil, fmt.Errorf("load CA %q: %w", key.ID, err)
		}
		if presentation && m.cfg.Dir != "" && !m.cfg.ManualCerts {
			material, leafErr := loadOrIssueLeaf(pki.LeafOptions{
				Dir:            m.cfg.Dir,
				Mode:           pki.LeafModeSharedCA,
				CA:             ca,
				CommonName:     m.cfg.NodeCommonName,
				Organization:   m.cfg.Organization,
				DNSNames:       m.cfg.DNSNames,
				IPAddrs:        m.cfg.IPAddrs,
				Validity:       m.cfg.LeafValidity,
				SafetyMargin:   m.cfg.SafetyMargin,
				PreserveLegacy: m.cfg.ManualCerts,
			})
			if leafErr != nil {
				return tls.Certificate{}, nil, leafErr
			}
			return material.Certificate, material, nil
		}
		certPEM, leafKeyPEM, err := ca.IssuePeerCertificate(
			m.cfg.NodeCommonName, m.cfg.Organization,
			m.cfg.DNSNames, m.cfg.IPAddrs, m.cfg.LeafValidity,
		)
		if err != nil {
			return tls.Certificate{}, nil, err
		}
		leaf, err := x509KeyPair(certPEM, leafKeyPEM)
		if err != nil {
			return tls.Certificate{}, nil, fmt.Errorf("parse node leaf for key %q: %w", key.ID, err)
		}
		return leaf, nil, nil
	default:
		return tls.Certificate{}, nil, fmt.Errorf("unsupported PKI mode %q", key.PKIMode)
	}
}

func (m *Manager) selfSignedLeaf(key *TLSKey) (tls.Certificate, error) {
	keyPEM, err := m.unseal(key.KeyPEM)
	if err != nil {
		return tls.Certificate{}, err
	}
	leaf, err := x509KeyPair(key.CertPEM, keyPEM)
	if err != nil {
		return tls.Certificate{}, fmt.Errorf("parse self-signed key %q: %w", key.ID, err)
	}
	if len(leaf.Certificate) > 0 {
		if parsed, parseErr := x509.ParseCertificate(leaf.Certificate[0]); parseErr == nil {
			leaf.Leaf = parsed
		}
	}
	return leaf, nil
}

func (m *Manager) unseal(stored string) ([]byte, error) {
	if stored == "" {
		return nil, nil
	}
	if m.cfg.Sealer == nil {
		return []byte(stored), nil
	}
	plain, err := m.cfg.Sealer.OpenString(stored)
	if err != nil {
		return nil, fmt.Errorf("unseal keyring private key: %w", err)
	}
	return []byte(plain), nil
}

// CurrentKeyring returns a copy of the current keyring.
func (m *Manager) CurrentKeyring() *TLSKeyring {
	m.mu.RLock()
	defer m.mu.RUnlock()
	return m.current.Clone()
}

// InstalledDigest returns the digest of the currently installed keyring.
func (m *Manager) InstalledDigest() string {
	m.mu.RLock()
	defer m.mu.RUnlock()
	return m.digest
}

// InstallError returns the last durable installation error, if any.
func (m *Manager) InstallError() string {
	m.mu.RLock()
	defer m.mu.RUnlock()
	return m.err
}

// DropBootstrapTrust is kept for source compatibility. Trust now comes only
// from the selected keyring, so this is a no-op.
func (m *Manager) DropBootstrapTrust() {}

// Reset removes durable cache/leaf state and clears the transport view. It is
// used by intentional recovery and removed-node clean rejoin.
func (m *Manager) Reset() error {
	m.applyMu.Lock()
	defer m.applyMu.Unlock()
	if err := DeleteCache(m.cfg.CachePath); err != nil {
		return err
	}
	if m.cfg.Dir != "" {
		if err := os.Remove(filepath.Join(m.cfg.Dir, "leaf.pem")); err != nil && !os.IsNotExist(err) {
			return fmt.Errorf("remove active leaf: %w", err)
		}
	}
	m.mu.Lock()
	m.current = nil
	m.digest = ""
	m.err = ""
	m.mu.Unlock()
	return nil
}

// trustedPool returns a pool containing every key certificate. It is retained
// for compatibility with earlier callers.
func (m *Manager) trustedPool(kr *TLSKeyring) (*x509.CertPool, error) {
	pool := x509.NewCertPool()
	for _, key := range kr.Keys {
		if key == nil {
			continue
		}
		if !pool.AppendCertsFromPEM(key.CertPEM) {
			return nil, fmt.Errorf("key %q has no parseable certificate", key.ID)
		}
	}
	m.mu.RLock()
	bootstrap := m.cfg.BootstrapCACert
	dropped := m.dropped
	m.mu.RUnlock()
	if bootstrap != nil && !dropped {
		pool.AddCert(bootstrap)
	}
	return pool, nil
}

func (m *Manager) leavesFor(kr *TLSKeyring, active *TLSKey) ([]tls.Certificate, error) {
	switch config.PKIMode(active.PKIMode) {
	case config.PKIModeSelfSigned:
		all := make([]tls.Certificate, 0, len(kr.Keys))
		for _, key := range kr.Keys {
			leaf, err := m.selfSignedLeaf(key)
			if err != nil {
				return nil, err
			}
			all = append(all, leaf)
		}
		return all, nil
	case config.PKIModeSharedCA:
		presentation := kr.PresentationKey()
		leaf, _, err := m.leafForKey(active, presentation != nil && presentation.ID == active.ID)
		if err != nil {
			return nil, err
		}
		return []tls.Certificate{leaf}, nil
	default:
		return nil, fmt.Errorf("unsupported PKI mode %q", active.PKIMode)
	}
}
