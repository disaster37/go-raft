// Package keyring implements the replicated TLS keyring and Vault-style
// two-phase key rotation.
package keyring

import (
	"crypto/rand"
	"crypto/sha256"
	"crypto/x509"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"net"
	"sort"
	"time"

	"github.com/disaster37/go-raft/config"
	"github.com/disaster37/go-raft/pki"
	"github.com/disaster37/go-raft/storage"
)

var (
	newMintingCA         = pki.NewMintingCA
	newMintingCAWithSANs = pki.NewMintingCAWithSANs
	parsePEMCert         = pki.ParsePEMCert
	newKeyID             = randomKeyID
)

// TLSKey represents a single cryptographic key/CA entry in the replicated
// keyring.
type TLSKey struct {
	ID           string    `json:"id"`
	PKIMode      string    `json:"pki_mode"`
	CertPEM      []byte    `json:"cert_pem"`
	KeyPEM       string    `json:"key_pem"`
	CreatedTime  time.Time `json:"created_time"`
	NotAfter     time.Time `json:"not_after"`
	AppliedIndex uint64    `json:"applied_index"`
	IsCA         bool      `json:"is_ca"`
}

// TLSKeyring is the replicated set of TLS keys stored in the Raft FSM.
type TLSKeyring struct {
	Keys         []*TLSKey `json:"keys"`
	ActiveKeyID  string    `json:"active_key_id"`
	Term         uint64    `json:"term"`
	AppliedIndex uint64    `json:"applied_index"`
}

// GetActive returns the active key, or nil.
func (k *TLSKeyring) GetActive() *TLSKey {
	if k == nil {
		return nil
	}
	for _, key := range k.Keys {
		if key != nil && key.ID == k.ActiveKeyID {
			return key
		}
	}
	return nil
}

// CloneKey returns a deep copy of a key.
func (k *TLSKey) CloneKey() *TLSKey {
	if k == nil {
		return nil
	}
	copied := *k
	copied.CertPEM = append([]byte(nil), k.CertPEM...)
	return &copied
}

// Clone returns a deep copy of the keyring.
func (k *TLSKeyring) Clone() *TLSKeyring {
	if k == nil {
		return nil
	}
	out := &TLSKeyring{ActiveKeyID: k.ActiveKeyID, Term: k.Term, AppliedIndex: k.AppliedIndex}
	out.Keys = make([]*TLSKey, 0, len(k.Keys))
	for _, key := range k.Keys {
		if key == nil {
			continue
		}
		copied := *key
		copied.CertPEM = append([]byte(nil), key.CertPEM...)
		out.Keys = append(out.Keys, &copied)
	}
	return out
}

// RotationPhase is the durable rotation state derived solely from the
// replicated keyring.
type RotationPhase string

const (
	// PhaseStable is a settled single-key keyring.
	PhaseStable RotationPhase = "stable"
	// PhaseStaged trusts old and new keys while the old key presents.
	PhaseStaged RotationPhase = "staged"
	// PhaseActiveDual trusts old and new keys while the new key presents.
	PhaseActiveDual RotationPhase = "active-dual"
)

// KeyringFormatVersion is the canonical digest format version.
const KeyringFormatVersion = 1

// Validate checks the keyring invariants.
func (k *TLSKeyring) Validate() error {
	if k == nil {
		return fmt.Errorf("keyring is nil")
	}
	if len(k.Keys) == 0 {
		return fmt.Errorf("keyring has no keys")
	}
	if len(k.Keys) > 2 {
		return fmt.Errorf("keyring has %d keys, maximum is 2", len(k.Keys))
	}
	if k.Term == 0 {
		return fmt.Errorf("keyring term must be >= 1")
	}
	seen := make(map[string]struct{}, len(k.Keys))
	foundActive := 0
	for _, key := range k.Keys {
		if key == nil {
			return fmt.Errorf("keyring contains a nil key")
		}
		if key.ID == "" {
			return fmt.Errorf("keyring key has an empty ID")
		}
		if _, ok := seen[key.ID]; ok {
			return fmt.Errorf("keyring contains duplicate key ID %q", key.ID)
		}
		seen[key.ID] = struct{}{}
		if len(key.CertPEM) == 0 {
			return fmt.Errorf("keyring key %q has no certificate", key.ID)
		}
		if key.PKIMode != string(config.PKIModeSharedCA) && key.PKIMode != string(config.PKIModeSelfSigned) {
			return fmt.Errorf("keyring key %q has invalid pki_mode %q", key.ID, key.PKIMode)
		}
		if key.ID == k.ActiveKeyID {
			foundActive++
		}
	}
	if foundActive != 1 {
		return fmt.Errorf("active key %q must identify exactly one key in the keyring", k.ActiveKeyID)
	}
	return nil
}

// CompareVersion orders keyrings lexicographically by (Term, AppliedIndex).
func (k *TLSKeyring) CompareVersion(other *TLSKeyring) int {
	switch {
	case k == nil && other == nil:
		return 0
	case k == nil:
		return -1
	case other == nil:
		return 1
	}
	if k.Term != other.Term {
		if k.Term < other.Term {
			return -1
		}
		return 1
	}
	if k.AppliedIndex != other.AppliedIndex {
		if k.AppliedIndex < other.AppliedIndex {
			return -1
		}
		return 1
	}
	return 0
}

// Phase derives the rotation phase from durable keyring contents. The
// derivation is order-insensitive: the staged key is always the non-active
// key, and during STAGED it is newer (higher exact applied index, or later
// creation time) than the active key. Slice position is only a fallback for
// legacy keyrings without indexes or usable timestamps, so a reordered
// otherwise-identical keyring cannot flip the derived phase and with it the
// presentation key.
func (k *TLSKeyring) Phase() RotationPhase {
	if k == nil || len(k.Keys) < 2 {
		return PhaseStable
	}
	active := k.GetActive()
	pending := k.PendingKey()
	if active == nil || pending == nil {
		return PhaseStable
	}
	if active.AppliedIndex != 0 && pending.AppliedIndex != 0 && pending.AppliedIndex != active.AppliedIndex {
		if pending.AppliedIndex > active.AppliedIndex {
			return PhaseStaged
		}
		return PhaseActiveDual
	}
	if !pending.CreatedTime.IsZero() && !active.CreatedTime.IsZero() && !pending.CreatedTime.Equal(active.CreatedTime) {
		if pending.CreatedTime.After(active.CreatedTime) {
			return PhaseStaged
		}
		return PhaseActiveDual
	}
	if k.Keys[0] != nil && k.Keys[0].ID == k.ActiveKeyID {
		return PhaseStaged
	}
	return PhaseActiveDual
}

// PendingKey returns the non-active key (the newest staged key), or nil.
func (k *TLSKeyring) PendingKey() *TLSKey {
	if k == nil {
		return nil
	}
	for _, key := range k.Keys {
		if key != nil && key.ID != k.ActiveKeyID {
			return key
		}
	}
	return nil
}

// PresentationKey returns the key whose certificate is presented for new
// connections. During STAGED, the newest pending key presents while the
// replicated ActiveKeyID itself is not rewritten.
func (k *TLSKeyring) PresentationKey() *TLSKey {
	if k == nil {
		return nil
	}
	if k.Phase() == PhaseStaged {
		if pending := k.PendingKey(); pending != nil {
			return pending
		}
	}
	return k.GetActive()
}

// NormalizeIndexes assigns logIndex to every zero AppliedIndex field while
// preserving nonzero indexes written by legacy commands.
func (k *TLSKeyring) NormalizeIndexes(logIndex uint64) {
	if k == nil {
		return
	}
	if k.AppliedIndex == 0 {
		k.AppliedIndex = logIndex
	}
	for _, key := range k.Keys {
		if key != nil && key.AppliedIndex == 0 {
			key.AppliedIndex = logIndex
		}
	}
}

type digestKey struct {
	ID           string    `json:"id"`
	PKIMode      string    `json:"pki_mode"`
	CertPEM      []byte    `json:"cert_pem"`
	KeyPEM       string    `json:"key_pem"`
	CreatedTime  time.Time `json:"created_time"`
	NotAfter     time.Time `json:"not_after"`
	AppliedIndex uint64    `json:"applied_index"`
	IsCA         bool      `json:"is_ca"`
}

type digestDocument struct {
	Format       int         `json:"format"`
	ClusterID    string      `json:"cluster_id"`
	Term         uint64      `json:"term"`
	AppliedIndex uint64      `json:"applied_index"`
	ActiveKeyID  string      `json:"active_key_id"`
	Keys         []digestKey `json:"keys"`
}

// CanonicalDigest returns the canonical SHA-256 digest of the keyring scoped
// to clusterID. Map ordering and JSON whitespace cannot affect the result.
func (k *TLSKeyring) CanonicalDigest(clusterID string) (string, error) {
	if k == nil {
		return "", fmt.Errorf("keyring is nil")
	}
	doc := digestDocument{
		Format:       KeyringFormatVersion,
		ClusterID:    clusterID,
		Term:         k.Term,
		AppliedIndex: k.AppliedIndex,
		ActiveKeyID:  k.ActiveKeyID,
		Keys:         make([]digestKey, 0, len(k.Keys)),
	}
	for _, key := range k.Keys {
		if key == nil {
			continue
		}
		doc.Keys = append(doc.Keys, digestKey{
			ID:           key.ID,
			PKIMode:      key.PKIMode,
			CertPEM:      append([]byte(nil), key.CertPEM...),
			KeyPEM:       key.KeyPEM,
			CreatedTime:  key.CreatedTime.UTC(),
			NotAfter:     key.NotAfter.UTC(),
			AppliedIndex: key.AppliedIndex,
			IsCA:         key.IsCA,
		})
	}
	sort.Slice(doc.Keys, func(i, j int) bool { return doc.Keys[i].ID < doc.Keys[j].ID })
	raw, err := json.Marshal(doc)
	if err != nil {
		return "", fmt.Errorf("marshal keyring digest document: %w", err)
	}
	sum := sha256.Sum256(raw)
	return hex.EncodeToString(sum[:]), nil
}

// GenerateTLSKeyWithGoca generates a new TLSKey using goca.
func GenerateTLSKeyWithGoca(mode config.PKIMode, commonName, organization string, dnsNames []string, ipAddrs []net.IP, validity time.Duration, sealer storage.Sealer, now time.Time) (*TLSKey, error) {
	if now.IsZero() {
		now = time.Now()
	}
	if commonName == "" {
		commonName = "raft-key"
	}
	if organization == "" {
		organization = "raft"
	}
	var (
		certPEM  []byte
		keyPEM   []byte
		notAfter time.Time
	)
	switch mode {
	case config.PKIModeSharedCA:
		ca, err := newMintingCA(commonName, organization, validity)
		if err != nil {
			return nil, fmt.Errorf("generate shared CA key: %w", err)
		}
		certPEM, keyPEM, err = ca.EncodePEM()
		if err != nil {
			return nil, fmt.Errorf("encode shared CA key: %w", err)
		}
		notAfter = ca.CACertificate().NotAfter
	case config.PKIModeSelfSigned:
		ca, err := newMintingCAWithSANs(commonName, organization, dnsNames, ipAddrs, validity)
		if err != nil {
			return nil, fmt.Errorf("generate self-signed key: %w", err)
		}
		certPEM, keyPEM, err = ca.EncodePEM()
		if err != nil {
			return nil, fmt.Errorf("encode self-signed key: %w", err)
		}
		notAfter = ca.CACertificate().NotAfter
	default:
		return nil, fmt.Errorf("unsupported PKI mode %q", mode)
	}
	storedKey := string(keyPEM)
	if sealer != nil {
		sealed, err := sealer.SealString(string(keyPEM))
		if err != nil {
			return nil, fmt.Errorf("seal keyring private key: %w", err)
		}
		storedKey = sealed
	}
	id, err := newKeyID()
	if err != nil {
		return nil, err
	}
	return &TLSKey{
		ID:          id,
		PKIMode:     string(mode),
		CertPEM:     certPEM,
		KeyPEM:      storedKey,
		CreatedTime: now,
		NotAfter:    notAfter,
		IsCA:        true,
	}, nil
}

// KeyringFromBootstrapCA seeds the initial Term=1 TLSKeyring from the
// bootstrap CA.
func KeyringFromBootstrapCA(mode config.PKIMode, mat *pki.BootstrapMaterial, sealer storage.Sealer, now time.Time) (*TLSKeyring, error) {
	if mat == nil || len(mat.CACertPEM) == 0 {
		return nil, fmt.Errorf("bootstrap material has no CA certificate")
	}
	if now.IsZero() {
		now = time.Now()
	}
	cert, err := parsePEMCert(mat.CACertPEM)
	if err != nil {
		return nil, fmt.Errorf("parse bootstrap CA: %w", err)
	}
	storedKey := string(mat.CAKeyPEM)
	if sealer != nil && storedKey != "" {
		sealed, err := sealer.SealString(storedKey)
		if err != nil {
			return nil, fmt.Errorf("seal bootstrap CA key: %w", err)
		}
		storedKey = sealed
	}
	// Derive a deterministic key ID from the bootstrap certificate so every
	// node seeded from the same pre-Raft material agrees on the key identity.
	sum := sha256.Sum256(cert.Raw)
	id := fmt.Sprintf("raft-key-%s", hex.EncodeToString(sum[:16]))
	key := &TLSKey{
		ID:          id,
		PKIMode:     string(mode),
		CertPEM:     append([]byte(nil), mat.CACertPEM...),
		KeyPEM:      storedKey,
		CreatedTime: now,
		NotAfter:    cert.NotAfter,
		IsCA:        true,
	}
	return &TLSKeyring{Keys: []*TLSKey{key}, ActiveKeyID: id, Term: 1}, nil
}

func randomKeyID() (string, error) {
	b := make([]byte, 16)
	if _, err := rand.Read(b); err != nil {
		return "", fmt.Errorf("generate key id: %w", err)
	}
	b[6] = (b[6] & 0x0f) | 0x40
	b[8] = (b[8] & 0x3f) | 0x80
	return fmt.Sprintf("raft-key-%s-%s-%s-%s-%s",
		hex.EncodeToString(b[0:4]),
		hex.EncodeToString(b[4:6]),
		hex.EncodeToString(b[6:8]),
		hex.EncodeToString(b[8:10]),
		hex.EncodeToString(b[10:16]),
	), nil
}

// ParseCert parses a key's certificate.
func (k *TLSKey) ParseCert() (*x509.Certificate, error) {
	return parsePEMCert(k.CertPEM)
}
