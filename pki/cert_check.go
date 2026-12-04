package pki

import (
	"crypto/tls"
	"crypto/x509"
	"encoding/pem"
	"fmt"
	"net"
	"os"
	"path/filepath"
	"time"

	"github.com/disaster37/go-raft/internal/fileutil"
)

// Leaf cache and legacy migration file names. leaf.pem is a derived cache of
// the selected replicated keyring; node.crt/node.key are read only as
// migration input.
const (
	LeafFileName       = "leaf.pem"
	LegacyCertFileName = "node.crt"
	LegacyKeyFileName  = "node.key"
)

// LeafMode selects how a prepared leaf is validated.
type LeafMode int

const (
	// LeafModeSelfSigned reconstructs the leaf directly from the selected
	// self-signed replicated key.
	LeafModeSelfSigned LeafMode = iota
	// LeafModeSharedCA derives a per-node leaf signed by the selected
	// SharedCA key.
	LeafModeSharedCA
)

// LeafOptions configures LoadOrIssueLeaf.
type LeafOptions struct {
	Dir string
	// Mode selects SharedCA or self-signed validation. Only SharedCA uses the
	// on-disk leaf cache; self-signed leaves are always reconstructed from
	// the selected replicated key.
	Mode         LeafMode
	CA           *MintingCA
	CommonName   string
	Organization string
	DNSNames     []string
	IPAddrs      []net.IP
	Validity     time.Duration
	SafetyMargin time.Duration
	// PreserveLegacy disables legacy node.crt/node.key migration. It is set
	// for manual-certificate deployments whose FileWatcher owns those files.
	PreserveLegacy bool
}

// LeafMaterial is a validated or newly issued leaf together with the single
// atomic write needed to refresh the leaf.pem cache.
type LeafMaterial struct {
	Certificate tls.Certificate
	PEM         []byte
	NeedsWrite  bool
	legacy      bool
	dir         string
}

// LoadOrIssueLeaf returns a presentation leaf for the selected replicated key.
// It reads leaf.pem, then legacy node.crt/node.key once as migration input, and
// finally issues a fresh certificate. An absent, torn, stale, or mismatched
// leaf is always a cache miss; it is never a permanent startup failure.
func LoadOrIssueLeaf(opts LeafOptions) (*LeafMaterial, error) {
	if opts.Mode != LeafModeSharedCA {
		return nil, fmt.Errorf("load leaf: mode %d is not a cached leaf mode", opts.Mode)
	}
	if opts.CA == nil {
		return nil, fmt.Errorf("load leaf: nil CA")
	}
	if opts.Dir == "" {
		return nil, fmt.Errorf("load leaf: empty directory")
	}
	leafPath := filepath.Join(opts.Dir, LeafFileName)
	legacyCertPath := filepath.Join(opts.Dir, LegacyCertFileName)
	legacyKeyPath := filepath.Join(opts.Dir, LegacyKeyFileName)

	if raw, readErr := os.ReadFile(leafPath); readErr == nil { // #nosec G304
		if cert, ok := validateLeafPEM(raw, opts); ok {
			return &LeafMaterial{
				Certificate: cert,
				PEM:         raw,
				legacy:      !opts.PreserveLegacy && legacyFilesExist(legacyCertPath, legacyKeyPath),
				dir:         opts.Dir,
			}, nil
		}
	}

	legacyPresent := legacyFilesExist(legacyCertPath, legacyKeyPath)
	if !opts.PreserveLegacy && legacyPresent {
		// Read the legacy pair exactly once as migration input. A torn pair
		// (for example a new certificate with an old key) fails the key-pair
		// check and is replaced, never reused.
		if certPEM, certErr := os.ReadFile(legacyCertPath); certErr == nil { // #nosec G304
			if keyPEM, keyErr := os.ReadFile(legacyKeyPath); keyErr == nil { // #nosec G304
				combined := append(append([]byte(nil), certPEM...), keyPEM...)
				if cert, ok := validateLeafPEM(combined, opts); ok {
					return &LeafMaterial{
						Certificate: cert,
						PEM:         combined,
						NeedsWrite:  true,
						legacy:      true,
						dir:         opts.Dir,
					}, nil
				}
			}
		}
	}

	certPEM, keyPEM, err := opts.CA.IssuePeerCertificate(opts.CommonName, opts.Organization, opts.DNSNames, opts.IPAddrs, opts.Validity)
	if err != nil {
		return nil, fmt.Errorf("issue node cert: %w", err)
	}
	combined := append(append([]byte(nil), certPEM...), keyPEM...)
	cert, err := tls.X509KeyPair(combined, combined)
	if err != nil {
		return nil, fmt.Errorf("parse issued node leaf: %w", err)
	}
	if parsed, parseErr := x509.ParseCertificate(cert.Certificate[0]); parseErr == nil {
		cert.Leaf = parsed
	}
	return &LeafMaterial{
		Certificate: cert,
		PEM:         combined,
		NeedsWrite:  true,
		legacy:      !opts.PreserveLegacy && legacyPresent,
		dir:         opts.Dir,
	}, nil
}

func validateLeafPEM(raw []byte, opts LeafOptions) (tls.Certificate, bool) {
	cert, err := tls.X509KeyPair(raw, raw)
	if err != nil {
		return tls.Certificate{}, false
	}
	parsed, err := x509.ParseCertificate(cert.Certificate[0])
	if err != nil {
		return tls.Certificate{}, false
	}
	if !ReusableNodeCert(parsed, opts.CA, opts.CommonName, opts.DNSNames, opts.IPAddrs, opts.SafetyMargin, time.Now()) {
		return tls.Certificate{}, false
	}
	cert.Leaf = parsed
	return cert, true
}

func legacyFilesExist(certPath, keyPath string) bool {
	if _, err := os.Stat(certPath); err != nil {
		return false
	}
	if _, err := os.Stat(keyPath); err != nil {
		return false
	}
	return true
}

// Commit atomically persists leaf.pem and then removes the legacy pair. The
// legacy files are removed only after the leaf cache write (or validation)
// succeeds.
func (m *LeafMaterial) Commit() error {
	if m == nil {
		return nil
	}
	if m.NeedsWrite {
		if err := fileutil.EnsureDir0700(m.dir); err != nil {
			return err
		}
		if err := fileutil.AtomicWriteFile0600(filepath.Join(m.dir, LeafFileName), m.PEM); err != nil {
			return fmt.Errorf("write active leaf: %w", err)
		}
		m.NeedsWrite = false
	}
	if m.legacy {
		for _, name := range []string{LegacyCertFileName, LegacyKeyFileName} {
			if err := os.Remove(filepath.Join(m.dir, name)); err != nil && !os.IsNotExist(err) {
				return fmt.Errorf("remove legacy %s: %w", name, err)
			}
		}
		m.legacy = false
	}
	return nil
}

// IssueOrReuseNodeCert issues a per-node leaf certificate signed by ca and
// persists it at <dir>/node.crt and <dir>/node.key (0600). A persisted pair is
// reused only when it is still valid, signed by the current CA, has the
// expected CN, covers the required SANs, and forms a valid certificate/key
// pair.
//
// Deprecated: new code should use LoadOrIssueLeaf, which reads and writes the
// single atomically written leaf.pem cache and treats legacy files only as
// migration input. This function remains for source compatibility.
func IssueOrReuseNodeCert(dir string, ca *MintingCA, commonName, organization string, dnsNames []string, ipAddrs []net.IP, validity, safetyMargin time.Duration) (certPEM, keyPEM []byte, err error) {
	if ca == nil {
		return nil, nil, fmt.Errorf("issue node cert: nil CA")
	}
	if err := fileutil.EnsureDir0700(dir); err != nil {
		return nil, nil, err
	}
	certPath := filepath.Join(dir, LegacyCertFileName)
	keyPath := filepath.Join(dir, LegacyKeyFileName)

	//nolint:gosec // certPath is a fixed file under the configured TLS dir
	if existingCert, readErr := os.ReadFile(certPath); readErr == nil { // #nosec G304
		//nolint:gosec // keyPath is a fixed file under the configured TLS dir
		if existingKey, keyErr := os.ReadFile(keyPath); keyErr == nil { // #nosec G304
			if cert, parseErr := ParsePEMCert(existingCert); parseErr == nil &&
				ReusableNodeCert(cert, ca, commonName, dnsNames, ipAddrs, safetyMargin, time.Now()) {
				if _, pairErr := tls.X509KeyPair(existingCert, existingKey); pairErr == nil {
					return existingCert, existingKey, nil
				}
			}
		}
	}

	certPEM, keyPEM, err = ca.IssuePeerCertificate(commonName, organization, dnsNames, ipAddrs, validity)
	if err != nil {
		return nil, nil, fmt.Errorf("issue node cert: %w", err)
	}
	if err := fileutil.AtomicWriteFile0600(certPath, certPEM); err != nil {
		return nil, nil, err
	}
	if err := fileutil.AtomicWriteFile0600(keyPath, keyPEM); err != nil {
		return nil, nil, err
	}
	return certPEM, keyPEM, nil
}

// ReusableNodeCert reports whether cert may be reused as this node's leaf.
func ReusableNodeCert(cert *x509.Certificate, ca *MintingCA, commonName string, dnsNames []string, ipAddrs []net.IP, safetyMargin time.Duration, now time.Time) bool {
	if cert == nil || ca == nil {
		return false
	}
	if safetyMargin <= 0 {
		safetyMargin = DefaultSafetyMargin
	}
	if cert.NotBefore.After(now) || !cert.NotAfter.After(now.Add(safetyMargin)) {
		return false
	}
	caCert := ca.CACertificate()
	if caCert == nil || cert.CheckSignatureFrom(caCert) != nil {
		return false
	}
	if cert.Subject.CommonName != commonName {
		return false
	}
	return CoversSANs(cert, dnsNames, ipAddrs)
}

// CoversSANs reports whether cert's SANs cover every required DNS name and IP
// address. Extra SANs are allowed.
func CoversSANs(cert *x509.Certificate, dnsNames []string, ipAddrs []net.IP) bool {
	if cert == nil {
		return false
	}
	haveDNS := make(map[string]struct{}, len(cert.DNSNames))
	for _, n := range cert.DNSNames {
		haveDNS[n] = struct{}{}
	}
	for _, n := range dnsNames {
		if _, ok := haveDNS[n]; !ok {
			return false
		}
	}
	for _, want := range NormalizeIPs(ipAddrs) {
		found := false
		for _, have := range cert.IPAddresses {
			if have.Equal(want) {
				found = true
				break
			}
		}
		if !found {
			return false
		}
	}
	return true
}

// NormalizeIPs deduplicates and canonicalizes an IP slice.
func NormalizeIPs(in []net.IP) []net.IP {
	out := make([]net.IP, 0, len(in))
	for _, ip := range in {
		if ip == nil {
			continue
		}
		dup := false
		for _, existing := range out {
			if existing.Equal(ip) {
				dup = true
				break
			}
		}
		if !dup {
			out = append(out, ip)
		}
	}
	return out
}

// ParsePEMCert parses the first CERTIFICATE PEM block.
func ParsePEMCert(certPEM []byte) (*x509.Certificate, error) {
	block, _ := pem.Decode(certPEM)
	if block == nil {
		return nil, fmt.Errorf("parse PEM cert: no block found")
	}
	cert, err := x509.ParseCertificate(block.Bytes)
	if err != nil {
		return nil, fmt.Errorf("parse PEM cert: %w", err)
	}
	return cert, nil
}
