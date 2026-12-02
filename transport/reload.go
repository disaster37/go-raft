package transport

import (
	"crypto/tls"
	"crypto/x509"
	"fmt"
	"sync/atomic"
	"time"
)

// KeyringLeaf is one presentation leaf derived from a replicated keyring key.
type KeyringLeaf struct {
	KeyID   string
	PKIMode string
	Cert    tls.Certificate
}

// KeyringView is the complete transport trust view derived from a replicated
// keyring. It supports mixed SharedCA/self-signed states.
type KeyringView struct {
	// Presentation is the leaf used for new outbound connections and as the
	// server default. PresentationKeyID is its keyring key ID.
	Presentation      tls.Certificate
	PresentationKeyID string
	// Leaves contains every presentation leaf, active/presentation first.
	Leaves []KeyringLeaf
	// CAPool contains only SharedCA roots. Self-signed certificates are pinned
	// exactly via SelfSignedCerts.
	CAPool *x509.CertPool
	// SelfSignedCerts maps SHA-256 raw certificate bytes (hex) to the key ID.
	SelfSignedCerts map[string]string
	// SelfSigned reports whether any key uses self-signed verification.
	SelfSigned bool
	ClientAuth bool
}

type tlsState struct {
	leaf       tls.Certificate
	rootPool   *x509.CertPool
	clientPool *x509.CertPool
	clientAuth bool
	allLeaves  []tls.Certificate

	view *KeyringView
}

// DynamicTLSProvider atomically manages server/client certificates and
// Root/Client CA pools so leaf and CA rotations take effect without
// restarting listeners.
type DynamicTLSProvider struct {
	state atomic.Pointer[tlsState]
}

// NewDynamicTLSProvider returns a provider with the supplied initial state.
func NewDynamicTLSProvider(leaf tls.Certificate, rootPool, clientPool *x509.CertPool, clientAuth bool) *DynamicTLSProvider {
	p := &DynamicTLSProvider{}
	p.state.Store(&tlsState{
		leaf:       leaf,
		rootPool:   rootPool,
		clientPool: clientPool,
		clientAuth: clientAuth,
		allLeaves:  []tls.Certificate{leaf},
	})
	return p
}

// Update atomically replaces the leaf and CA pools.
func (p *DynamicTLSProvider) Update(leaf tls.Certificate, rootPool, clientPool *x509.CertPool) {
	old := p.state.Load()
	clientAuth := true
	if old != nil {
		clientAuth = old.clientAuth
	}
	p.state.Store(&tlsState{
		leaf:       leaf,
		rootPool:   rootPool,
		clientPool: clientPool,
		clientAuth: clientAuth,
		allLeaves:  []tls.Certificate{leaf},
	})
}

// UpdateKeyringView atomically installs the active leaf, all trusted leaves,
// and the union CA pool used for both server and client verification.
func (p *DynamicTLSProvider) UpdateKeyringView(activeLeaf tls.Certificate, allLeaves []tls.Certificate, trustedCAPool *x509.CertPool) {
	old := p.state.Load()
	clientAuth := true
	if old != nil {
		clientAuth = old.clientAuth
	}
	if len(allLeaves) == 0 {
		allLeaves = []tls.Certificate{activeLeaf}
	}
	p.state.Store(&tlsState{
		leaf:       activeLeaf,
		rootPool:   trustedCAPool,
		clientPool: trustedCAPool,
		clientAuth: clientAuth,
		allLeaves:  allLeaves,
	})
}

// UpdateKeyringViewV2 installs a mixed-mode-aware trust view.
func (p *DynamicTLSProvider) UpdateKeyringViewV2(view KeyringView) {
	old := p.state.Load()
	clientAuth := view.ClientAuth
	if !view.ClientAuth && old != nil {
		clientAuth = old.clientAuth
	}
	copied := view
	copied.ClientAuth = clientAuth
	leaves := make([]tls.Certificate, 0, len(view.Leaves))
	for _, leaf := range view.Leaves {
		leaves = append(leaves, leaf.Cert)
	}
	if len(leaves) == 0 {
		leaves = []tls.Certificate{view.Presentation}
	}
	p.state.Store(&tlsState{
		leaf:       view.Presentation,
		rootPool:   view.CAPool,
		clientPool: view.CAPool,
		clientAuth: clientAuth,
		allLeaves:  leaves,
		view:       &copied,
	})
}

// GetCertificate returns the presentation leaf, preferring an exact key-ID
// match (self-signed) and then a DNS SAN match. The active leaf is tried
// first because Leaves is ordered presentation-first.
func (p *DynamicTLSProvider) GetCertificate(hello *tls.ClientHelloInfo) (*tls.Certificate, error) {
	st := p.state.Load()
	if st == nil {
		return nil, fmt.Errorf("tls provider: no certificate loaded")
	}
	if hello != nil && hello.ServerName != "" {
		if st.view != nil {
			for i := range st.view.Leaves {
				if st.view.Leaves[i].KeyID == hello.ServerName {
					return &st.view.Leaves[i].Cert, nil
				}
			}
		}
		for i := range st.allLeaves {
			leaf := &st.allLeaves[i]
			// Parse into a local variable rather than mutating the shared
			// tls.Certificate.Leaf field, which would race across concurrent
			// handshakes when a consumer supplies a certificate without Leaf.
			parsed := leaf.Leaf
			if parsed == nil && len(leaf.Certificate) > 0 {
				if p, err := x509.ParseCertificate(leaf.Certificate[0]); err == nil {
					parsed = p
				}
			}
			if parsed != nil {
				for _, name := range parsed.DNSNames {
					if name == hello.ServerName {
						return leaf, nil
					}
				}
			}
		}
	}
	return &st.leaf, nil
}

// GetClientCertificate returns the active client leaf, preferring a leaf
// whose issuer is acceptable to the server.
func (p *DynamicTLSProvider) GetClientCertificate(req *tls.CertificateRequestInfo) (*tls.Certificate, error) {
	st := p.state.Load()
	if st == nil {
		return nil, fmt.Errorf("tls provider: no certificate loaded")
	}
	if req != nil && len(req.AcceptableCAs) > 0 {
		for i := range st.allLeaves {
			leaf := &st.allLeaves[i]
			// Parse into a local variable to avoid mutating shared state.
			parsed := leaf.Leaf
			if parsed == nil && len(leaf.Certificate) > 0 {
				if p, err := x509.ParseCertificate(leaf.Certificate[0]); err == nil {
					parsed = p
				}
			}
			if parsed == nil {
				continue
			}
			for _, ca := range req.AcceptableCAs {
				if string(parsed.RawIssuer) == string(ca) {
					return leaf, nil
				}
			}
		}
	}
	return &st.leaf, nil
}

// GetConfigForClient returns a per-connection server config with the current
// ClientCAs and ClientAuth, so CA rotations apply to new handshakes.
func (p *DynamicTLSProvider) GetConfigForClient(*tls.ClientHelloInfo) (*tls.Config, error) {
	st := p.state.Load()
	if st == nil {
		return nil, fmt.Errorf("tls provider: no state loaded")
	}
	cfg := &tls.Config{
		GetCertificate: p.GetCertificate,
		MinVersion:     tls.VersionTLS12,
	}
	if st.view != nil && st.view.SelfSigned {
		cfg.ClientAuth = tls.RequireAnyClientCert
		cfg.VerifyPeerCertificate = p.verifyPeer
		cfg.SessionTicketsDisabled = true
	} else if st.clientAuth {
		cfg.ClientAuth = tls.RequireAndVerifyClientCert
		cfg.ClientCAs = st.clientPool
	}
	return cfg, nil
}

// ServerTLSConfig returns the server-side tls.Config.
func (p *DynamicTLSProvider) ServerTLSConfig() *tls.Config {
	st := p.state.Load()
	cfg := &tls.Config{
		GetCertificate:     p.GetCertificate,
		GetConfigForClient: p.GetConfigForClient,
		MinVersion:         tls.VersionTLS12,
	}
	if st != nil && st.view != nil && st.view.SelfSigned {
		cfg.ClientAuth = tls.RequireAnyClientCert
		cfg.VerifyPeerCertificate = p.verifyPeer
		cfg.SessionTicketsDisabled = true
	} else if st != nil && st.clientAuth {
		cfg.ClientAuth = tls.RequireAndVerifyClientCert
		cfg.ClientCAs = st.clientPool
	}
	return cfg
}

// DialTLSConfig returns a fresh client config for one outbound dial. The
// RootCAs pool is read from the current state on every call. In self-signed or
// mixed mode, verification is pinned to the exact certificates in the current
// keyring using a custom verifier.
func (p *DynamicTLSProvider) DialTLSConfig(serverName string) *tls.Config {
	st := p.state.Load()
	cfg := &tls.Config{
		GetClientCertificate: p.GetClientCertificate,
		ServerName:           serverName,
		MinVersion:           tls.VersionTLS12,
	}
	if st == nil {
		return cfg
	}
	if st.view != nil && st.view.SelfSigned {
		// #nosec G402 -- InsecureSkipVerify is paired with a strict exact
		// certificate / CA-chain verifier in VerifyConnection.
		cfg.InsecureSkipVerify = true
		cfg.ServerName = st.view.PresentationKeyID
		dialHost := serverName
		cfg.VerifyConnection = func(state tls.ConnectionState) error {
			return p.verifyConnection(st, dialHost, state)
		}
		return cfg
	}
	cfg.RootCAs = st.rootPool
	return cfg
}

// verifyPeer is the server-side client-certificate verifier.
func (p *DynamicTLSProvider) verifyPeer(rawCerts [][]byte, _ [][]*x509.Certificate) error {
	st := p.state.Load()
	if st == nil || st.view == nil {
		return fmt.Errorf("tls provider: no trust view")
	}
	if len(rawCerts) == 0 {
		return fmt.Errorf("tls provider: no client certificate")
	}
	return verifyPresentedCert(st.view, rawCerts[0], "", true)
}

func (p *DynamicTLSProvider) verifyConnection(st *tlsState, dialHost string, state tls.ConnectionState) error {
	if st == nil || st.view == nil {
		return fmt.Errorf("tls provider: no trust view")
	}
	if len(state.PeerCertificates) == 0 {
		return fmt.Errorf("tls provider: no peer certificate")
	}
	return verifyPresentedCert(st.view, state.PeerCertificates[0].Raw, dialHost, false)
}

// verifyPresentedCert accepts a certificate only when it is one of the exact
// pinned self-signed certificates (valid time, self-signature, usage/EKU) or
// when it chains to a SharedCA root and matches the dial hostname.
func verifyPresentedCert(view *KeyringView, raw []byte, dialHost string, client bool) error {
	if cert, err := x509.ParseCertificate(raw); err == nil {
		if _, ok := view.SelfSignedCerts[string(raw)]; ok {
			if err := validateSelfSignedCertificate(cert, client); err != nil {
				return err
			}
			return nil
		}
	}
	if view.CAPool == nil {
		return fmt.Errorf("tls provider: certificate is not trusted")
	}
	opts := x509.VerifyOptions{Roots: view.CAPool}
	if client {
		opts.KeyUsages = []x509.ExtKeyUsage{x509.ExtKeyUsageClientAuth}
	} else {
		opts.KeyUsages = []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth}
		if dialHost != "" {
			opts.DNSName = dialHost
		}
	}
	cert, err := x509.ParseCertificate(raw)
	if err != nil {
		return fmt.Errorf("tls provider: parse certificate: %w", err)
	}
	if _, err := cert.Verify(opts); err != nil {
		return fmt.Errorf("tls provider: verify certificate: %w", err)
	}
	return nil
}

func validateSelfSignedCertificate(cert *x509.Certificate, client bool) error {
	now := time.Now()
	if now.Before(cert.NotBefore) || !now.Before(cert.NotAfter) {
		return fmt.Errorf("tls provider: self-signed certificate is not currently valid")
	}
	if err := cert.CheckSignature(cert.SignatureAlgorithm, cert.RawTBSCertificate, cert.Signature); err != nil {
		return fmt.Errorf("tls provider: self-signed signature is invalid: %w", err)
	}
	hasExtUsage := func(usage x509.ExtKeyUsage) bool {
		if len(cert.ExtKeyUsage) == 0 {
			// RFC 5280: an absent EKU extension means unrestricted usage.
			return true
		}
		for _, u := range cert.ExtKeyUsage {
			if u == usage || u == x509.ExtKeyUsageAny {
				return true
			}
		}
		return false
	}
	if client {
		if !hasExtUsage(x509.ExtKeyUsageClientAuth) && !hasExtUsage(x509.ExtKeyUsageServerAuth) {
			return fmt.Errorf("tls provider: certificate has no client-auth usage")
		}
	} else if !hasExtUsage(x509.ExtKeyUsageServerAuth) {
		return fmt.Errorf("tls provider: certificate has no server-auth usage")
	}
	if cert.KeyUsage != 0 && cert.KeyUsage&x509.KeyUsageDigitalSignature == 0 {
		return fmt.Errorf("tls provider: certificate lacks digital-signature key usage")
	}
	return nil
}

// CurrentCertPool returns the current trusted CA pool.
func (p *DynamicTLSProvider) CurrentCertPool() *x509.CertPool {
	st := p.state.Load()
	if st == nil {
		return nil
	}
	return st.rootPool
}

// CurrentKeyringView returns a copy of the current trust view, if any.
func (p *DynamicTLSProvider) CurrentKeyringView() *KeyringView {
	st := p.state.Load()
	if st == nil || st.view == nil {
		return nil
	}
	view := *st.view
	view.Leaves = append([]KeyringLeaf(nil), st.view.Leaves...)
	view.SelfSignedCerts = make(map[string]string, len(st.view.SelfSignedCerts))
	for k, v := range st.view.SelfSignedCerts {
		view.SelfSignedCerts[k] = v
	}
	return &view
}
