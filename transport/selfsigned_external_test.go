package transport_test

import (
	"crypto/rand"
	"crypto/rsa"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/pem"
	"math/big"
	"net"
	"testing"
	"time"

	"github.com/disaster37/go-raft/config"
	"github.com/disaster37/go-raft/keyring"
	"github.com/disaster37/go-raft/pki"
	"github.com/disaster37/go-raft/transport"
)

func selfSignedView(t *testing.T, key *keyring.TLSKey, trusted ...*keyring.TLSKey) transport.KeyringView {
	t.Helper()
	leaf, err := tls.X509KeyPair(key.CertPEM, []byte(key.KeyPEM))
	if err != nil {
		t.Fatal(err)
	}
	certs := make(map[string]string)
	all := []transport.KeyringLeaf{{KeyID: key.ID, PKIMode: key.PKIMode, Cert: leaf}}
	parsed, err := key.ParseCert()
	if err != nil {
		t.Fatal(err)
	}
	certs[string(parsed.Raw)] = key.ID
	for _, trustedKey := range trusted {
		parsed, err := trustedKey.ParseCert()
		if err != nil {
			t.Fatal(err)
		}
		certs[string(parsed.Raw)] = trustedKey.ID
	}
	return transport.KeyringView{
		Presentation:      leaf,
		PresentationKeyID: key.ID,
		Leaves:            all,
		CAPool:            x509.NewCertPool(),
		SelfSignedCerts:   certs,
		SelfSigned:        true,
		ClientAuth:        true,
	}
}

func startProviderServer(t *testing.T, provider *transport.DynamicTLSProvider) (string, func()) {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	done := make(chan struct{})
	go func() {
		defer close(done)
		conn, err := ln.Accept()
		if err != nil {
			return
		}
		defer conn.Close()
		tlsConn := tls.Server(conn, provider.ServerTLSConfig())
		_ = tlsConn.Handshake()
	}()
	return ln.Addr().String(), func() {
		_ = ln.Close()
		<-done
	}
}

func dialProvider(t *testing.T, provider *transport.DynamicTLSProvider, addr, serverName string) error {
	t.Helper()
	conn, err := tls.Dial("tcp", addr, provider.DialTLSConfig(serverName))
	if err != nil {
		return err
	}
	return conn.Close()
}

func TestSelfSignedVerificationIsPinnedNotSANBound(t *testing.T) {
	key, err := keyring.GenerateTLSKeyWithGoca(config.PKIModeSelfSigned, "raft-random", "org", nil, nil, time.Hour, nil, time.Now())
	if err != nil {
		t.Fatal(err)
	}
	view := selfSignedView(t, key)
	serverProvider := transport.NewDynamicTLSProvider(tls.Certificate{}, nil, nil, true)
	serverProvider.UpdateKeyringViewV2(view)
	clientProvider := transport.NewDynamicTLSProvider(tls.Certificate{}, nil, nil, true)
	clientProvider.UpdateKeyringViewV2(view)

	addr, stop := startProviderServer(t, serverProvider)
	defer stop()
	if err := dialProvider(t, clientProvider, addr, "pod-0.example.svc"); err != nil {
		t.Fatalf("self-signed exact pinning should ignore DNS SANs: %v", err)
	}
}

func TestSelfSignedRejectsUnknownAndExpiredCertificates(t *testing.T) {
	key, err := keyring.GenerateTLSKeyWithGoca(config.PKIModeSelfSigned, "known", "org", nil, nil, time.Hour, nil, time.Now())
	if err != nil {
		t.Fatal(err)
	}
	unknown, err := keyring.GenerateTLSKeyWithGoca(config.PKIModeSelfSigned, "unknown", "org", nil, nil, time.Hour, nil, time.Now())
	if err != nil {
		t.Fatal(err)
	}
	serverProvider := transport.NewDynamicTLSProvider(tls.Certificate{}, nil, nil, true)
	serverProvider.UpdateKeyringViewV2(selfSignedView(t, key))
	clientProvider := transport.NewDynamicTLSProvider(tls.Certificate{}, nil, nil, true)
	clientProvider.UpdateKeyringViewV2(selfSignedView(t, unknown))

	addr, stop := startProviderServer(t, serverProvider)
	defer stop()
	if err := dialProvider(t, clientProvider, addr, "pod-0"); err == nil {
		t.Fatal("unknown self-signed certificate was trusted")
	}

	expired := generateExpiredSelfSigned(t)
	expiredView := expiredKeyView(t, expired)
	expiredServer := transport.NewDynamicTLSProvider(tls.Certificate{}, nil, nil, true)
	expiredServer.UpdateKeyringViewV2(expiredView)
	expiredClient := transport.NewDynamicTLSProvider(tls.Certificate{}, nil, nil, true)
	expiredClient.UpdateKeyringViewV2(expiredView)
	addr2, stop2 := startProviderServer(t, expiredServer)
	defer stop2()
	if err := dialProvider(t, expiredClient, addr2, "pod-0"); err == nil {
		t.Fatal("expired self-signed certificate was trusted")
	}
}

func TestMixedSelfSignedAndSharedCA(t *testing.T) {
	ca, err := pki.NewMintingCA("ca", "org", time.Hour)
	if err != nil {
		t.Fatal(err)
	}
	certPEM, keyPEM, err := ca.IssuePeerCertificate("shared", "org", []string{"shared.example"}, []net.IP{net.ParseIP("127.0.0.1")}, time.Hour)
	if err != nil {
		t.Fatal(err)
	}
	sharedLeaf, err := tls.X509KeyPair(certPEM, keyPEM)
	if err != nil {
		t.Fatal(err)
	}
	selfKey, err := keyring.GenerateTLSKeyWithGoca(config.PKIModeSelfSigned, "self", "org", nil, nil, time.Hour, nil, time.Now())
	if err != nil {
		t.Fatal(err)
	}
	selfLeaf, err := tls.X509KeyPair(selfKey.CertPEM, []byte(selfKey.KeyPEM))
	if err != nil {
		t.Fatal(err)
	}
	parsedSelf, _ := selfKey.ParseCert()
	caPool := ca.CertPool()
	mixed := transport.KeyringView{
		Presentation:      selfLeaf,
		PresentationKeyID: selfKey.ID,
		Leaves: []transport.KeyringLeaf{
			{KeyID: selfKey.ID, PKIMode: selfKey.PKIMode, Cert: selfLeaf},
			{KeyID: "shared", PKIMode: string(config.PKIModeSharedCA), Cert: sharedLeaf},
		},
		CAPool:          caPool,
		SelfSignedCerts: map[string]string{string(parsedSelf.Raw): selfKey.ID},
		SelfSigned:      true,
		ClientAuth:      true,
	}
	mixedProvider := transport.NewDynamicTLSProvider(tls.Certificate{}, nil, nil, true)
	mixedProvider.UpdateKeyringViewV2(mixed)

	selfServer := transport.NewDynamicTLSProvider(tls.Certificate{}, nil, nil, true)
	selfServer.UpdateKeyringViewV2(mixed)
	addr, stop := startProviderServer(t, selfServer)
	defer stop()
	if err := dialProvider(t, mixedProvider, addr, "ignored.example"); err != nil {
		t.Fatalf("mixed view failed to dial self-signed peer: %v", err)
	}

	sharedOnly := transport.KeyringView{
		Presentation:      sharedLeaf,
		PresentationKeyID: "shared",
		Leaves: []transport.KeyringLeaf{
			{KeyID: "shared", PKIMode: string(config.PKIModeSharedCA), Cert: sharedLeaf},
			{KeyID: selfKey.ID, PKIMode: selfKey.PKIMode, Cert: selfLeaf},
		},
		CAPool:          caPool,
		SelfSignedCerts: map[string]string{string(parsedSelf.Raw): selfKey.ID},
		SelfSigned:      true,
		ClientAuth:      true,
	}
	sharedServer := transport.NewDynamicTLSProvider(tls.Certificate{}, nil, nil, true)
	sharedServer.UpdateKeyringViewV2(sharedOnly)
	addr2, stop2 := startProviderServer(t, sharedServer)
	defer stop2()
	if err := dialProvider(t, mixedProvider, addr2, "shared.example"); err != nil {
		t.Fatalf("mixed view failed to dial SharedCA peer: %v", err)
	}
}

func generateExpiredSelfSigned(t *testing.T) *keyring.TLSKey {
	t.Helper()
	key, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatal(err)
	}
	template := &x509.Certificate{
		SerialNumber: big.NewInt(time.Now().UnixNano()),
		Subject:      pkix.Name{CommonName: "expired"},
		NotBefore:    time.Now().Add(-2 * time.Hour),
		NotAfter:     time.Now().Add(-time.Hour),
		KeyUsage:     x509.KeyUsageDigitalSignature,
		ExtKeyUsage:  []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth, x509.ExtKeyUsageClientAuth},
	}
	der, err := x509.CreateCertificate(rand.Reader, template, template, &key.PublicKey, key)
	if err != nil {
		t.Fatal(err)
	}
	certPEM := pemEncodeCert(der)
	keyPEM := pemEncodeKey(key)
	return &keyring.TLSKey{ID: "expired", PKIMode: string(config.PKIModeSelfSigned), CertPEM: certPEM, KeyPEM: string(keyPEM)}
}

func pemEncodeCert(der []byte) []byte {
	return pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der})
}

func pemEncodeKey(key *rsa.PrivateKey) []byte {
	return pem.EncodeToMemory(&pem.Block{Type: "RSA PRIVATE KEY", Bytes: x509.MarshalPKCS1PrivateKey(key)})
}

func expiredKeyView(t *testing.T, key *keyring.TLSKey) transport.KeyringView {
	t.Helper()
	leaf, err := tls.X509KeyPair(key.CertPEM, []byte(key.KeyPEM))
	if err != nil {
		t.Fatal(err)
	}
	parsed, err := key.ParseCert()
	if err != nil {
		t.Fatal(err)
	}
	return transport.KeyringView{
		Presentation:      leaf,
		PresentationKeyID: key.ID,
		Leaves:            []transport.KeyringLeaf{{KeyID: key.ID, PKIMode: key.PKIMode, Cert: leaf}},
		CAPool:            x509.NewCertPool(),
		SelfSignedCerts:   map[string]string{string(parsed.Raw): key.ID},
		SelfSigned:        true,
		ClientAuth:        true,
	}
}
