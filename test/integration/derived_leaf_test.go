package integration

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"encoding/pem"
	"net"
	"os"
	"path/filepath"
	"testing"
	"time"

	raft "github.com/disaster37/go-raft"
	"github.com/disaster37/go-raft/config"
	"github.com/disaster37/go-raft/pki"
	"github.com/disaster37/go-raft/testutil"
)

func readCACert(t *testing.T, dir string) *x509.Certificate {
	t.Helper()
	raw, err := os.ReadFile(filepath.Join(dir, "tls", "ca.crt"))
	if err != nil {
		t.Fatalf("read ca.crt: %v", err)
	}
	cert, err := pki.ParsePEMCert(raw)
	if err != nil {
		t.Fatalf("parse ca.crt: %v", err)
	}
	return cert
}

func assertLeafPEMForCA(t *testing.T, dir string, ca *x509.Certificate) {
	t.Helper()
	raw, err := os.ReadFile(filepath.Join(dir, "tls", pki.LeafFileName))
	if err != nil {
		t.Fatalf("read leaf.pem: %v", err)
	}
	pair, err := tls.X509KeyPair(raw, raw)
	if err != nil {
		t.Fatalf("leaf.pem is not a valid pair: %v", err)
	}
	cert, err := x509.ParseCertificate(pair.Certificate[0])
	if err != nil {
		t.Fatal(err)
	}
	if cert.CheckSignatureFrom(ca) != nil {
		t.Fatal("leaf.pem is not signed by the selected replicated CA")
	}
	if cert.Subject.CommonName != "node-0" {
		t.Fatalf("leaf CN = %q", cert.Subject.CommonName)
	}
}

// TestNodeStartRepairsTornLegacyPairBeforeBootstrap exercises the
// non-preloaded setupTLS path: a crash between the legacy certificate and key
// writes must not wedge startup.
func TestNodeStartRepairsTornLegacyPairBeforeBootstrap(t *testing.T) {
	dir := t.TempDir()
	tlsDir := filepath.Join(dir, "tls")
	if err := os.MkdirAll(tlsDir, 0o700); err != nil {
		t.Fatal(err)
	}
	ca, err := pki.NewMintingCA("raft-ca", "test-org", 365*24*time.Hour)
	if err != nil {
		t.Fatal(err)
	}
	caPEM, caKeyPEM, err := ca.EncodePEM()
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(tlsDir, "ca.crt"), caPEM, 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(tlsDir, "ca.key"), caKeyPEM, 0o600); err != nil {
		t.Fatal(err)
	}
	hostname, _ := os.Hostname()
	dns := []string{hostname, "localhost"}
	ips := []net.IP{net.ParseIP("127.0.0.1")}
	_, oldKey, err := ca.IssuePeerCertificate("node-0", "test-org", dns, ips, time.Hour)
	if err != nil {
		t.Fatal(err)
	}
	newCert, _, err := ca.IssuePeerCertificate("node-0", "test-org", dns, ips, time.Hour)
	if err != nil {
		t.Fatal(err)
	}
	// Torn legacy pair: the certificate is newer than the key.
	if err := os.WriteFile(filepath.Join(tlsDir, pki.LegacyCertFileName), newCert, 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(tlsDir, pki.LegacyKeyFileName), oldKey, 0o600); err != nil {
		t.Fatal(err)
	}

	ln := testutil.FreeListener(t)
	addr := testutil.FreeAddrFromListener(t, ln)
	cfg := config.DefaultConfig()
	cfg.Dir = dir
	cfg.NodeID = "node-0"
	cfg.BindAddr = addr
	cfg.AdvertiseAddr = addr
	cfg.Storage.Backend = config.StorageBackendRaftBoltDB
	cfg.TLS.Enabled = true
	cfg.TLS.PKIMode = config.PKIModeSharedCA
	cfg.TLS.KeyringRotationEnabled = false
	cfg.TLS.Validity = time.Hour
	cfg.TLS.SafetyMargin = time.Minute
	cfg.Autopilot.Enabled = false
	cfg.Join.Interval = 50 * time.Millisecond
	node, err := raft.NewNode(context.Background(), &cfg, raft.NodeOptions{CustomListener: ln, Logger: discardLogger()})
	if err != nil {
		t.Fatalf("NewNode: %v", err)
	}
	t.Cleanup(func() { _ = node.Close() })
	if err := node.Start(context.Background()); err != nil {
		t.Fatalf("Start must repair the torn legacy pair: %v", err)
	}
	ctx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
	defer cancel()
	if err := node.WaitForLeader(ctx); err != nil {
		t.Fatalf("WaitForLeader: %v", err)
	}
	assertLeafPEMForCA(t, dir, ca.CACertificate())
	for _, name := range []string{pki.LegacyCertFileName, pki.LegacyKeyFileName} {
		if _, err := os.Stat(filepath.Join(tlsDir, name)); !os.IsNotExist(err) {
			t.Fatalf("legacy %s was not removed after conversion: %v", name, err)
		}
	}
}

// TestNodeRestartRevalidatesSharedCALeaf covers the Manager.buildView path:
// corrupt, torn, and foreign leaves are cache misses and self-repair on real
// Node.Start.
func TestNodeRestartRevalidatesSharedCALeaf(t *testing.T) {
	nodes := newTestClusterWithConfig(t, 1, 1, true, false, nil)
	n := nodes[0]
	nodeDir := n.dir
	ca := readCACert(t, nodeDir)
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()
	if err := n.node.WaitForCleanState(ctx); err != nil {
		t.Fatalf("initial clean state: %v", err)
	}
	assertLeafPEMForCA(t, nodeDir, ca)
	clusterID := captureClusterIDs(t, nodes)

	corruptPath := filepath.Join(nodeDir, "tls", pki.LeafFileName)
	if err := os.WriteFile(corruptPath, []byte("corrupt leaf"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := n.node.Close(); err != nil {
		t.Fatal(err)
	}
	restartTestNode(t, n)
	if err := n.node.WaitForCleanState(ctx); err != nil {
		t.Fatalf("clean state after corrupt leaf: %v", err)
	}
	assertLeafPEMForCA(t, nodeDir, ca)

	// Simulate a newer leaf written against a different CA than the selected
	// replicated keyring.
	foreign, err := pki.NewMintingCA("foreign", "org", 365*24*time.Hour)
	if err != nil {
		t.Fatal(err)
	}
	foreignCert, foreignKey, err := foreign.IssuePeerCertificate("node-0", "org", []string{"localhost"}, []net.IP{net.ParseIP("127.0.0.1")}, time.Hour)
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(corruptPath, append(append([]byte(nil), foreignCert...), foreignKey...), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := n.node.Close(); err != nil {
		t.Fatal(err)
	}
	restartTestNode(t, n)
	if err := n.node.WaitForCleanState(ctx); err != nil {
		t.Fatalf("clean state after foreign leaf: %v", err)
	}
	assertLeafPEMForCA(t, nodeDir, ca)

	// A torn legacy pair with no leaf cache is migration input only and must
	// be replaced, not reused. Pair the selected CA certificate with a key
	// that does not match it.
	leafRaw, err := os.ReadFile(corruptPath)
	if err != nil {
		t.Fatal(err)
	}
	leafPair, err := tls.X509KeyPair(leafRaw, leafRaw)
	if err != nil {
		t.Fatal(err)
	}
	newCert := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: leafPair.Certificate[0]})
	oldKey := foreignKey
	if err := os.Remove(corruptPath); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(nodeDir, "tls", pki.LegacyCertFileName), newCert, 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(nodeDir, "tls", pki.LegacyKeyFileName), oldKey, 0o600); err != nil {
		t.Fatal(err)
	}
	if err := n.node.Close(); err != nil {
		t.Fatal(err)
	}
	restartTestNode(t, n)
	if err := n.node.WaitForCleanState(ctx); err != nil {
		t.Fatalf("clean state after torn legacy pair: %v", err)
	}
	assertLeafPEMForCA(t, nodeDir, ca)
	for _, name := range []string{pki.LegacyCertFileName, pki.LegacyKeyFileName} {
		if _, err := os.Stat(filepath.Join(nodeDir, "tls", name)); !os.IsNotExist(err) {
			t.Fatalf("legacy %s survived conversion: %v", name, err)
		}
	}
	if got := captureClusterIDs(t, nodes); got != clusterID {
		t.Fatalf("cluster identity changed: %q != %q", got, clusterID)
	}
}
