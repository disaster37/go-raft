package integration

import (
	"crypto/tls"
	"crypto/x509"
	"fmt"
	"net"
	"testing"
	"time"

	raft "github.com/disaster37/go-raft"
	"github.com/disaster37/go-raft/config"
	"github.com/disaster37/go-raft/keyring"
	"github.com/disaster37/go-raft/pki"
	"github.com/disaster37/go-raft/testutil"
)

// Task 4 item 9: SharedCA -> self-signed -> SharedCA through one-pod-at-a-time
// rolling reconfiguration. Every phase must keep a fresh full mesh, accept
// writes, restore an empty PVC, and eventually reject the pruned credentials.
func TestTask4OnlinePKIMigration(t *testing.T) {
	for _, backend := range task4Backends {
		t.Run(string(backend), func(t *testing.T) {
			runOnlinePKIMigration(t, backend)
		})
	}
}

func waitForActivePKIMode(t *testing.T, nodes []*testNode, mode config.PKIMode, minTerm uint64, timeout time.Duration) *keyring.TLSKeyring {
	t.Helper()
	deadline := time.Now().Add(timeout)
	for time.Now().Before(deadline) {
		all := true
		var active *keyring.TLSKeyring
		for _, n := range nodes {
			if n == nil || n.node == nil || n.node.KeyringManager() == nil {
				all = false
				break
			}
			kr := n.node.KeyringManager().CurrentKeyring()
			if kr == nil || kr.Phase() != keyring.PhaseStable || kr.Term <= minTerm {
				all = false
				break
			}
			key := kr.GetActive()
			if key == nil || config.PKIMode(key.PKIMode) != mode || n.node.KeyringManager().InstallError() != "" {
				all = false
				break
			}
			active = kr
		}
		if all && active != nil {
			return active
		}
		time.Sleep(20 * time.Millisecond)
	}
	t.Fatalf("cluster did not settle on %s keyrings above term %d", mode, minTerm)
	return nil
}

func runOnlinePKIMigration(t *testing.T, backend config.StorageBackendType) {
	t.Helper()
	clock := testutil.NewFakeClock(time.Now())
	nodes, store, source := newTask4Cluster(t, config.PKIModeSharedCA, backend, 3, true, func(_ int, _ *config.Config, opts *raft.NodeOptions) {
		opts.ConfigureRotator = func(rc *keyring.RotatorConfig) {
			rc.NowFunc = clock.Now
		}
	})
	clusterID := startTask4Desired(t, nodes, source, peersFor(nodes))
	applyKey(t, leaderOf(t, nodes), "migration", "shared-ca", "present")
	waitForKV(t, nodes, "migration", "shared-ca", "present", 20*time.Second)

	// Roll every pod to the self-signed configuration while the replicated
	// keyring is still SharedCA. Mixed configuration must stay fully connected.
	for i, n := range nodes {
		n.cfg.TLS.PKIMode = config.PKIModeSelfSigned
		closeNode(t, n)
		restartAndWait(t, n, 60*time.Second)
		waitForAllNodesPhase(t, nodes, keyring.PhaseStable, 60*time.Second)
		assertFullMeshTLS(t, nodes)
		assertConverged(t, nodes, peersFor(nodes), clusterID, 60*time.Second)
		applyKey(t, leaderOf(t, nodes), "migration", fmt.Sprintf("forward-%d", i), "ok")
		waitForKV(t, nodes, "migration", fmt.Sprintf("forward-%d", i), "ok", 20*time.Second)
	}
	before := waitForNodePhase(t, leaderOf(t, nodes), keyring.PhaseStable, 30*time.Second)
	if key := before.GetActive(); key == nil || config.PKIMode(key.PKIMode) != config.PKIModeSharedCA {
		t.Fatalf("rolling config switch changed the keyring before rotation: %+v", key)
	}

	// Empty PVC in the mixed configuration/keyring state.
	replaced := firstFollower(t, nodes)
	closeNode(t, replaced)
	wipeNodeState(t, replaced)
	restartTestNode(t, replaced)
	waitClusterReady(t, []*testNode{replaced}, 90*time.Second)
	waitForKV(t, []*testNode{replaced}, "migration", "shared-ca", "present", 30*time.Second)
	assertConverged(t, nodes, peersFor(nodes), clusterID, 60*time.Second)

	// The next rotation generates a self-signed key and prunes the old CA.
	clock.Advance(2 * time.Hour)
	selfSigned := waitForActivePKIMode(t, nodes, config.PKIModeSelfSigned, before.Term, 120*time.Second)
	applyKey(t, leaderOf(t, nodes), "migration", "self-signed", "present")
	waitForKV(t, nodes, "migration", "self-signed", "present", 20*time.Second)
	assertFullMeshTLS(t, nodes)
	assertPrunedCredentialsRejected(t, before.GetActive(), leaderOf(t, nodes))
	assertConverged(t, nodes, peersFor(nodes), clusterID, 60*time.Second)

	// Roll back to the SharedCA configuration one pod at a time, then rotate
	// back to a SharedCA key.
	for i, n := range nodes {
		n.cfg.TLS.PKIMode = config.PKIModeSharedCA
		closeNode(t, n)
		restartAndWait(t, n, 60*time.Second)
		waitForAllNodesPhase(t, nodes, keyring.PhaseStable, 60*time.Second)
		assertFullMeshTLS(t, nodes)
		assertConverged(t, nodes, peersFor(nodes), clusterID, 60*time.Second)
		applyKey(t, leaderOf(t, nodes), "migration", fmt.Sprintf("reverse-%d", i), "ok")
		waitForKV(t, nodes, "migration", fmt.Sprintf("reverse-%d", i), "ok", 20*time.Second)
	}
	clock.Advance(2 * time.Hour)
	shared := waitForActivePKIMode(t, nodes, config.PKIModeSharedCA, selfSigned.Term, 120*time.Second)
	if shared.Term <= selfSigned.Term {
		t.Fatalf("reverse rotation did not advance: %d <= %d", shared.Term, selfSigned.Term)
	}
	applyKey(t, leaderOf(t, nodes), "migration", "shared-ca-final", "present")
	waitForKV(t, nodes, "migration", "shared-ca-final", "present", 20*time.Second)
	assertFullMeshTLS(t, nodes)
	assertPrunedCredentialsRejected(t, selfSigned.GetActive(), leaderOf(t, nodes))
	assertConverged(t, nodes, peersFor(nodes), clusterID, 60*time.Second)
	if got := store.claims(); got != 1 {
		t.Fatalf("migration performed another bootstrap claim: %d", got)
	}
}

// assertPrunedCredentialsRejected dials a live member with the old key's
// credentials. The current trust pool must reject the pruned key.
func assertPrunedCredentialsRejected(t *testing.T, old *keyring.TLSKey, target *testNode) {
	t.Helper()
	if old == nil {
		t.Fatal("missing old key")
	}
	host, _, err := net.SplitHostPort(target.addr)
	if err != nil {
		t.Fatal(err)
	}
	var (
		cert tls.Certificate
		pool *x509.CertPool
	)
	switch config.PKIMode(old.PKIMode) {
	case config.PKIModeSharedCA:
		ca, err := pki.NewMintingCAFromPEM(old.CertPEM, []byte(old.KeyPEM), time.Hour)
		if err != nil {
			t.Fatalf("load old CA: %v", err)
		}
		certPEM, keyPEM, err := ca.IssuePeerCertificate("probe", "probe", []string{host}, []net.IP{net.ParseIP(host)}, time.Hour)
		if err != nil {
			t.Fatalf("issue old-CA probe: %v", err)
		}
		cert, err = tls.X509KeyPair(certPEM, keyPEM)
		if err != nil {
			t.Fatal(err)
		}
		pool = ca.CertPool()
	case config.PKIModeSelfSigned:
		cert, err = tls.X509KeyPair(old.CertPEM, []byte(old.KeyPEM))
		if err != nil {
			t.Fatalf("parse old self-signed pair: %v", err)
		}
		parsed, err := pki.ParsePEMCert(old.CertPEM)
		if err != nil {
			t.Fatal(err)
		}
		pool = x509.NewCertPool()
		pool.AddCert(parsed)
	default:
		t.Fatalf("unsupported old key mode %q", old.PKIMode)
	}
	cfg := &tls.Config{
		Certificates: []tls.Certificate{cert},
		RootCAs:      pool,
		ServerName:   host,
		MinVersion:   tls.VersionTLS12,
	}
	dialer := &net.Dialer{Timeout: 5 * time.Second}
	if conn, err := tls.DialWithDialer(dialer, "tcp", target.addr, cfg); err == nil {
		_ = conn.Close()
		t.Fatalf("pruned %s credentials were still accepted by %s", old.PKIMode, target.addr)
	}
}
