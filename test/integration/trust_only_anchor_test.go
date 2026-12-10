package integration

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"net"
	"sync"
	"testing"
	"time"

	raft "github.com/disaster37/go-raft"
	"github.com/disaster37/go-raft/config"
	"github.com/disaster37/go-raft/fsm"
	"github.com/disaster37/go-raft/keyring"
	"github.com/disaster37/go-raft/pki"
	"github.com/disaster37/go-raft/transport"
)

type trustGateControl struct {
	mu          sync.Mutex
	allowStaged bool
	allowActive bool
}

func (c *trustGateControl) setStaged(allow bool) {
	c.mu.Lock()
	c.allowStaged = allow
	c.mu.Unlock()
}

func (c *trustGateControl) setActive(allow bool) {
	c.mu.Lock()
	c.allowActive = allow
	c.mu.Unlock()
}

func (c *trustGateControl) allowed(phase keyring.RotationPhase) bool {
	c.mu.Lock()
	defer c.mu.Unlock()
	switch phase {
	case keyring.PhaseStaged:
		return c.allowStaged
	case keyring.PhaseActiveDual:
		return c.allowActive
	default:
		return true
	}
}

type trustPhaseGate struct {
	inner   keyring.TransitionGate
	control *trustGateControl
}

func (g *trustPhaseGate) KeyringInstalled(ctx context.Context, kr *keyring.TLSKeyring, digest string) (bool, error) {
	if !g.control.allowed(kr.Phase()) {
		return false, nil
	}
	return g.inner.KeyringInstalled(ctx, kr, digest)
}

func legacyAndManagedKeys(t *testing.T) (*keyring.TLSKeyring, *pki.MintingCA, *pki.MintingCA, []byte) {
	t.Helper()
	legacyCA, err := pki.NewMintingCA("legacy-ca", "legacy-org", time.Hour)
	if err != nil {
		t.Fatal(err)
	}
	legacyPEM, _, err := legacyCA.EncodePEM()
	if err != nil {
		t.Fatal(err)
	}
	anchor, err := keyring.NewTrustOnlyKeyFromCAPEM(legacyPEM)
	if err != nil {
		t.Fatal(err)
	}
	full, err := keyring.GenerateTLSKeyWithGoca(config.PKIModeSharedCA, "managed-ca", "managed-org", nil, nil, time.Hour, nil, time.Now())
	if err != nil {
		t.Fatal(err)
	}
	managedCA, err := pki.NewMintingCAFromPEM(full.CertPEM, []byte(full.KeyPEM), time.Hour)
	if err != nil {
		t.Fatal(err)
	}
	kr := &keyring.TLSKeyring{Keys: []*keyring.TLSKey{anchor, full}, ActiveKeyID: anchor.ID, Term: 1}
	if err := kr.Validate(); err != nil {
		t.Fatal(err)
	}
	return kr, legacyCA, managedCA, full.CertPEM
}

func clientTLSConfig(t *testing.T, provider *transport.DynamicTLSProvider, certPEM, keyPEM, caPEM []byte) *tls.Config {
	t.Helper()
	clientCert, err := tls.X509KeyPair(certPEM, keyPEM)
	if err != nil {
		t.Fatal(err)
	}
	pool := x509.NewCertPool()
	if !pool.AppendCertsFromPEM(caPEM) {
		t.Fatal("no CA certificate")
	}
	view := provider.CurrentKeyringView()
	if view == nil || len(view.Presentation.Certificate) == 0 {
		t.Fatal("no presentation certificate")
	}
	serverCert, err := x509.ParseCertificate(view.Presentation.Certificate[0])
	if err != nil {
		t.Fatal(err)
	}
	serverName := ""
	if len(serverCert.DNSNames) > 0 {
		serverName = serverCert.DNSNames[0]
	} else if len(serverCert.IPAddresses) > 0 {
		serverName = serverCert.IPAddresses[0].String()
	} else {
		t.Fatal("presentation certificate has no SAN")
	}
	return &tls.Config{
		Certificates: []tls.Certificate{clientCert},
		RootCAs:      pool,
		ServerName:   serverName,
		MinVersion:   tls.VersionTLS12,
	}
}

// probeHandshake performs one fresh mTLS handshake against the node's live
// provider. It returns the server-side result, which is where client
// certificate trust is enforced.
func probeHandshake(t *testing.T, provider *transport.DynamicTLSProvider, clientCfg *tls.Config) error {
	t.Helper()
	clientConn, serverConn := net.Pipe()
	deadline := time.Now().Add(5 * time.Second)
	_ = clientConn.SetDeadline(deadline)
	_ = serverConn.SetDeadline(deadline)
	server := tls.Server(serverConn, provider.ServerTLSConfig())
	client := tls.Client(clientConn, clientCfg)
	done := make(chan error, 1)
	go func() { done <- server.Handshake() }()
	_ = client.Handshake()
	err := <-done
	_ = clientConn.Close()
	_ = serverConn.Close()
	return err
}

func TestTrustOnlyAnchorAcceptedBeforePruneRejectedAfter(t *testing.T) {
	kr, legacyCA, managedCA, managedCAPEM := legacyAndManagedKeys(t)
	store := newFakeKeyringStore("cluster-a")
	store.kr = kr.Clone()
	store.bootstrapToken = "token"
	store.bootstrapState = "claimed"

	control := &trustGateControl{}
	nodes := newStoreCluster(t, 3, 3, store, func(_ int, cfg *config.Config, opts *raft.NodeOptions) {
		if err := pki.WriteBootstrapIntent(cfg.Dir, &pki.BootstrapIntent{
			ClusterID:      "cluster-a",
			BootstrapToken: "token",
			CreatedAt:      time.Now(),
		}); err != nil {
			t.Fatal(err)
		}
		cfg.TLS.RotationPeriod = time.Hour
		opts.ConfigureRotator = func(rc *keyring.RotatorConfig) {
			rc.Gate = &trustPhaseGate{inner: rc.Gate, control: control}
		}
	})
	leader := leaderOf(t, nodes)

	staged := waitForKeyringPhase(t, leader, keyring.PhaseStaged, 30*time.Second)
	if len(staged.Keys) != 2 || !staged.Keys[0].TrustOnly {
		t.Fatalf("staged keyring = %+v", staged)
	}
	envelope, ok := leader.node.FSM().(*fsm.EnvelopeFSM)
	if !ok {
		t.Fatal("unexpected FSM type")
	}
	seeded := envelope.Keyring()
	if seeded == nil || seeded.Phase() != keyring.PhaseStaged {
		t.Fatalf("FSM was not seeded from the preloaded keyring: %+v", seeded)
	}
	view := leader.node.TLSProvider().CurrentKeyringView()
	if view == nil {
		t.Fatal("no keyring view")
	}
	for _, leaf := range view.Leaves {
		if leaf.KeyID == staged.Keys[0].ID {
			t.Fatal("trust-only anchor was added as a presentation leaf")
		}
	}

	legacyCert, legacyKey, err := legacyCA.IssuePeerCertificate("legacy-client", "legacy-org", nil, nil, time.Hour)
	if err != nil {
		t.Fatal(err)
	}
	legacyCfg := clientTLSConfig(t, leader.node.TLSProvider(), legacyCert, legacyKey, managedCAPEM)
	if err := probeHandshake(t, leader.node.TLSProvider(), legacyCfg); err != nil {
		t.Fatalf("legacy leaf was rejected while the anchor was STAGED: %v", err)
	}

	control.setStaged(true)
	active := waitForKeyringPhase(t, leader, keyring.PhaseActiveDual, 30*time.Second)
	if active.ActiveKeyID == staged.Keys[0].ID || !active.PendingKey().TrustOnly {
		t.Fatalf("active-dual = %+v", active)
	}
	activeLegacy := clientTLSConfig(t, leader.node.TLSProvider(), legacyCert, legacyKey, managedCAPEM)
	if err := probeHandshake(t, leader.node.TLSProvider(), activeLegacy); err != nil {
		t.Fatalf("legacy leaf was rejected in ACTIVE_DUAL: %v", err)
	}

	control.setActive(true)
	settled := waitForKeyringPhase(t, leader, keyring.PhaseStable, 30*time.Second)
	if settled.Term <= active.Term || len(settled.Keys) != 1 || settled.Keys[0].TrustOnly {
		t.Fatalf("settled = %+v", settled)
	}
	prunedLegacy := clientTLSConfig(t, leader.node.TLSProvider(), legacyCert, legacyKey, managedCAPEM)
	if err := probeHandshake(t, leader.node.TLSProvider(), prunedLegacy); err == nil {
		t.Fatal("legacy leaf was accepted after the anchor was pruned")
	}

	managedCert, managedKey, err := managedCA.IssueClientCertificate("managed-client", "managed-org", time.Hour)
	if err != nil {
		t.Fatal(err)
	}
	managedCfg := clientTLSConfig(t, leader.node.TLSProvider(), managedCert, managedKey, managedCAPEM)
	if err := probeHandshake(t, leader.node.TLSProvider(), managedCfg); err != nil {
		t.Fatalf("managed leaf was rejected after prune: %v", err)
	}
}
