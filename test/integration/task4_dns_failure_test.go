package integration

import (
	"context"
	"crypto/tls"
	"errors"
	"net"
	"os"
	"path/filepath"
	"slices"
	"sync"
	"testing"
	"time"

	hraft "github.com/hashicorp/raft"
	"golang.org/x/net/dns/dnsmessage"

	raft "github.com/disaster37/go-raft"
	"github.com/disaster37/go-raft/config"
	"github.com/disaster37/go-raft/pki"
	"github.com/disaster37/go-raft/transport"
)

type fakeDNSServer struct {
	ip      net.IP
	addrUDP string
	addrTCP string

	mu              sync.Mutex
	refuseRemaining int
	refuseAll       bool
	delay           time.Duration
	dials           int
}

func (f *fakeDNSServer) dial(ctx context.Context, network, _ string) (net.Conn, error) {
	f.mu.Lock()
	refuse := f.refuseAll || f.refuseRemaining > 0
	if f.refuseRemaining > 0 {
		f.refuseRemaining--
	}
	delay := f.delay
	f.dials++
	f.mu.Unlock()
	if delay > 0 {
		select {
		case <-time.After(delay):
		case <-ctx.Done():
			return nil, ctx.Err()
		}
	}
	if refuse {
		return nil, &net.DNSError{Err: "connection refused", IsTemporary: true}
	}
	switch network {
	case "udp", "udp4", "udp6":
		return net.Dial("udp", f.addrUDP)
	case "tcp", "tcp4", "tcp6":
		return net.Dial("tcp", f.addrTCP)
	default:
		return nil, &net.DNSError{Err: "unsupported network", IsTemporary: true}
	}
}

func (f *fakeDNSServer) dialCount() int {
	f.mu.Lock()
	defer f.mu.Unlock()
	return f.dials
}

func (f *fakeDNSServer) setRefuse(remaining int, all bool) {
	f.mu.Lock()
	f.refuseRemaining = remaining
	f.refuseAll = all
	f.mu.Unlock()
}

func (f *fakeDNSServer) setDelay(d time.Duration) {
	f.mu.Lock()
	f.delay = d
	f.mu.Unlock()
}

func startFakeDNS(t *testing.T) *fakeDNSServer {
	t.Helper()
	server := &fakeDNSServer{ip: net.ParseIP("127.0.0.1")}
	udp, err := net.ListenPacket("udp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	tcp, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		_ = udp.Close()
		t.Fatal(err)
	}
	server.addrUDP = udp.LocalAddr().String()
	server.addrTCP = tcp.Addr().String()
	t.Cleanup(func() {
		_ = udp.Close()
		_ = tcp.Close()
	})
	go serveDNSPackets(udp, server.ip)
	go serveDNSTCP(tcp, server.ip)
	return server
}

func serveDNSPackets(pc net.PacketConn, ip net.IP) {
	buf := make([]byte, 64*1024)
	for {
		n, addr, err := pc.ReadFrom(buf)
		if err != nil {
			return
		}
		if reply, ok := dnsReply(buf[:n], ip); ok {
			_, _ = pc.WriteTo(reply, addr)
		}
	}
}

func serveDNSTCP(ln net.Listener, ip net.IP) {
	for {
		conn, err := ln.Accept()
		if err != nil {
			return
		}
		go func(conn net.Conn) {
			defer conn.Close()
			length := make([]byte, 2)
			if _, err := readFull(conn, length); err != nil {
				return
			}
			size := int(length[0])<<8 | int(length[1])
			if size <= 0 || size > 64*1024 {
				return
			}
			query := make([]byte, size)
			if _, err := readFull(conn, query); err != nil {
				return
			}
			reply, ok := dnsReply(query, ip)
			if !ok {
				return
			}
			framed := append([]byte{byte(len(reply) >> 8), byte(len(reply))}, reply...)
			_, _ = conn.Write(framed)
		}(conn)
	}
}

func readFull(conn net.Conn, buf []byte) (int, error) {
	total := 0
	for total < len(buf) {
		n, err := conn.Read(buf[total:])
		if err != nil {
			return total, err
		}
		total += n
	}
	return total, nil
}

func dnsReply(query []byte, ip net.IP) ([]byte, bool) {
	var message dnsmessage.Message
	if err := message.Unpack(query); err != nil || len(message.Questions) == 0 {
		return nil, false
	}
	question := message.Questions[0]
	reply := dnsmessage.Message{
		Header: dnsmessage.Header{
			ID:       message.ID,
			Response: true,
			RCode:    dnsmessage.RCodeSuccess,
		},
		Questions: message.Questions,
	}
	if question.Type == dnsmessage.TypeA {
		v4 := ip.To4()
		if v4 == nil {
			return nil, false
		}
		reply.Answers = []dnsmessage.Resource{{
			Header: dnsmessage.ResourceHeader{Name: question.Name, Type: dnsmessage.TypeA, Class: dnsmessage.ClassINET, TTL: 30},
			Body:   &dnsmessage.AResource{A: [4]byte{v4[0], v4[1], v4[2], v4[3]}},
		}}
	}
	raw, err := reply.Pack()
	if err != nil {
		return nil, false
	}
	return raw, true
}

func startEchoTLSServer(t *testing.T, provider *transport.DynamicTLSProvider) (string, func()) {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	done := make(chan struct{})
	go func() {
		defer close(done)
		for {
			conn, err := ln.Accept()
			if err != nil {
				return
			}
			go func(conn net.Conn) {
				defer conn.Close()
				tlsConn := tls.Server(conn, provider.ServerTLSConfig())
				if err := tlsConn.Handshake(); err != nil {
					return
				}
				buf := make([]byte, 1)
				if _, err := tlsConn.Read(buf); err == nil {
					_, _ = tlsConn.Write(buf)
				}
			}(conn)
		}
	}()
	return ln.Addr().String(), func() {
		_ = ln.Close()
		<-done
	}
}

// Task 4 item 10: deterministic DNS refusal and delay recovery through the
// retrying stream layer. The resolver fails the first attempts, then the same
// hostname resolves and the fresh full-mesh dial succeeds.
func TestTask4DeterministicDNSDelayAndRefusalRecovery(t *testing.T) {
	ca, err := pki.NewMintingCA("ca", "org", 365*24*time.Hour)
	if err != nil {
		t.Fatal(err)
	}
	certPEM, keyPEM, err := ca.IssuePeerCertificate("node", "org", []string{"task4-dns.test", "localhost"}, []net.IP{net.ParseIP("127.0.0.1")}, time.Hour)
	if err != nil {
		t.Fatal(err)
	}
	leaf, err := tls.X509KeyPair(certPEM, keyPEM)
	if err != nil {
		t.Fatal(err)
	}
	provider := transport.NewDynamicTLSProvider(leaf, ca.CertPool(), ca.CertPool(), true)
	addr, stop := startEchoTLSServer(t, provider)
	defer stop()
	_, port, err := net.SplitHostPort(addr)
	if err != nil {
		t.Fatal(err)
	}

	server := startFakeDNS(t)
	previous := net.DefaultResolver
	net.DefaultResolver = &net.Resolver{PreferGo: true, Dial: server.dial}
	defer func() { net.DefaultResolver = previous }()

	for _, tc := range []struct {
		name      string
		configure func()
	}{
		{"refusal", func() {
			server.setRefuse(0, true)
			time.AfterFunc(200*time.Millisecond, func() { server.setRefuse(0, false) })
		}},
		{"delay", func() { server.setDelay(150 * time.Millisecond) }},
	} {
		t.Run(tc.name, func(t *testing.T) {
			server.setDelay(0)
			server.setRefuse(0, false)
			tc.configure()
			inner, err := transport.NewTLSStreamLayer("127.0.0.1:0", nil, provider)
			if err != nil {
				t.Fatal(err)
			}
			defer inner.Close()
			metrics, registry := newNodeMetricsAndRegistry()
			retrying := transport.NewRetryingStreamLayer(inner, provider, 2*time.Second, 10, 25*time.Millisecond, metrics)
			before := server.dialCount()
			conn, err := retrying.Dial(hraft.ServerAddress(net.JoinHostPort("task4-dns.test", port)), 2*time.Second)
			if err != nil {
				t.Fatalf("dial after DNS %s: %v", tc.name, err)
			}
			_ = conn.Close()
			if server.dialCount() <= before {
				t.Fatalf("resolver was not consulted for the %s case", tc.name)
			}
			if metricValue(t, registry, "raft_dns_resolution_failures_total", nil) == 0 && tc.name == "refusal" {
				t.Fatal("DNS refusal was not counted")
			}
		})
	}
}

// Task 4 item 10: a desired-read failure while a shrink is pending must leave
// the committed configuration and every PVC byte-for-byte unchanged. Healing
// the source then lets the pending shrink complete.
func TestTask4DesiredReadFailureDuringPendingShrink(t *testing.T) {
	nodes, store, source := newTask4Cluster(t, config.PKIModeSharedCA, config.StorageBackendRaftBoltDB, 3, true, func(_ int, cfg *config.Config, _ *raft.NodeOptions) {
		cfg.TLS.KeyringRotationEnabled = false
		cfg.SnapshotInterval = time.Hour
		cfg.SnapshotThreshold = 1 << 20
	})
	clusterID := startTask4Desired(t, nodes, source, peersFor(nodes))
	applyKey(t, leaderOf(t, nodes), "desired-failure", "marker", "present")
	waitForKV(t, nodes, "desired-failure", "marker", "present", 20*time.Second)

	beforeConfig := membershipFingerprint(t, nodes[0])
	beforeFiles := make([]map[string]string, len(nodes))
	for i, n := range nodes {
		beforeFiles[i] = fingerprintTree(t, n.dir)
	}
	source.setPeersAndFail(errors.New("dns lookup refused"), peerForNode(0, nodes[0]), peerForNode(1, nodes[1]))
	time.Sleep(1500 * time.Millisecond)

	if got := membershipFingerprint(t, nodes[0]); !slices.Equal(got, beforeConfig) {
		t.Fatalf("desired-read failure changed membership: %v != %v", got, beforeConfig)
	}
	for i, n := range nodes {
		assertFingerprintEqual(t, beforeFiles[i], fingerprintTree(t, n.dir), "desired-read failure PVC")
		if _, err := os.Stat(filepath.Join(n.dir, "removed.json")); !os.IsNotExist(err) {
			t.Fatalf("desired-read failure tombstoned node %s: %v", n.addr, err)
		}
	}
	waitForKV(t, nodes, "desired-failure", "marker", "present", 20*time.Second)

	source.clearFailure()
	waitNodeConfiguration(t, nodes[:2], 2, 60*time.Second)
	drainRemovedAndClose(t, nodes[2])
	assertConverged(t, nodes[:2], peersFor(nodes[:2]), clusterID, 60*time.Second)
	if got := store.claims(); got != 1 {
		t.Fatalf("pending-shrink recovery performed another bootstrap claim: %d", got)
	}
}
