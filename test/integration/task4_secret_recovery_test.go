package integration

import (
	"context"
	"errors"
	"os"
	"path/filepath"
	"testing"
	"time"

	raft "github.com/disaster37/go-raft"
	"github.com/disaster37/go-raft/config"
	"github.com/disaster37/go-raft/keyring"
	"github.com/disaster37/go-raft/testutil"
)

func firstFollower(t *testing.T, nodes []*testNode) *testNode {
	t.Helper()
	leader := leaderOf(t, nodes)
	for _, n := range nodes {
		if n != nil && n.node != nil && n != leader {
			return n
		}
	}
	t.Fatal("no follower available")
	return nil
}

func removeNodeCache(t *testing.T, n *testNode) {
	t.Helper()
	if err := os.Remove(keyring.CachePath(filepath.Join(n.dir, "tls"))); err != nil && !os.IsNotExist(err) {
		t.Fatalf("remove cache for %s: %v", n.addr, err)
	}
}

func noRotation(_ int, cfg *config.Config, _ *raft.NodeOptions) {
	cfg.TLS.KeyringRotationEnabled = false
}

// Task 4 item 6: Secret NotFound/API outage must be fail-closed. A valid cache
// plus existing Raft state may start; missing cache or state must fail without
// minting a replacement CA/cluster. Cache-newer and Secret-newer selection is
// exercised through a real committed rotation.
func TestTask4SecretUnavailableStartupSelection(t *testing.T) {
	for _, pki := range task4PKIModes {
		t.Run(string(pki), func(t *testing.T) {
			runSecretUnavailableStartup(t, pki)
		})
	}
}

func runSecretUnavailableStartup(t *testing.T, pki config.PKIMode) {
	t.Helper()
	nodes, store, source := newTask4Cluster(t, pki, config.StorageBackendRaftBoltDB, 3, true, noRotation)
	clusterID := startTask4Desired(t, nodes, source, peersFor(nodes))
	claims := store.claims()
	identity := store.clusterIdentity()
	applyKey(t, leaderOf(t, nodes), "secret", "marker", "present")
	waitForKV(t, nodes, "secret", "marker", "present", 20*time.Second)

	target := firstFollower(t, nodes)
	closeNode(t, target)

	// With a valid cache, a read outage leaves the otherwise healthy provider
	// unchanged and the node rejoins from the committed Raft state.
	store.setLoadError(errors.New("apiserver unavailable"))
	restartTestNode(t, target)
	waitClusterReady(t, []*testNode{target}, 30*time.Second)
	waitForKV(t, []*testNode{target}, "secret", "marker", "present", 20*time.Second)
	assertConverged(t, nodes, peersFor(nodes), clusterID, 30*time.Second)
	store.setLoadError(nil)

	// NotFound with a valid cache selects the cache, not a new cluster.
	closeNode(t, target)
	store.setNotFound(true)
	restartTestNode(t, target)
	waitClusterReady(t, []*testNode{target}, 30*time.Second)
	assertConverged(t, nodes, peersFor(nodes), clusterID, 30*time.Second)
	store.setNotFound(false)

	// Missing cache + read outage + existing Raft state must fail closed and
	// never bootstrap or replace identity.
	closeNode(t, target)
	removeNodeCache(t, target)
	store.setLoadError(errors.New("apiserver unavailable"))
	if err := tryRestartNode(target); err == nil {
		t.Fatal("startup with no cache and a Secret API outage unexpectedly succeeded")
	}
	if got := store.claims(); got != claims {
		t.Fatalf("API outage minted a replacement cluster: claims %d != %d", got, claims)
	}
	if got := readClusterID(t, target); got != clusterID {
		t.Fatalf("API outage changed the local cluster identity: %q != %q", got, clusterID)
	}
	store.setLoadError(nil)
	restartTestNode(t, target)
	waitClusterReady(t, []*testNode{target}, 30*time.Second)
	assertConverged(t, nodes, peersFor(nodes), clusterID, 30*time.Second)

	// NotFound + no cache + existing Raft state fails closed as well.
	closeNode(t, target)
	removeNodeCache(t, target)
	store.setNotFound(true)
	if err := tryRestartNode(target); err == nil {
		t.Fatal("startup with no cache and a NotFound Secret unexpectedly succeeded")
	}
	if got := store.claims(); got != claims {
		t.Fatalf("Secret NotFound minted a replacement cluster: claims %d != %d", got, claims)
	}
	store.setNotFound(false)
	restartTestNode(t, target)
	waitClusterReady(t, []*testNode{target}, 30*time.Second)
	assertConverged(t, nodes, peersFor(nodes), clusterID, 30*time.Second)

	if got := store.clusterIdentity(); got.ClusterID != identity.ClusterID || got.Generation != identity.Generation {
		t.Fatalf("cluster identity changed across outages: %+v != %+v", got, identity)
	}
}

// A fresh node with no Raft state and an unreadable Secret must not claim a
// bootstrap identity. This is the "never mint a replacement CA/cluster" guard.
func TestTask4SecretOutageFreshNodeNeverClaims(t *testing.T) {
	for _, mode := range task4PKIModes {
		t.Run(string(mode), func(t *testing.T) {
			nodes, store, _ := newTask4Cluster(t, mode, config.StorageBackendRaftBoltDB, 1, true, nil)
			store.setLoadError(errors.New("apiserver unavailable"))
			if err := tryStartNode(nodes[0]); err == nil {
				t.Fatal("fresh node started through a Secret API outage")
			}
			if got := store.claims(); got != 0 {
				t.Fatalf("fresh outage minted %d bootstrap claims", got)
			}
			if _, err := os.Stat(filepath.Join(nodes[0].dir, "cluster-id")); !os.IsNotExist(err) {
				t.Fatalf("fresh outage wrote a cluster identity: %v", err)
			}
			if kr, _, err := store.LoadKeyring(context.Background()); err == nil || kr != nil {
				t.Fatalf("store unexpectedly has a keyring: kr=%v err=%v", kr, err)
			}
		})
	}
}

// Task 4 item 6: cache-newer and Secret-newer selection, publication
// conflict/outage recovery, and stable identity/generation while the Secret
// fails.
func TestTask4CacheSecretSelectionAndPublicationRecovery(t *testing.T) {
	for _, pki := range task4PKIModes {
		t.Run(string(pki), func(t *testing.T) {
			runCacheSecretSelection(t, pki)
		})
	}
}

func runCacheSecretSelection(t *testing.T, pki config.PKIMode) {
	t.Helper()
	clock := testutil.NewFakeClock(time.Now())
	nodes, store, source := newTask4Cluster(t, pki, config.StorageBackendRaftBoltDB, 3, true, func(_ int, _ *config.Config, opts *raft.NodeOptions) {
		opts.ConfigureRotator = func(rc *keyring.RotatorConfig) {
			rc.NowFunc = clock.Now
		}
	})
	clusterID := startTask4Desired(t, nodes, source, peersFor(nodes))
	claims := store.claims()
	identity := store.clusterIdentity()

	// Publish outage: the committed STAGED state reaches local caches first,
	// and a restarted follower must prefer that newer cache over the older
	// Secret.
	store.setPublishError(errors.New("secret write outage"))
	clock.Advance(2 * time.Hour)
	staged := waitForNodePhase(t, leaderOf(t, nodes), keyring.PhaseStaged, 30*time.Second)
	waitForAllNodesPhase(t, nodes, keyring.PhaseStaged, 30*time.Second)
	target := firstFollower(t, nodes)
	closeNode(t, target)
	restartTestNode(t, target)
	waitClusterReady(t, []*testNode{target}, 30*time.Second)
	kr := waitForKeyringAtLeast(t, target, staged.Term, 30*time.Second)
	if kr.CompareVersion(staged) < 0 {
		t.Fatalf("restarted node selected stale state: %d < %d", kr.Term, staged.Term)
	}
	waitMetric(t, target.registry, "raft_tls_keyring_cache_source", map[string]string{"source": "cache"}, 1, 10*time.Second)

	store.setPublishError(nil)
	waitForAllNodesPhase(t, nodes, keyring.PhaseStable, 90*time.Second)
	assertConverged(t, nodes, peersFor(nodes), clusterID, 60*time.Second)

	// Secret-newer: stop a follower before the next rotation, let the leader
	// publish the newer STAGED bundle, then restart the follower. Startup must
	// load the newer Secret rather than its stale cache.
	target = firstFollower(t, nodes)
	closeNode(t, target)
	clock.Advance(2 * time.Hour)
	published := waitForNodePhase(t, leaderOf(t, nodes), keyring.PhaseStaged, 30*time.Second)
	deadline := time.Now().Add(30 * time.Second)
	for {
		current := store.current()
		if current != nil && current.CompareVersion(published) >= 0 && current.Phase() == keyring.PhaseStaged {
			break
		}
		if time.Now().After(deadline) {
			t.Fatal("newer STAGED Secret was not published")
		}
		time.Sleep(10 * time.Millisecond)
	}
	restartTestNode(t, target)
	waitClusterReady(t, []*testNode{target}, 30*time.Second)
	kr = waitForKeyringAtLeast(t, target, published.Term, 30*time.Second)
	if kr.CompareVersion(published) < 0 {
		t.Fatalf("restarted node ignored the newer Secret: %d < %d", kr.Term, published.Term)
	}
	waitMetric(t, target.registry, "raft_tls_keyring_cache_source", map[string]string{"source": "secret"}, 1, 10*time.Second)
	waitForAllNodesPhase(t, nodes, keyring.PhaseStable, 90*time.Second)
	assertConverged(t, nodes, peersFor(nodes), clusterID, 60*time.Second)

	// A single update conflict must be retried, not surfaced as a failed
	// rotation or a rolled-back committed state.
	before := store.current()
	store.failNextPublishWithConflict()
	clock.Advance(2 * time.Hour)
	waitForAllNodesPhase(t, nodes, keyring.PhaseStable, 90*time.Second)
	after := waitForKeyringAtLeast(t, leaderOf(t, nodes), before.Term+1, 60*time.Second)
	if after.Term <= before.Term {
		t.Fatalf("rotation did not advance after a conflict: %d <= %d", after.Term, before.Term)
	}
	assertConverged(t, nodes, peersFor(nodes), clusterID, 60*time.Second)

	if got := store.claims(); got != claims {
		t.Fatalf("Secret failures minted a replacement cluster: claims %d != %d", got, claims)
	}
	finalIdentity := store.clusterIdentity()
	if finalIdentity.ClusterID != identity.ClusterID || finalIdentity.Generation != identity.Generation {
		t.Fatalf("cluster identity/generation changed: %+v != %+v", finalIdentity, identity)
	}
	if got := readClusterID(t, nodes[0]); got != clusterID {
		t.Fatalf("local cluster identity changed: %q != %q", got, clusterID)
	}
}
