package raft

import (
	"context"
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"time"

	hraft "github.com/hashicorp/raft"

	"github.com/disaster37/go-raft/discovery"
	"github.com/disaster37/go-raft/internal/fileutil"
	"github.com/disaster37/go-raft/keyring"
	"github.com/disaster37/go-raft/pki"
	"github.com/disaster37/go-raft/storage"
)

// RecoverPeersJSON writes a peers.json recovery file into dir. It is a
// last-resort manual recovery mechanism; prefer SingleNodeRecovery or
// RecoveryMode.
func RecoverPeersJSON(dir string, servers []hraft.Server) error {
	if dir == "" {
		return fmt.Errorf("recover peers.json: empty dir")
	}
	if len(servers) == 0 {
		return fmt.Errorf("recover peers.json: no servers")
	}
	data, err := json.Marshal(servers)
	if err != nil {
		return fmt.Errorf("marshal peers.json: %w", err)
	}
	path := filepath.Join(dir, "peers.json")
	if err := os.WriteFile(path, data, 0o600); err != nil {
		return fmt.Errorf("write peers.json: %w", err)
	}
	return nil
}

const localClusterIDFile = "cluster-id"

func (n *Node) tlsDirPath() string {
	if n.cfg.TLS.Dir != "" {
		return n.cfg.TLS.Dir
	}
	return filepath.Join(n.cfg.Dir, "tls")
}

func (n *Node) cachePath() string {
	return keyring.CachePath(n.tlsDirPath())
}

func (n *Node) readLocalClusterID() (string, bool) {
	raw, err := os.ReadFile(filepath.Join(n.cfg.Dir, localClusterIDFile)) // #nosec G304
	if err != nil {
		return "", false
	}
	id := string(raw)
	if id == "" {
		return "", false
	}
	return id, true
}

func (n *Node) writeLocalClusterID(id string) error {
	if id == "" {
		return fmt.Errorf("write local cluster id: empty id")
	}
	if err := os.MkdirAll(n.cfg.Dir, 0o700); err != nil {
		return fmt.Errorf("mkdir data dir: %w", err)
	}
	if err := os.WriteFile(filepath.Join(n.cfg.Dir, localClusterIDFile), []byte(id), 0o600); err != nil {
		return fmt.Errorf("write local cluster id: %w", err)
	}
	return nil
}

func newClusterID() (string, error) {
	b := make([]byte, 16)
	if _, err := rand.Read(b); err != nil {
		return "", fmt.Errorf("generate cluster id: %w", err)
	}
	return hex.EncodeToString(b), nil
}

// resolveBootstrapStateWithDesired derives the bootstrap candidate from the
// live desired peer set instead of a static replica count.
func (n *Node) resolveBootstrapStateWithDesired(ctx context.Context) (string, bool, error) {
	peers, _, err := n.desired.ResolveDesiredPeers(ctx)
	if err != nil {
		return "", false, fmt.Errorf("resolve desired peers: %w", err)
	}
	canonical, err := discovery.CanonicalPeers(peers)
	if err != nil {
		return "", false, err
	}
	nodeID := n.cfg.NodeID
	if nodeID == "" && n.resolver != nil {
		if self, selfErr := n.resolver.Self(); selfErr == nil {
			nodeID = self.ID
		}
	}
	if nodeID == "" {
		hostname, _ := os.Hostname()
		nodeID = hostname
	}
	present := false
	for _, peer := range canonical {
		if peer.ID == nodeID {
			present = true
			break
		}
	}
	if !present {
		return "", false, fmt.Errorf("discovery: self id %q is not present in the desired peer set", nodeID)
	}
	return nodeID, nodeID == canonical[0].ID, nil
}

// resolveRecoverySource loads the versioned cluster identity and selects the
// newest valid keyring from the Secret and local cache. It never mints a
// replacement identity because the Secret disappeared.
func (n *Node) resolveRecoverySource(ctx context.Context, hasState bool) error {
	if !n.cfg.TLS.Enabled {
		if n.clusterID == "" {
			clusterID, ok := n.readLocalClusterID()
			if !ok {
				generated, err := newClusterID()
				if err != nil {
					return err
				}
				if err := n.writeLocalClusterID(generated); err != nil {
					return err
				}
				clusterID = generated
			}
			n.clusterID = clusterID
		}
		return nil
	}
	if n.keyringStore == nil {
		clusterID, ok := n.readLocalClusterID()
		if !ok {
			generated, err := newClusterID()
			if err != nil {
				return err
			}
			if err := n.writeLocalClusterID(generated); err != nil {
				return err
			}
			clusterID = generated
		}
		n.clusterID = clusterID
		return nil
	}

	secretKR, identity, err := n.keyringStore.LoadKeyring(ctx)
	cacheKR, cacheClusterID, cacheGeneration, cacheErr := keyring.LoadCacheState(n.cachePath(), identity.ClusterID)
	if cacheErr != nil && secretKR == nil {
		return fmt.Errorf("load local keyring cache: %w", cacheErr)
	}
	if cacheErr != nil && secretKR != nil && errors.Is(cacheErr, keyring.ErrCacheClusterMismatch) {
		// The cache belongs to another cluster identity. Invalidate it (plan
		// §3.4) so stale bytes cannot linger on a reused disk.
		if err := keyring.DeleteCache(n.cachePath()); err != nil {
			return err
		}
		n.logger.Warn("deleted keyring cache belonging to a different cluster", nil)
	}
	// On a parallel fresh deployment a follower can start before ordinal-0
	// claims the Secret. Wait for it instead of failing startup, but never wait
	// when valid local recovery material exists.
	if errors.Is(err, pki.ErrRecoverySourceNotFound) && !n.shouldBootstrap && !hasState && cacheKR == nil {
		secretKR, identity, err = n.pollRecoverySource(ctx)
		cacheKR, cacheClusterID, cacheGeneration, cacheErr = keyring.LoadCacheState(n.cachePath(), identity.ClusterID)
		if cacheErr != nil && secretKR == nil {
			return fmt.Errorf("load local keyring cache: %w", cacheErr)
		}
		if cacheErr != nil && secretKR != nil && errors.Is(cacheErr, keyring.ErrCacheClusterMismatch) {
			if delErr := keyring.DeleteCache(n.cachePath()); delErr != nil {
				return delErr
			}
			n.logger.Warn("deleted keyring cache belonging to a different cluster", nil)
		}
	}

	switch {
	case err == nil:
		n.clusterID = identity.ClusterID
		n.generation = identity.Generation
		if n.clusterID == "" {
			if local, ok := n.readLocalClusterID(); ok {
				n.clusterID = local
			} else {
				generated, genErr := newClusterID()
				if genErr != nil {
					return genErr
				}
				if wErr := n.writeLocalClusterID(generated); wErr != nil {
					return wErr
				}
				n.clusterID = generated
			}
		}
		if err := n.writeLocalClusterID(n.clusterID); err != nil {
			return err
		}
		best, selErr := keyring.SelectNewest(n.clusterID, secretKR, cacheKR)
		if selErr != nil {
			return selErr
		}
		n.preloadedKeyring = best
		switch {
		case secretKR == nil && cacheKR != nil:
			n.preloadSource = "cache"
		case best != nil && secretKR != nil && best.CompareVersion(secretKR) == 0:
			// Equal Secret/cache versions are indistinguishable; otherwise
			// the Secret is the selected source.
			n.preloadSource = "secret"
			if cacheKR != nil && best.CompareVersion(cacheKR) == 0 {
				n.preloadSource = "secret-cache"
			}
		case best != nil && cacheKR != nil && best.CompareVersion(cacheKR) == 0:
			n.preloadSource = "cache"
		default:
			n.preloadSource = "secret"
		}
		n.bootstrapAuthorized = n.resumeBootstrapAllowed(identity, hasState)
		return nil

	case errors.Is(err, pki.ErrRecoverySourceNotFound):
		if n.shouldBootstrap && !hasState {
			return n.claimBootstrap(ctx)
		}
		if cacheKR != nil {
			n.clusterID = cacheClusterID
			n.generation = cacheGeneration
			n.preloadedKeyring = cacheKR
			n.preloadSource = "cache"
			return nil
		}
		return fmt.Errorf("recovery source is missing and no valid local cache exists: %w", err)

	default:
		if cacheKR != nil && hasState {
			n.clusterID = cacheClusterID
			n.generation = cacheGeneration
			n.preloadedKeyring = cacheKR
			n.preloadSource = "cache"
			n.logger.Warn("recovery source unreadable; using local keyring cache", map[string]any{"error": err.Error()})
			return nil
		}
		return fmt.Errorf("load recovery source: %w", err)
	}
}

// startKeyringRefreshLoop periodically reconciles a newer committed Secret
// bundle as a durable transport/cache hint. It never writes FSM state or
// advances Raft indexes.
func (n *Node) startKeyringRefreshLoop(ctx context.Context) {
	interval := n.cfg.TLS.RotationCheckInterval
	if interval <= 0 {
		interval = 30 * time.Second
	}
	initial := time.Second
	if initial > interval {
		initial = interval
	}
	delay := initial
	timer := time.NewTimer(delay)
	defer timer.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-timer.C:
		}
		if n.closed.Load() {
			return
		}
		if n.draining.Load() {
			// Drain is terminal; do not refresh while shutting down.
			timer.Reset(initial)
			continue
		}
		if err := n.refreshRecoveryKeyring(ctx, interval); err != nil {
			n.logger.Warn("keyring recovery refresh failed", map[string]any{"error": err.Error()})
			if delay < interval {
				delay *= 2
				if delay > interval {
					delay = interval
				}
			}
		} else {
			delay = initial
		}
		timer.Reset(delay)
	}
}

// refreshRecoveryKeyring applies one newer committed Secret bundle. It
// enforces cluster identity, generation, strict version progression, and local
// validity before touching the provider. Transient read failures leave the
// current provider unchanged.
func (n *Node) refreshRecoveryKeyring(ctx context.Context, timeout time.Duration) error {
	if n.closed.Load() || n.draining.Load() || !n.started.Load() {
		return nil
	}
	if n.keyringStore == nil || n.keyringManager == nil {
		return nil
	}
	if timeout <= 0 {
		timeout = 30 * time.Second
	}
	loadCtx, cancel := context.WithTimeout(ctx, timeout)
	kr, identity, err := n.keyringStore.LoadKeyring(loadCtx)
	cancel()
	if err != nil {
		if errors.Is(err, pki.ErrRecoverySourceNotFound) {
			return nil
		}
		return fmt.Errorf("refresh keyring source: %w", err)
	}
	if kr == nil {
		return nil
	}
	// A generation mismatch is owned by startup recovery fencing, not the
	// runtime refresh loop.
	if identity.ClusterID != n.clusterID || identity.Generation != n.generation {
		return nil
	}
	if err := kr.Validate(); err != nil {
		return fmt.Errorf("refresh keyring validation: %w", err)
	}
	digest, err := kr.CanonicalDigest(n.clusterID)
	if err != nil {
		return err
	}
	// The FSM is the committed authority. A Secret older than the locally
	// committed keyring must not install over it, and a retry of that older
	// Secret must not clear a newer installation error or restore readiness.
	// The retry loop reconciles the actual FSM state.
	if n.fsm != nil {
		if fsmKeyring := n.fsm.Keyring(); fsmKeyring != nil && kr.CompareVersion(fsmKeyring) < 0 {
			return nil
		}
	}
	current := n.keyringManager.CurrentKeyring()
	if current != nil {
		switch kr.CompareVersion(current) {
		case -1:
			// An older Secret view must never downgrade or clear a newer
			// required recovery state.
			return nil
		case 0:
			if digest == n.keyringManager.InstalledDigest() {
				n.reconcileRecoveryObservation(kr)
				// A matching observation may clear a previously divergent
				// Secret, but only after the manager successfully retries the
				// same committed state.
				if n.effectiveKeyringInstallError() != "" {
					if _, retryErr := n.keyringManager.InstallTLSKeyring(kr, keyring.InstallOptions{Source: "refresh"}); retryErr != nil {
						n.recordRecoveryFailure(kr, digest, retryErr)
						return retryErr
					}
				}
				if n.recoveryBlocked() || n.effectiveKeyringInstallError() != "" {
					n.keyringReady.Store(false)
					n.publishReadiness(false)
					return nil
				}
				n.keyringReady.Store(true)
				n.requestReadinessUpdate()
				return nil
			}
			// Equal version with a different digest is divergence; install so
			// the manager records the error and readiness stays false.
		}
	}
	_, installErr := n.keyringManager.InstallTLSKeyring(kr, keyring.InstallOptions{Source: "refresh"})
	if installErr != nil {
		n.recordRecoveryFailure(kr, digest, installErr)
		return installErr
	}
	n.clearRecoveryRequirement()
	n.keyringReady.Store(true)
	n.requestReadinessUpdate()
	return nil
}

func (n *Node) recordRecoveryFailure(kr *keyring.TLSKeyring, digest string, err error) {
	n.setRecoveryRequirement(kr, digest, err)
	n.keyringReady.Store(false)
	n.publishReadiness(false)
}

func (n *Node) setRecoveryRequirement(kr *keyring.TLSKeyring, digest string, err error) {
	if kr == nil || err == nil {
		return
	}
	n.recoveryMu.Lock()
	n.recoveryRequiredTerm = kr.Term
	n.recoveryRequiredIdx = kr.AppliedIndex
	n.recoveryRequiredDig = digest
	n.recoveryError = err.Error()
	n.recoveryMu.Unlock()
}

func (n *Node) clearRecoveryRequirement() {
	n.recoveryMu.Lock()
	n.recoveryRequiredTerm = 0
	n.recoveryRequiredIdx = 0
	n.recoveryRequiredDig = ""
	n.recoveryError = ""
	n.recoveryMu.Unlock()
}

// reconcileRecoveryObservation clears a recorded recovery failure once the
// Secret again reports a state at or after the failed observation.
func (n *Node) reconcileRecoveryObservation(kr *keyring.TLSKeyring) {
	if kr == nil {
		return
	}
	n.recoveryMu.Lock()
	defer n.recoveryMu.Unlock()
	if n.recoveryRequiredDig == "" {
		return
	}
	required := &keyring.TLSKeyring{Term: n.recoveryRequiredTerm, AppliedIndex: n.recoveryRequiredIdx}
	if kr.CompareVersion(required) >= 0 {
		n.recoveryRequiredTerm = 0
		n.recoveryRequiredIdx = 0
		n.recoveryRequiredDig = ""
		n.recoveryError = ""
	}
}

// clearRecoveryIfSatisfied clears the requirement only when the installed
// state is at least the required version (and matches its digest at the same
// version). Older FSM retries therefore cannot clear a newer requirement.
func (n *Node) clearRecoveryIfSatisfied() {
	if n.keyringManager == nil {
		return
	}
	current := n.keyringManager.CurrentKeyring()
	digest := n.keyringManager.InstalledDigest()
	n.recoveryMu.Lock()
	defer n.recoveryMu.Unlock()
	if n.recoveryRequiredDig == "" {
		return
	}
	if current == nil {
		return
	}
	required := &keyring.TLSKeyring{Term: n.recoveryRequiredTerm, AppliedIndex: n.recoveryRequiredIdx}
	switch current.CompareVersion(required) {
	case -1:
		return
	case 0:
		if digest != n.recoveryRequiredDig {
			return
		}
	}
	n.recoveryRequiredTerm = 0
	n.recoveryRequiredIdx = 0
	n.recoveryRequiredDig = ""
	n.recoveryError = ""
}

func (n *Node) recoveryBlocked() bool {
	n.recoveryMu.Lock()
	defer n.recoveryMu.Unlock()
	if n.recoveryRequiredDig == "" {
		return false
	}
	if n.keyringManager == nil {
		return true
	}
	current := n.keyringManager.CurrentKeyring()
	if current == nil {
		return true
	}
	required := &keyring.TLSKeyring{Term: n.recoveryRequiredTerm, AppliedIndex: n.recoveryRequiredIdx}
	switch current.CompareVersion(required) {
	case -1:
		return true
	case 0:
		return n.keyringManager.InstalledDigest() != n.recoveryRequiredDig
	default:
		return false
	}
}

// effectiveKeyringInstallError reports the manager's last error combined with
// any newer required Secret state that the local FSM has not installed yet.
func (n *Node) effectiveKeyringInstallError() string {
	managerErr := ""
	if n.keyringManager != nil {
		managerErr = n.keyringManager.InstallError()
	}
	n.recoveryMu.Lock()
	recoveryErr := n.recoveryError
	n.recoveryMu.Unlock()
	if recoveryErr != "" {
		return recoveryErr
	}
	return managerErr
}

func (n *Node) pollRecoverySource(ctx context.Context) (*keyring.TLSKeyring, pki.ClusterIdentity, error) {
	timeout := n.cfg.TLS.SecretPollTimeout
	if timeout <= 0 {
		timeout = 2 * time.Minute
	}
	deadline := time.Now().Add(timeout)
	for {
		kr, identity, err := n.keyringStore.LoadKeyring(ctx)
		if err == nil {
			return kr, identity, nil
		}
		if !errors.Is(err, pki.ErrRecoverySourceNotFound) {
			return nil, pki.ClusterIdentity{}, err
		}
		if !time.Now().Before(deadline) {
			return nil, pki.ClusterIdentity{}, err
		}
		select {
		case <-ctx.Done():
			return nil, pki.ClusterIdentity{}, ctx.Err()
		case <-time.After(500 * time.Millisecond):
		}
	}
}

func (n *Node) resumeBootstrapAllowed(identity pki.ClusterIdentity, hasState bool) bool {
	if !n.shouldBootstrap || hasState || n.cfg.RecoveryMode {
		return false
	}
	intent, err := pki.ReadBootstrapIntent(n.cfg.Dir)
	if err != nil || intent == nil {
		return false
	}
	if identity.ClusterID != "" && intent.ClusterID != identity.ClusterID {
		return false
	}
	if identity.BootstrapToken != "" && intent.BootstrapToken != identity.BootstrapToken {
		return false
	}
	return identity.BootstrapState != bootstrapStateReady
}

const bootstrapStateReady = "ready"

func (n *Node) claimBootstrap(ctx context.Context) error {
	claimer, ok := n.opts.BootstrapProvider.(pki.BootstrapClaimer)
	if !ok {
		return fmt.Errorf("recovery source is missing and the provider cannot claim a bootstrap identity")
	}
	intent, err := pki.ReadBootstrapIntent(n.cfg.Dir)
	if err != nil {
		return err
	}
	if intent == nil {
		intent, err = pki.NewBootstrapIntent(time.Now())
		if err != nil {
			return err
		}
		if err := pki.WriteBootstrapIntent(n.cfg.Dir, intent); err != nil {
			return err
		}
	}
	mat, err := claimer.ClaimBootstrap(ctx, intent)
	if err != nil {
		return err
	}
	if mat == nil {
		return fmt.Errorf("bootstrap claim returned no material")
	}
	if mat.ClusterID != intent.ClusterID {
		return fmt.Errorf("bootstrap claim identity mismatch: got %q want %q", mat.ClusterID, intent.ClusterID)
	}
	if mat.BootstrapToken != "" && mat.BootstrapToken != intent.BootstrapToken {
		return fmt.Errorf("bootstrap claim token mismatch")
	}
	n.clusterID = mat.ClusterID
	n.generation = mat.Generation
	n.bootstrap = mat
	n.bootstrapAuthorized = true
	if len(mat.KeyringJSON) > 0 {
		var kr keyring.TLSKeyring
		if err := json.Unmarshal(mat.KeyringJSON, &kr); err != nil {
			return fmt.Errorf("decode claimed keyring: %w", err)
		}
		n.preloadedKeyring = &kr
		n.preloadSource = "claim"
	}
	if err := n.writeLocalClusterID(n.clusterID); err != nil {
		return err
	}
	return nil
}

func (n *Node) markBootstrapReady(ctx context.Context) {
	claimer, ok := n.opts.BootstrapProvider.(pki.BootstrapClaimer)
	if !ok || !n.bootstrapAuthorized || n.clusterID == "" {
		return
	}
	if err := claimer.MarkBootstrapReady(ctx, pki.ClusterIdentity{ClusterID: n.clusterID, BootstrapState: bootstrapStateReady}); err != nil {
		n.logger.Warn("mark bootstrap ready failed", map[string]any{"error": err.Error()})
	}
}

// applyGenerationFencing is retained for internal compatibility. It assumes
// existing Raft state.
func (n *Node) applyGenerationFencing(ctx context.Context) (bool, uint64, error) {
	return n.applyGenerationFencingState(ctx, true)
}

// applyGenerationFencingState checks authorization before any generation bump
// or destructive recovery. API/parse failures fail closed.
func (n *Node) applyGenerationFencingState(ctx context.Context, hasState bool) (bool, uint64, error) {
	if n.opts.GenerationFencer == nil {
		return false, 0, nil
	}
	clusterGen, err := readClusterGeneration(ctx, n.opts.GenerationFencer)
	if err != nil {
		if errors.Is(err, storage.ErrGenerationMissing) {
			clusterGen = 0
		} else {
			return false, 0, fmt.Errorf("read cluster generation: %w", err)
		}
	}
	localGen, _ := n.readLocalGeneration()

	shouldRecover := n.shouldBootstrap && hasState && (n.cfg.RecoveryMode || n.cfg.SingleNodeRecovery)
	if shouldRecover {
		if !n.recoveryAuthorized(ctx) {
			if n.cfg.RecoveryMode {
				return false, clusterGen, fmt.Errorf("recovery mode requires authoritative replicas == 1: %w", ErrRecoveryUnauthorized)
			}
			n.logger.Warn("single-node recovery not authorized; leaving generation unchanged", map[string]any{"node_id": n.nodeID})
		} else {
			next, bumpErr := n.opts.GenerationFencer.BumpClusterGeneration(ctx)
			if bumpErr != nil {
				return false, 0, fmt.Errorf("bump cluster generation: %w", bumpErr)
			}
			clusterGen = next
			localGen = next
		}
	}
	effectiveRecovery := !n.shouldBootstrap && clusterGen > localGen
	if effectiveRecovery {
		n.logger.Warn("cluster generation advanced; wiping stale local state", map[string]any{
			"cluster_generation": clusterGen,
			"local_generation":   localGen,
		})
	}
	return effectiveRecovery, clusterGen, nil
}

type errorGenerationReader interface {
	ReadClusterGenerationE(context.Context) (uint64, error)
}

func readClusterGeneration(ctx context.Context, fencer GenerationFencer) (uint64, error) {
	if reader, ok := fencer.(errorGenerationReader); ok {
		return reader.ReadClusterGenerationE(ctx)
	}
	gen, ok := fencer.ReadClusterGeneration(ctx)
	if !ok {
		return 0, storage.ErrGenerationMissing
	}
	return gen, nil
}

func (n *Node) readLocalGeneration() (uint64, bool) {
	raw, err := os.ReadFile(filepath.Join(n.cfg.Dir, "generation")) // #nosec G304
	if err != nil {
		return 0, false
	}
	var gen uint64
	if _, err := fmt.Sscanf(string(raw), "%d", &gen); err != nil {
		return 0, false
	}
	return gen, true
}

func (n *Node) writeLocalGeneration(gen uint64) error {
	if gen == 0 {
		return nil
	}
	path := filepath.Join(n.cfg.Dir, "generation")
	if err := fileutil.AtomicWriteFile0600(path, []byte(fmt.Sprintf("%d", gen))); err != nil {
		return fmt.Errorf("write local generation: %w", err)
	}
	return nil
}

func (n *Node) recoveryAuthorized(ctx context.Context) bool {
	if n.opts.ReplicaCountAuthorizer == nil {
		return false
	}
	replicas, ok := n.opts.ReplicaCountAuthorizer.Replicas(ctx)
	if !ok {
		return false
	}
	return replicas == 1
}
