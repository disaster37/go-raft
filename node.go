package raft

import (
	"bytes"
	"context"
	"crypto/rand"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"encoding/binary"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"os"
	"sync"
	"sync/atomic"
	"time"

	hraft "github.com/hashicorp/raft"

	"github.com/disaster37/go-raft/autopilot"
	"github.com/disaster37/go-raft/config"
	"github.com/disaster37/go-raft/discovery"
	"github.com/disaster37/go-raft/fsm"
	"github.com/disaster37/go-raft/keyring"
	"github.com/disaster37/go-raft/observ"
	"github.com/disaster37/go-raft/pki"
	"github.com/disaster37/go-raft/storage"
	"github.com/disaster37/go-raft/transport"
)

// GenerationFencer coordinates cluster generation fencing across recoveries.
type GenerationFencer interface {
	ReadClusterGeneration(ctx context.Context) (uint64, bool)
	BumpClusterGeneration(ctx context.Context) (uint64, error)
}

// ReplicaCountAuthorizer reports the authoritative desired replica count.
type ReplicaCountAuthorizer interface {
	Replicas(ctx context.Context) (int32, bool)
}

// NodeOptions configures optional dependencies injected into NewNode.
type NodeOptions struct {
	FSM                    hraft.FSM
	Resolver               discovery.PeerResolver
	BootstrapProvider      pki.BootstrapProvider
	GenerationFencer       GenerationFencer
	ReplicaCountAuthorizer ReplicaCountAuthorizer
	Sealer                 storage.Sealer
	SessionSink            fsm.SessionStateSink
	Logger                 observ.Logger
	Metrics                observ.MetricsCollector
	RemovedCallback        func()
	RestoreCallback        func(ctx context.Context) error
	CustomListener         net.Listener
	// DesiredPeers supplies the live desired membership. When set, it is the
	// single membership authority and autopilot dead-server cleanup is
	// disabled.
	DesiredPeers discovery.DesiredPeerSource
	// OnKeyringInstalled is a nonblocking notification invoked with the
	// actually installed keyring.
	OnKeyringInstalled func(*keyring.TLSKeyring)
	// ConfigureRotator optionally decorates the production rotator
	// configuration after all production wiring is applied. Required
	// dependencies (Applier, Manager, Gate, TransitionMu) must remain set.
	ConfigureRotator func(*keyring.RotatorConfig)
}

// Node manages the full lifecycle of a HashiCorp Raft instance, storage
// backend, dynamic mTLS transport, in-band TLS keyring rotation, membership
// join loop, and autopilot.
type Node struct {
	cfg     *config.Config
	opts    NodeOptions
	logger  observ.Logger
	metrics observ.MetricsCollector

	resolver        discovery.PeerResolver
	nodeID          string
	shouldBootstrap bool
	advertise       string

	backend           storage.Backend
	fsm               *fsm.EnvelopeFSM
	kv                fsm.KVStore
	raft              *hraft.Raft
	transport         hraft.Transport
	transportCloser   io.Closer
	tlsProvider       *transport.DynamicTLSProvider
	fileWatcher       *transport.FileWatcher
	fileWatcherCancel context.CancelFunc
	keyringManager    *keyring.Manager
	autopilotPtr      atomic.Pointer[autopilot.Autopilot]
	rotator           *keyring.PhasedRotator
	bootstrap         *pki.BootstrapMaterial

	ctx     context.Context
	cancel  context.CancelFunc
	wg      sync.WaitGroup
	tempDir string

	closeOnce sync.Once
	closeErr  error
	closed    atomic.Bool

	started      atomic.Bool
	removed      atomic.Bool
	wasMember    atomic.Bool
	keyringReady atomic.Bool

	clusterID           string
	generation          uint64
	incarnation         uint64
	preloadedKeyring    *keyring.TLSKeyring
	preloadSource       string
	keyringStore        keyring.Store
	desired             discovery.DesiredPeerSource
	bootstrapAuthorized bool
	cleanRejoined       bool

	draining atomic.Bool

	readinessWake chan struct{}

	recoveryMu           sync.Mutex
	recoveryRequiredTerm uint64
	recoveryRequiredIdx  uint64
	recoveryRequiredDig  string
	recoveryError        string

	clusterTransitionMu sync.Mutex
	committedConfig     committedConfigurationCache
	lastDesiredReap     time.Time
}

// NewNode constructs a Node. Start must be called to open storage and start
// Raft.
func NewNode(ctx context.Context, cfg *config.Config, opts NodeOptions) (*Node, error) {
	if cfg == nil {
		return nil, fmt.Errorf("%w: config is nil", ErrInvalidConfig)
	}
	cfgCopy := *cfg
	if err := config.ValidateRaw(&cfgCopy); err != nil {
		return nil, fmt.Errorf("%w: %v", ErrInvalidConfig, err)
	}
	config.ApplyDefaults(&cfgCopy)
	if err := config.Validate(&cfgCopy, opts.BootstrapProvider != nil); err != nil {
		return nil, fmt.Errorf("%w: %v", ErrInvalidConfig, err)
	}
	logger := opts.Logger
	if logger == nil {
		logger = observ.NewNoopLogger()
	}
	metrics := opts.Metrics
	if metrics == nil {
		metrics = observ.NewNoopMetrics()
	}
	resolver := opts.Resolver
	if resolver == nil {
		resolver = discovery.NewPeerResolver(discoveryConfig(&cfgCopy))
	}
	n := &Node{
		cfg:           &cfgCopy,
		opts:          opts,
		logger:        logger,
		metrics:       metrics,
		resolver:      resolver,
		desired:       opts.DesiredPeers,
		incarnation:   newIncarnation(),
		readinessWake: make(chan struct{}, 1),
	}
	if store, ok := opts.BootstrapProvider.(keyring.Store); ok {
		n.keyringStore = store
	}
	n.ctx, n.cancel = context.WithCancel(ctx)
	return n, nil
}

func newIncarnation() uint64 {
	var raw [8]byte
	if _, err := rand.Read(raw[:]); err != nil {
		return uint64(time.Now().UnixNano())
	}
	return binary.BigEndian.Uint64(raw[:])
}

// NewInmemNode creates and starts a single-node in-memory Raft node.
func NewInmemNode(nodeID string, userFSM hraft.FSM, applyTimeout time.Duration, logger observ.Logger) (*Node, error) {
	if nodeID == "" {
		nodeID = "test-node"
	}
	if applyTimeout <= 0 {
		applyTimeout = 5 * time.Second
	}
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		return nil, fmt.Errorf("reserve inmem listener: %w", err)
	}
	addr := ln.Addr().String()
	tmpDir, err := os.MkdirTemp("", fmt.Sprintf("raft-inmem-%s-*", nodeID))
	if err != nil {
		_ = ln.Close()
		return nil, fmt.Errorf("create inmem temp dir: %w", err)
	}
	cfg := config.DefaultConfig()
	cfg.Dir = tmpDir
	cfg.PerformanceMultiplier = 0.1
	cfg.NodeID = nodeID
	cfg.BindAddr = addr
	cfg.AdvertiseAddr = addr
	cfg.ApplyTimeout = applyTimeout
	cfg.Storage.Backend = config.StorageBackendInmem
	cfg.Discovery.Replicas = 1
	cfg.TLS.Enabled = false
	cfg.Autopilot.Enabled = false
	cfg.Join.Interval = 100 * time.Millisecond
	cfg.SnapshotInterval = time.Minute
	cfg.SnapshotThreshold = 1000
	n, err := NewNode(context.Background(), &cfg, NodeOptions{FSM: userFSM, Logger: logger, CustomListener: ln})
	if err != nil {
		_ = ln.Close()
		_ = os.RemoveAll(tmpDir)
		return nil, err
	}
	n.tempDir = tmpDir
	if err := n.Start(context.Background()); err != nil {
		_ = ln.Close()
		_ = n.Close()
		return nil, err
	}
	waitCtx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	if err := n.WaitForLeader(waitCtx); err != nil {
		_ = n.Close()
		return nil, err
	}
	return n, nil
}

// Start opens storage, bootstraps or recovers the cluster, and starts Raft.
func (n *Node) Start(ctx context.Context) (err error) {
	if n.closed.Load() {
		return ErrAlreadyClosed
	}
	if n.started.Swap(true) {
		return nil
	}
	if n.ctx == nil {
		n.ctx, n.cancel = context.WithCancel(ctx)
	}
	defer func() {
		if err != nil {
			n.stopFileWatcher()
			_ = n.Close()
		}
	}()
	dir := n.cfg.Dir
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return fmt.Errorf("mkdir data dir %s: %w", dir, err)
	}
	//nolint:gosec // data directory permissions are intentionally 0700
	if err := os.Chmod(dir, 0o700); err != nil && !os.IsPermission(err) { // #nosec G302
		return fmt.Errorf("chmod data dir %s: %w", dir, err)
	}

	var (
		nodeID          string
		shouldBootstrap bool
	)
	if n.desired != nil {
		nodeID, shouldBootstrap, err = n.resolveBootstrapStateWithDesired(ctx)
	} else {
		nodeID, shouldBootstrap, err = discovery.ResolveBootstrapState(discoveryConfig(n.cfg), n.resolver, dir)
	}
	if err != nil {
		return fmt.Errorf("resolve bootstrap state: %w", err)
	}
	n.nodeID = nodeID
	n.shouldBootstrap = shouldBootstrap

	hostname, _ := os.Hostname()
	advertise, err := discovery.DeriveAdvertiseAddr(discoveryConfig(n.cfg), hostname)
	if err != nil {
		return fmt.Errorf("derive advertise address: %w", err)
	}
	n.cfg.AdvertiseAddr = advertise

	if n.opts.Sealer == nil {
		sealer, sealerErr := storage.LoadOrDeriveAESGCMKeeper(n.cfg.Storage)
		if sealerErr != nil {
			return fmt.Errorf("init at-rest sealer: %w", sealerErr)
		}
		if sealer != nil {
			n.opts.Sealer = sealer
		}
	}

	hasState, err := storage.HasExistingState(dir, nodeID, n.cfg.Storage.Backend)
	if err != nil {
		return err
	}
	if err := n.resolveRecoverySource(ctx, hasState); err != nil {
		return err
	}
	if extended, ok := n.metrics.(observ.ExtendedMetricsCollector); ok {
		extended.SetKeyringCacheSource(n.preloadSource)
	}
	rejoining := n.hasMatchingTombstone()
	if err := n.cleanRejoinIfTombstoned(ctx, hasState); err != nil {
		return err
	}
	if rejoining {
		if extended, ok := n.metrics.(observ.ExtendedMetricsCollector); ok {
			extended.IncCleanRejoins()
		}
	}
	// Recompute after a clean rejoin may have removed the state.
	hasState, err = storage.HasExistingState(dir, nodeID, n.cfg.Storage.Backend)
	if err != nil {
		return err
	}

	effectiveRecovery, clusterGen, err := n.applyGenerationFencingState(ctx, hasState)
	if err != nil {
		return err
	}
	// Keep the local generation metadata in sync with the authoritative
	// cluster generation, including the value this node may have just bumped.
	// Otherwise the durable cache envelope records a stale generation.
	if clusterGen > n.generation {
		n.generation = clusterGen
	}
	if n.cfg.RecoveryMode || effectiveRecovery {
		if _, err := storage.ClearRaftState(dir, nodeID); err != nil {
			return fmt.Errorf("clear raft state: %w", err)
		}
		if err := keyring.DeleteCache(n.cachePath()); err != nil {
			return err
		}
		n.preloadedKeyring = nil
		n.logger.Warn("cleared stale raft state", map[string]any{"dir": dir, "recovery": true})
	}

	if err := n.setupTLS(ctx); err != nil {
		return err
	}

	logOutput := observ.NewHclogWriter(n.logger)
	backend, err := storage.OpenBackend(dir, nodeID, n.cfg.Storage, n.cfg.SnapshotRetain, n.cfg.RaftLogCacheSize, logOutput)
	if err != nil {
		return err
	}
	n.backend = backend

	if n.opts.GenerationFencer != nil {
		if err := n.writeLocalGeneration(clusterGen); err != nil {
			_ = backend.Close()
			return err
		}
	}

	inner, kv := n.buildInnerFSM()
	n.kv = kv
	n.fsm = fsm.NewEnvelopeFSM(inner, n.onKeyring, n.onEcho, n.opts.RestoreCallback)

	transportOpts := transport.TransportOptions{
		BindAddr:                n.cfg.BindAddr,
		AdvertiseAddr:           n.cfg.AdvertiseAddr,
		AdvertiseResolveTimeout: n.cfg.AdvertiseResolveTimeout,
		MaxPool:                 n.cfg.Transport.MaxPool,
		Timeout:                 n.cfg.Transport.Timeout,
		MaxDialRetries:          n.cfg.Transport.MaxDialRetries,
		DialRetryBackoff:        n.cfg.Transport.DialRetryBase,
		TLSProvider:             n.tlsProvider,
		CustomListener:          n.opts.CustomListener,
		LogOutput:               logOutput,
		Metrics:                 n.metrics,
		EchoHandler:             n.handleEcho,
		EchoMaxConcurrent:       n.cfg.Transport.EchoMaxConcurrent,
		EchoPeekTimeout:         n.cfg.Transport.EchoPeekTimeout,
	}
	tr, closer, actualAdvertise, err := transport.NewStreamTransport(transportOpts)
	if err != nil {
		_ = backend.Close()
		return err
	}
	n.transport = tr
	n.transportCloser = closer
	n.advertise = actualAdvertise

	raftConfig := hraft.DefaultConfig()
	raftConfig.LocalID = hraft.ServerID(nodeID)
	raftConfig.SnapshotThreshold = n.cfg.SnapshotThreshold
	raftConfig.SnapshotInterval = n.cfg.SnapshotInterval
	raftConfig.TrailingLogs = n.cfg.TrailingLogs
	raftConfig.LogOutput = logOutput
	raftConfig.LogLevel = "WARN"
	raftConfig.NoSnapshotRestoreOnStart = n.cfg.NoSnapshotRestoreOnStart
	raftConfig.BatchApplyCh = n.cfg.BatchApplyCh
	raftConfig.MaxAppendEntries = n.cfg.MaxAppendEntries
	applyPerformanceMultiplier(raftConfig, n.cfg.PerformanceMultiplier)

	configuration := hraft.Configuration{Servers: []hraft.Server{{
		Suffrage: hraft.Voter,
		ID:       hraft.ServerID(nodeID),
		Address:  hraft.ServerAddress(actualAdvertise),
	}}}

	recoverAuthorized := n.cfg.SingleNodeRecovery && n.shouldBootstrap && !n.cfg.RecoveryMode && hasState && n.recoveryAuthorized(ctx)
	doBootstrap := n.shouldBootstrap && !hasState && !effectiveRecovery && !n.cfg.RecoveryMode && !n.cleanRejoined
	if doBootstrap && n.keyringStore != nil && !n.bootstrapAuthorized {
		// A fresh replacement PVC lacks the local bootstrap intent and must
		// never create a competing cluster.
		doBootstrap = false
	}
	if recoverAuthorized {
		if err := hraft.RecoverCluster(raftConfig, n.fsm, backend.LogStore(), backend.StableStore(), backend.SnapshotStore(), n.transport, configuration); err != nil {
			_ = closer.Close()
			_ = backend.Close()
			return fmt.Errorf("recover cluster: %w", err)
		}
		n.logger.Warn("recovered single-node cluster", map[string]any{"node_id": nodeID})
	} else if doBootstrap {
		if err := hraft.BootstrapCluster(raftConfig, backend.LogStore(), backend.StableStore(), backend.SnapshotStore(), n.transport, configuration); err != nil && !errors.Is(err, hraft.ErrCantBootstrap) {
			_ = closer.Close()
			_ = backend.Close()
			return fmt.Errorf("bootstrap cluster: %w", err)
		}
		n.markBootstrapReady(ctx)
	}

	r, err := hraft.NewRaft(raftConfig, n.fsm, backend.LogStore(), backend.StableStore(), backend.SnapshotStore(), n.transport)
	if err != nil {
		_ = closer.Close()
		_ = backend.Close()
		return fmt.Errorf("create raft node: %w", err)
	}
	n.raft = r

	autopilotCfg := n.cfg.Autopilot
	var ap *autopilot.Autopilot
	if n.desired != nil {
		// Desired-aware reaping is the only managed dead-server path. The Node
		// handler owns freshness, ordering, quorum, and committed evidence.
		autopilotCfg.DeadServerLastContactThreshold = desiredPeerReapThreshold(n.cfg)
		ap = autopilot.NewWithDeadServerHandler(autopilotCfg, r, nodeID, r.LeaderCh(), n.logger, n.metrics, n.reapDesiredDeadServers)
	} else {
		ap = autopilot.New(autopilotCfg, r, nodeID, r.LeaderCh(), n.logger, n.metrics)
	}
	n.autopilotPtr.Store(ap)
	n.wg.Add(1)
	go func() {
		defer n.wg.Done()
		ap.Start(n.ctx)
	}()

	if n.keyringManager != nil && n.cfg.TLS.KeyringRotationEnabled {
		rotatorCfg := keyring.RotatorConfig{
			PKIMode:        n.cfg.TLS.PKIMode,
			CommonName:     n.commonName(),
			Organization:   n.cfg.TLS.Organization,
			DNSNames:       n.dnsNames(),
			IPAddrs:        n.ipAddrs(),
			Validity:       n.cfg.TLS.Validity,
			RotationPeriod: n.cfg.TLS.RotationPeriod,
			CheckInterval:  n.cfg.TLS.RotationCheckInterval,
			Sealer:         n.opts.Sealer,
			Manager:        n.keyringManager,
			Applier:        n,
			Logger:         n.logger,
			Metrics:        n.metrics,
			Seed:           n.seedKeyring,
			Gate:           n,
			TransitionMu:   &n.clusterTransitionMu,
			SnapshotNow:    n.snapshotNow,
			IsDraining:     n.draining.Load,
		}
		if n.keyringStore != nil {
			rotatorCfg.BeforeActivate = n.publishRecoveryKeyring
			rotatorCfg.AfterPrune = n.publishRecoveryKeyring
		} else if publisher, ok := n.opts.BootstrapProvider.(keyring.RotationPublisher); ok {
			rotatorCfg.BeforeActivate = publisher.BeforeActivate
			rotatorCfg.AfterPrune = publisher.AfterPrune
		}
		if n.opts.ConfigureRotator != nil {
			n.opts.ConfigureRotator(&rotatorCfg)
		}
		if err := validateRotatorConfig(rotatorCfg); err != nil {
			return err
		}
		n.rotator = keyring.NewPhasedRotator(rotatorCfg)
		n.wg.Add(1)
		go func() {
			defer n.wg.Done()
			n.rotator.Start(n.ctx)
		}()
	}

	n.wg.Add(1)
	go func() {
		defer n.wg.Done()
		n.startJoinLoop(n.ctx)
	}()
	n.wg.Add(1)
	go func() {
		defer n.wg.Done()
		n.startRemovedChecker(n.ctx)
	}()
	n.wg.Add(1)
	go func() {
		defer n.wg.Done()
		n.startFollowerEchoLoop(n.ctx)
	}()
	n.wg.Add(1)
	go func() {
		defer n.wg.Done()
		n.startKeyringRetryLoop(n.ctx)
	}()
	n.wg.Add(1)
	go func() {
		defer n.wg.Done()
		n.startReadinessLoop(n.ctx)
	}()
	if n.cfg.TLS.Enabled && n.keyringStore != nil && n.keyringManager != nil {
		n.wg.Add(1)
		go func() {
			defer n.wg.Done()
			n.startKeyringRefreshLoop(n.ctx)
		}()
	}

	return nil
}

func validateRotatorConfig(cfg keyring.RotatorConfig) error {
	switch {
	case cfg.Applier == nil:
		return fmt.Errorf("configure rotator: applier is required")
	case cfg.Manager == nil:
		return fmt.Errorf("configure rotator: manager is required")
	case cfg.Gate == nil:
		return fmt.Errorf("configure rotator: transition gate is required")
	case cfg.TransitionMu == nil:
		return fmt.Errorf("configure rotator: transition lock is required")
	}
	return nil
}

func (n *Node) startKeyringRetryLoop(ctx context.Context) {
	ticker := time.NewTicker(time.Second)
	defer ticker.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-ticker.C:
			if n.keyringManager == nil || n.fsm == nil {
				continue
			}
			if n.keyringManager.InstallError() == "" {
				continue
			}
			kr := n.fsm.Keyring()
			if kr == nil {
				continue
			}
			if err := n.onKeyring(kr); err != nil {
				n.logger.Warn("retrying keyring installation failed", map[string]any{"error": err.Error()})
			}
		}
	}
}

// startReadinessLoop reconciles the readiness metric on a 1-second cadence and
// on explicit wake-ups from true edges. FSM apply must never call IsCleanState
// synchronously; it only publishes false or wakes this loop.
func (n *Node) startReadinessLoop(ctx context.Context) {
	ticker := time.NewTicker(time.Second)
	defer ticker.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-n.readinessWake:
			n.publishReadiness(n.IsCleanState())
		case <-ticker.C:
			n.publishReadiness(n.IsCleanState())
		}
	}
}

func (n *Node) requestReadinessUpdate() {
	if n.readinessWake == nil {
		return
	}
	select {
	case n.readinessWake <- struct{}{}:
	default:
	}
}

func (n *Node) publishReadiness(ready bool) {
	if extended, ok := n.metrics.(observ.ExtendedMetricsCollector); ok {
		extended.SetReadiness(ready)
	}
}

func (n *Node) publishRecoveryKeyring(ctx context.Context, kr *keyring.TLSKeyring) error {
	if n.keyringStore == nil || kr == nil {
		return nil
	}
	identity := pki.ClusterIdentity{
		ClusterID:      n.clusterID,
		BootstrapState: bootstrapStateReady,
		Generation:     n.generation,
	}
	return n.keyringStore.PublishKeyring(ctx, kr, identity)
}

func (n *Node) snapshotNow() error {
	if n.raft == nil {
		return nil
	}
	return n.raft.Snapshot().Error()
}

func (n *Node) buildInnerFSM() (hraft.FSM, fsm.KVStore) {
	if n.opts.FSM != nil {
		return n.opts.FSM, nil
	}
	if n.backend.BoltDB() != nil {
		kv := fsm.NewBoltKVFSM(n.backend.BoltDB())
		return kv, kv
	}
	kv := fsm.NewMemoryKVFSM(n.opts.SessionSink)
	return kv, kv
}

func (n *Node) setupTLS(ctx context.Context) error {
	if !n.cfg.TLS.Enabled {
		return nil
	}
	tlsDir := n.tlsDirPath()
	manual := n.cfg.TLS.CACertPath != "" || n.cfg.TLS.CertPath != "" || n.cfg.TLS.KeyPath != ""

	managerConfig := keyring.ManagerConfig{
		Dir:              tlsDir,
		CachePath:        n.cachePath(),
		ClusterID:        n.clusterID,
		Generation:       n.generation,
		PKIMode:          n.cfg.TLS.PKIMode,
		NodeCommonName:   n.commonName(),
		Organization:     n.cfg.TLS.Organization,
		DNSNames:         n.dnsNames(),
		IPAddrs:          n.ipAddrs(),
		LeafValidity:     n.cfg.TLS.Validity,
		SafetyMargin:     n.cfg.TLS.SafetyMargin,
		Sealer:           n.opts.Sealer,
		DisconnectOnSwap: n.closeIdleConnections,
		Logger:           n.logger,
		Metrics:          n.metrics,
		ManualCerts:      manual,
	}
	if n.opts.OnKeyringInstalled != nil {
		managerConfig.Notification = n.opts.OnKeyringInstalled
	}

	if manual {
		if _, err := pki.NewFileBootstrapProvider(n.cfg.TLS.CACertPath, n.cfg.TLS.CertPath, n.cfg.TLS.KeyPath).EnsureBootstrapMaterial(ctx); err != nil {
			return fmt.Errorf("ensure bootstrap material: %w", err)
		}
		watcher, err := transport.NewFileWatcher(n.cfg.TLS.CertPath, n.cfg.TLS.KeyPath, n.cfg.TLS.CACertPath, n.cfg.TLS.ReloadPollInterval, pki.DefaultSafetyMargin, n.cfg.TLS.ClientAuth, n.logger)
		if err != nil {
			return fmt.Errorf("start file watcher: %w", err)
		}
		n.fileWatcher = watcher
		n.tlsProvider = watcher.Provider()
		managerConfig.TLSProvider = n.tlsProvider
		manager, err := keyring.NewManager(managerConfig)
		if err != nil {
			n.stopFileWatcher()
			return err
		}
		n.keyringManager = manager
		watcherCtx, watcherCancel := context.WithCancel(n.ctx)
		n.fileWatcherCancel = watcherCancel
		n.wg.Add(1)
		go func() {
			defer n.wg.Done()
			watcher.Start(watcherCtx)
		}()
		return nil
	}

	if n.preloadedKeyring != nil {
		n.tlsProvider = transport.NewDynamicTLSProvider(tls.Certificate{}, nil, nil, n.cfg.TLS.ClientAuth)
		managerConfig.TLSProvider = n.tlsProvider
		manager, err := keyring.NewManager(managerConfig)
		if err != nil {
			return err
		}
		result, err := manager.InstallTLSKeyring(n.preloadedKeyring, keyring.InstallOptions{Source: n.preloadSource})
		if err != nil {
			return fmt.Errorf("install recovery keyring: %w", err)
		}
		if result.Installed {
			n.keyringReady.Store(true)
		}
		n.keyringManager = manager
		return nil
	}

	provider := n.opts.BootstrapProvider
	if provider == nil {
		provider = pki.NewLocalBootstrapProvider(tlsDir, "raft-ca", n.cfg.TLS.Organization, n.cfg.TLS.CAValidity)
	}
	mat, err := provider.EnsureBootstrapMaterial(ctx)
	if err != nil {
		return fmt.Errorf("ensure bootstrap material: %w", err)
	}
	n.bootstrap = mat
	if mat.ClusterID != "" {
		if n.clusterID == "" {
			n.clusterID = mat.ClusterID
		}
	} else {
		// Non-Kubernetes deployments have no Secret. Derive a deterministic
		// cluster identity from the shared pre-Raft bootstrap certificate so
		// every node computes the same canonical keyring digest.
		sum := sha256.Sum256(mat.CACertPEM)
		n.clusterID = hex.EncodeToString(sum[:16])
	}
	if err := n.writeLocalClusterID(n.clusterID); err != nil {
		return err
	}
	managerConfig.ClusterID = n.clusterID
	pool := x509.NewCertPool()
	if !pool.AppendCertsFromPEM(mat.CACertPEM) {
		return fmt.Errorf("bootstrap CA PEM contains no certificate")
	}

	var leaf tls.Certificate
	if len(mat.LeafCertPEM) > 0 && len(mat.LeafKeyPEM) > 0 {
		leaf, err = tls.X509KeyPair(mat.LeafCertPEM, mat.LeafKeyPEM)
		if err != nil {
			return fmt.Errorf("parse bootstrap leaf: %w", err)
		}
	} else {
		if len(mat.CAKeyPEM) == 0 {
			return fmt.Errorf("bootstrap material has neither a leaf nor a CA private key")
		}
		ca, caErr := pki.NewMintingCAFromPEM(mat.CACertPEM, mat.CAKeyPEM, n.cfg.TLS.Validity)
		if caErr != nil {
			return fmt.Errorf("load bootstrap CA: %w", caErr)
		}
		material, issueErr := pki.LoadOrIssueLeaf(pki.LeafOptions{
			Dir:            tlsDir,
			Mode:           pki.LeafModeSharedCA,
			CA:             ca,
			CommonName:     n.commonName(),
			Organization:   n.cfg.TLS.Organization,
			DNSNames:       n.dnsNames(),
			IPAddrs:        n.ipAddrs(),
			Validity:       n.cfg.TLS.Validity,
			SafetyMargin:   n.cfg.TLS.SafetyMargin,
			PreserveLegacy: manual,
		})
		if issueErr != nil {
			return issueErr
		}
		if err := material.Commit(); err != nil {
			return err
		}
		leaf = material.Certificate
	}
	n.tlsProvider = transport.NewDynamicTLSProvider(leaf, pool, pool, n.cfg.TLS.ClientAuth)
	managerConfig.TLSProvider = n.tlsProvider
	manager, err := keyring.NewManager(managerConfig)
	if err != nil {
		n.stopFileWatcher()
		return err
	}
	n.keyringManager = manager
	if !n.cfg.TLS.KeyringRotationEnabled {
		kr, seedErr := n.seedKeyring(ctx)
		if seedErr != nil {
			return fmt.Errorf("seed static keyring: %w", seedErr)
		}
		if kr != nil {
			result, installErr := manager.InstallTLSKeyring(kr, keyring.InstallOptions{Source: "bootstrap"})
			if installErr != nil {
				return fmt.Errorf("install static keyring: %w", installErr)
			}
			if result.Installed {
				n.keyringReady.Store(true)
			}
		}
	}
	return nil
}

func (n *Node) stopFileWatcher() {
	if n.fileWatcherCancel != nil {
		n.fileWatcherCancel()
		n.fileWatcherCancel = nil
	}
}

func (n *Node) closeIdleConnections() {
	if closer, ok := n.transportCloser.(transport.IdleCloser); ok {
		closer.CloseIdleConnections()
	}
}

func (n *Node) onKeyring(kr *keyring.TLSKeyring) error {
	if n.keyringManager == nil {
		return nil
	}
	if _, err := n.keyringManager.InstallTLSKeyring(kr, keyring.InstallOptions{Source: "fsm"}); err != nil {
		n.keyringReady.Store(false)
		n.publishReadiness(false)
		return err
	}
	n.clearRecoveryIfSatisfied()
	if n.keyringManager.InstallError() != "" || n.recoveryBlocked() {
		// An older FSM retry must not clear a newer required Secret state.
		n.keyringReady.Store(false)
		n.publishReadiness(false)
		return nil
	}
	n.keyringReady.Store(true)
	n.requestReadinessUpdate()
	return nil
}

func (n *Node) onEcho(u autopilot.EchoUpdate) {
	if ap := n.autopilotPtr.Load(); ap != nil {
		ap.RecordEcho(u)
	}
}

func (n *Node) commonName() string {
	hostname, _ := os.Hostname()
	return discovery.NodeCommonName(n.cfg.NodeID, n.resolver, hostname)
}

func (n *Node) dnsNames() []string {
	hostname, _ := os.Hostname()
	dns, _ := discovery.PodSANs(discoveryConfig(n.cfg), hostname)
	return append(dns, n.cfg.TLS.ExtraSANs...)
}

func (n *Node) ipAddrs() []net.IP {
	hostname, _ := os.Hostname()
	_, ips := discovery.PodSANs(discoveryConfig(n.cfg), hostname)
	return ips
}

func discoveryConfig(cfg *config.Config) *discovery.Config {
	peers := make([]discovery.Peer, 0, len(cfg.Discovery.Peers))
	for _, p := range cfg.Discovery.Peers {
		peers = append(peers, discovery.Peer{ID: p.ID, Address: p.Address, NonVoter: p.NonVoter})
	}
	peers = append(peers, discovery.ParseLegacyPeers(cfg.Discovery.LegacyPeers)...)
	if cfg.NonVoter {
		for i := range peers {
			if (cfg.NodeID != "" && peers[i].ID == cfg.NodeID) || (cfg.AdvertiseAddr != "" && peers[i].Address == cfg.AdvertiseAddr) {
				peers[i].NonVoter = true
			}
		}
	}
	hostname, _ := os.Hostname()
	return &discovery.Config{
		NodeID:          cfg.NodeID,
		AdvertiseAddr:   cfg.AdvertiseAddr,
		BindAddr:        cfg.BindAddr,
		Peers:           peers,
		Replicas:        cfg.Discovery.Replicas,
		StatefulSetName: cfg.Discovery.StatefulSetName,
		HeadlessService: cfg.Discovery.HeadlessService,
		Namespace:       cfg.Discovery.Namespace,
		ClusterDomain:   cfg.Discovery.ClusterDomain,
		RaftPort:        cfg.Discovery.RaftPort,
		Hostname:        hostname,
	}
}

func applyPerformanceMultiplier(cfg *hraft.Config, multiplier float64) {
	if multiplier <= 0 {
		multiplier = 1.0
	}
	scale := func(d time.Duration) time.Duration {
		scaled := time.Duration(float64(d) * multiplier)
		if scaled < 5*time.Millisecond {
			return 5 * time.Millisecond
		}
		return scaled
	}
	cfg.ElectionTimeout = scale(cfg.ElectionTimeout)
	cfg.HeartbeatTimeout = scale(cfg.HeartbeatTimeout)
	cfg.LeaderLeaseTimeout = scale(cfg.LeaderLeaseTimeout)
}

// WaitForLeader blocks until a leader exists.
func (n *Node) WaitForLeader(ctx context.Context) error {
	return n.waitFor(ctx, "wait for raft leader", func() bool { return n.raft != nil && n.raft.Leader() != "" })
}

// WaitForSelfLeadership blocks until this node is the leader.
func (n *Node) WaitForSelfLeadership(ctx context.Context) error {
	return n.waitFor(ctx, "wait for self leadership", n.IsLeader)
}

// WaitForCleanState blocks until IsCleanState reports true.
func (n *Node) WaitForCleanState(ctx context.Context) error {
	return n.waitFor(ctx, "wait for raft clean state", n.IsCleanState)
}

func (n *Node) waitFor(ctx context.Context, label string, ready func() bool) error {
	ticker := time.NewTicker(50 * time.Millisecond)
	defer ticker.Stop()
	for {
		if ready() {
			return nil
		}
		select {
		case <-ctx.Done():
			return fmt.Errorf("%s: %w", label, ctx.Err())
		case <-ticker.C:
		}
	}
}

// IsLeader reports whether this node is the Raft leader.
func (n *Node) IsLeader() bool { return n.raft != nil && n.raft.State() == hraft.Leader }

// IsVoter reports whether this node is a voting member. A compacted committed
// view falls back to the latest configuration for readiness liveness only;
// removal and mutation decisions never use that fallback.
func (n *Node) IsVoter() bool {
	return n.localMembership(hraft.Voter)
}

// IsNonVoter reports whether this node is a non-voting member. A compacted
// committed view falls back to the latest configuration for readiness liveness
// only; removal and mutation decisions never use that fallback.
func (n *Node) IsNonVoter() bool {
	return n.localMembership(hraft.Nonvoter)
}

func (n *Node) localMembership(suffrage hraft.ServerSuffrage) bool {
	cfg, _, available := n.CommittedConfiguration()
	if !available {
		// A snapshot-restored node can retain no configuration log entry.
		// Positive local membership must remain observable for readiness, but
		// absence must never be inferred from this fallback.
		latest, err := n.GetConfiguration()
		if err != nil {
			return false
		}
		cfg = latest
	}
	for _, srv := range cfg.Servers {
		if string(srv.ID) == n.nodeID && srv.Suffrage == suffrage {
			return true
		}
	}
	return false
}

// IsStarted reports whether the node has joined the cluster.
func (n *Node) IsStarted() bool { return n.IsLeader() || n.IsVoter() || n.IsNonVoter() }

// IsRemoved reports whether this node is absent from the committed
// configuration. An unavailable committed view is never treated as removal.
func (n *Node) IsRemoved() bool {
	_, removed, available := n.committedSelfRemoval()
	return available && removed
}

// IsCleanState reports whether the node is a converged, ready cluster member.
// Liveness is deliberately process-only.
func (n *Node) IsCleanState() bool {
	if n.raft == nil || n.closed.Load() || n.draining.Load() {
		return false
	}
	stats := n.raft.Stats()
	state := stats["state"]
	if state != "Leader" && state != "Follower" {
		return false
	}
	if stats["commit_index"] != stats["applied_index"] {
		return false
	}
	if stats["fsm_pending"] != "0" {
		return false
	}
	if state == "Follower" {
		if stats["commit_index"] == "0" {
			return false
		}
		lastContact := stats["last_contact"]
		if lastContact == "never" || lastContact == "" {
			return false
		}
		d, err := time.ParseDuration(lastContact)
		if err != nil || d > n.cfg.FollowerLastContactMax {
			return false
		}
	}
	if !n.IsStarted() || n.IsRemoved() {
		return false
	}
	if n.cfg.TLS.Enabled && n.fileWatcher == nil && n.keyringManager != nil {
		if !n.keyringReady.Load() {
			return false
		}
		if n.keyringManager.CurrentKeyring() == nil || n.effectiveKeyringInstallError() != "" || n.recoveryBlocked() {
			return false
		}
	}
	return true
}

// NodeID returns the stable node ID.
func (n *Node) NodeID() string { return n.nodeID }

// LeaderAddress returns the current leader's transport address.
func (n *Node) LeaderAddress() string {
	if n.raft == nil {
		return ""
	}
	return string(n.raft.Leader())
}

// LeaderWithID returns the leader address and ID.
func (n *Node) LeaderWithID() (address string, id string) {
	if n.raft == nil {
		return "", ""
	}
	addr, serverID := n.raft.LeaderWithID()
	return string(addr), string(serverID)
}

// AppliedIndex returns the FSM applied index.
func (n *Node) AppliedIndex() uint64 {
	if n.raft == nil {
		return 0
	}
	return n.raft.AppliedIndex()
}

// CommittedIndex returns the last committed index.
func (n *Node) CommittedIndex() uint64 {
	if n.raft == nil {
		return 0
	}
	return n.raft.CommitIndex()
}

// Stats returns the raw Raft stats.
func (n *Node) Stats() map[string]string {
	if n.raft == nil {
		return map[string]string{}
	}
	return n.raft.Stats()
}

// GetConfiguration returns the current cluster configuration.
func (n *Node) GetConfiguration() (hraft.Configuration, error) {
	if n.raft == nil {
		return hraft.Configuration{}, fmt.Errorf("raft node is not started")
	}
	future := n.raft.GetConfiguration()
	if err := future.Error(); err != nil {
		return hraft.Configuration{}, fmt.Errorf("get configuration: %w", err)
	}
	return future.Configuration(), nil
}

// Apply applies raw bytes to the FSM.
func (n *Node) Apply(ctx context.Context, data []byte) (interface{}, error) {
	if n.raft == nil {
		return nil, ErrAlreadyClosed
	}
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	if n.cfg.MaxEntrySize > 0 && uint64(len(data)) > n.cfg.MaxEntrySize {
		return nil, fmt.Errorf("raft entry size %d exceeds max %d", len(data), n.cfg.MaxEntrySize)
	}
	if !n.IsLeader() {
		return nil, ErrNotLeader
	}
	future := n.raft.Apply(data, n.cfg.ApplyTimeout)
	if err := future.Error(); err != nil {
		return nil, mapApplyError(err)
	}
	return future.Response(), nil
}

// ApplyCommand encodes and applies a typed command.
func (n *Node) ApplyCommand(ctx context.Context, kind uint8, payload any) (interface{}, error) {
	data, err := (fsm.CommandCodec{}).Encode(kind, payload)
	if err != nil {
		return nil, err
	}
	return n.Apply(ctx, data)
}

// ApplyMulti applies an atomic multi-key write.
func (n *Node) ApplyMulti(ctx context.Context, entries []fsm.KVEntry) error {
	resp, err := n.ApplyCommand(ctx, fsm.KindSetMulti, fsm.SetMultiPayload{Entries: entries})
	if err != nil {
		return err
	}
	if respErr, ok := resp.(error); ok && respErr != nil {
		return respErr
	}
	return nil
}

func mapApplyError(err error) error {
	switch {
	case errors.Is(err, hraft.ErrNotLeader), errors.Is(err, hraft.ErrLeadershipLost):
		return ErrNotLeader
	case errors.Is(err, hraft.ErrEnqueueTimeout), errors.Is(err, context.DeadlineExceeded):
		return ErrRaftTimeout
	default:
		return fmt.Errorf("raft apply: %w", err)
	}
}

// FSM returns the envelope FSM.
func (n *Node) FSM() hraft.FSM { return n.fsm }

// KV returns the built-in KV store, or nil for a custom FSM.
func (n *Node) KV() fsm.KVStore { return n.kv }

// Storage returns the storage backend.
func (n *Node) Storage() storage.Backend { return n.backend }

// TLSProvider returns the dynamic TLS provider.
func (n *Node) TLSProvider() *transport.DynamicTLSProvider { return n.tlsProvider }

// KeyringManager returns the keyring manager.
func (n *Node) KeyringManager() *keyring.Manager { return n.keyringManager }

// Autopilot returns the autopilot.
func (n *Node) Autopilot() *autopilot.Autopilot { return n.autopilotPtr.Load() }

// RawRaft returns the underlying HashiCorp Raft instance.
func (n *Node) RawRaft() *hraft.Raft { return n.raft }

// Close shuts down the node. It is idempotent.
func (n *Node) Close() error {
	n.closeOnce.Do(func() {
		n.closed.Store(true)
		n.publishReadiness(false)
		n.stopFileWatcher()
		if n.cancel != nil {
			n.cancel()
		}
		n.wg.Wait()
		if n.raft != nil {
			if err := n.raft.Shutdown().Error(); err != nil && !errors.Is(err, hraft.ErrRaftShutdown) {
				n.closeErr = err
			}
		}
		if n.transportCloser != nil {
			_ = n.transportCloser.Close()
		}
		if n.backend != nil {
			_ = n.backend.Close()
		}
		if n.tempDir != "" {
			_ = os.RemoveAll(n.tempDir)
		}
	})
	return n.closeErr
}

// Shutdown is an alias for Close.
func (n *Node) Shutdown() error { return n.Close() }

// MinFollowerAppliedIndex implements keyring.KeyringApplier.
func (n *Node) MinFollowerAppliedIndex() uint64 {
	if ap := n.autopilotPtr.Load(); ap != nil {
		return ap.MinFollowerAppliedIndex()
	}
	return n.AppliedIndex()
}

// ReadKeyring implements keyring.KeyringApplier.
func (n *Node) ReadKeyring() (*keyring.TLSKeyring, error) {
	if n.fsm == nil {
		return nil, nil
	}
	return n.fsm.Keyring(), nil
}

// ApplyKeyring implements keyring.KeyringApplier.
func (n *Node) ApplyKeyring(ctx context.Context, kr *keyring.TLSKeyring) (uint64, error) {
	if kr == nil {
		return 0, fmt.Errorf("apply keyring: nil keyring")
	}
	if n.draining.Load() {
		// Plan §3.7: drain stops new rotation transitions; the shutdown path
		// must not race a keyring commit.
		return 0, fmt.Errorf("apply keyring: node is draining for shutdown")
	}
	payload, err := json.Marshal(kr)
	if err != nil {
		return 0, fmt.Errorf("marshal keyring: %w", err)
	}
	data := make([]byte, 0, len(sysPrefix)+1+len(payload))
	data = append(data, sysPrefix...)
	data = append(data, fsm.SysKindSetKeyring)
	data = append(data, payload...)
	if n.raft == nil {
		return 0, ErrAlreadyClosed
	}
	if !n.IsLeader() {
		return 0, ErrNotLeader
	}
	future := n.raft.Apply(data, n.cfg.ApplyTimeout)
	if err := future.Error(); err != nil {
		return 0, mapApplyError(err)
	}
	if respErr, ok := future.Response().(error); ok && respErr != nil {
		return 0, fmt.Errorf("apply keyring: %w", respErr)
	}
	return future.Index(), nil
}

var sysPrefix = []byte{0xFF, 'R', 'S', 'Y'}

func (n *Node) handleEcho(conn net.Conn) {
	defer func() { _ = conn.Close() }()
	_ = conn.SetDeadline(time.Now().Add(5 * time.Second))
	var rw io.Reader = conn
	if n.tlsProvider != nil {
		tlsConn := tls.Server(conn, n.tlsProvider.ServerTLSConfig())
		if err := tlsConn.Handshake(); err != nil {
			n.logger.Warn("echo handler: tls handshake failed", map[string]any{"error": err.Error()})
			return
		}
		rw = tlsConn
	}
	// Bound the echo input to 64 KiB plus one byte so an oversized payload is
	// detectably rejected rather than decoded.
	const maxEchoPayload = 64 * 1024
	raw, err := io.ReadAll(io.LimitReader(rw, maxEchoPayload+1))
	if err != nil {
		n.logger.Warn("echo handler: read failed", map[string]any{"error": err.Error()})
		return
	}
	if len(raw) > maxEchoPayload {
		n.logger.Warn("echo handler: oversized payload rejected", map[string]any{"bytes": len(raw)})
		return
	}
	var echo autopilot.EchoUpdate
	decoder := json.NewDecoder(bytes.NewReader(raw))
	if err := decoder.Decode(&echo); err != nil {
		n.logger.Warn("echo handler: decode failed", map[string]any{"error": err.Error()})
		return
	}
	var extra json.RawMessage
	if err := decoder.Decode(&extra); err != io.EOF {
		n.logger.Warn("echo handler: trailing payload rejected", nil)
		return
	}
	n.onEcho(echo)
}

func (n *Node) startFollowerEchoLoop(ctx context.Context) {
	ticker := time.NewTicker(time.Second)
	defer ticker.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-ticker.C:
			if n.IsLeader() || n.raft == nil {
				continue
			}
			n.sendEcho()
		}
	}
}

func (n *Node) sendEcho() {
	leaderAddr := n.LeaderAddress()
	if leaderAddr == "" {
		return
	}
	host, _, err := net.SplitHostPort(leaderAddr)
	if err != nil {
		return
	}
	raw, err := net.DialTimeout("tcp", leaderAddr, 5*time.Second)
	if err != nil {
		n.logger.Warn("send echo: dial failed", map[string]any{"error": err.Error()})
		return
	}
	defer func() { _ = raw.Close() }()
	_ = raw.SetDeadline(time.Now().Add(5 * time.Second))
	if _, err := raw.Write(transport.EchoMagic); err != nil {
		n.logger.Warn("send echo: write magic failed", map[string]any{"error": err.Error()})
		return
	}
	var w io.Writer = raw
	if n.tlsProvider != nil {
		tlsConn := tls.Client(raw, n.tlsProvider.DialTLSConfig(host))
		if err := tlsConn.Handshake(); err != nil {
			n.logger.Warn("send echo: tls handshake failed", map[string]any{"error": err.Error()})
			return
		}
		w = tlsConn
	}
	echo := autopilot.EchoUpdate{
		NodeID:       n.nodeID,
		AppliedIndex: n.AppliedIndex(),
		Term:         n.currentTerm(),
		Timestamp:    time.Now(),
		Incarnation:  n.incarnation,
	}
	if n.keyringManager != nil {
		if kr := n.keyringManager.CurrentKeyring(); kr != nil {
			echo.InstalledTerm = kr.Term
			echo.InstalledLogIndex = kr.AppliedIndex
			echo.InstalledDigest = n.keyringManager.InstalledDigest()
			if presentation := kr.PresentationKey(); presentation != nil {
				echo.PresentationKeyID = presentation.ID
			}
		}
		echo.KeyringInstallError = n.effectiveKeyringInstallError()
	}
	_ = json.NewEncoder(w).Encode(echo)
}

func (n *Node) currentTerm() uint64 {
	if n.raft == nil {
		return 0
	}
	var term uint64
	_, _ = fmt.Sscanf(n.raft.Stats()["term"], "%d", &term)
	return term
}
