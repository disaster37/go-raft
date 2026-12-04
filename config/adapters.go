package config

import "time"

// DaggerKubernetesConfig mirrors the Raft-relevant subset of the
// dagger-kubernetes supervisor configuration. Zero values fall back to
// library defaults except PKIMode: an empty PKIMode keeps SharedCA for
// existing installations. New installations must request self-signed
// explicitly. KeyringRotationEnabled and BatchApplyCh stay at the library
// default (enabled) when nil.
type DaggerKubernetesConfig struct {
	Dir                      string
	NodeID                   string
	BindAddr                 string
	AdvertiseAddr            string
	AdvertiseResolveTimeout  time.Duration
	Peers                    []PeerConfig
	Replicas                 int
	StatefulSetName          string
	HeadlessService          string
	Namespace                string
	ClusterDomain            string
	RaftPort                 int
	ApplyTimeout             time.Duration
	LeaderWaitTimeout        time.Duration
	SnapshotThreshold        uint64
	SnapshotInterval         time.Duration
	SnapshotRetain           int
	TrailingLogs             uint64
	PerformanceMultiplier    float64
	RaftLogCacheSize         int
	MaxAppendEntries         int
	BatchApplyCh             *bool
	MaxEntrySize             uint64
	NoSnapshotRestoreOnStart bool
	TerminationGracePeriod   time.Duration
	RecoveryMode             bool
	SingleNodeRecovery       bool
	NonVoter                 bool
	FollowerLastContactMax   time.Duration
	TransportMaxPool         int
	TransportTimeout         time.Duration
	TransportMaxDialRetries  int
	TransportDialRetryBase   time.Duration
	TLSEnabled               bool
	TLSDir                   string
	PKIMode                  PKIMode
	TLSValidity              time.Duration
	CAValidity               time.Duration
	SafetyMargin             time.Duration
	TLSOrganization          string
	ExtraSANs                []string
	CACertPath               string
	CertPath                 string
	KeyPath                  string
	CASecret                 string
	CABootstrap              bool
	ClientAuth               bool
	SecretPollTimeout        time.Duration
	ReloadPollInterval       time.Duration
	KeyringRotationEnabled   *bool
	RotationPeriod           time.Duration
	RotationCheckInterval    time.Duration
	EncryptionKey            string
	AutopilotEnabled         bool
	CleanupDeadServers       bool
	MinQuorum                int
}

// FromDaggerKubernetes maps the dagger-kubernetes configuration shape to a
// Config. It selects raft-boltdb, auto CA multi-node, and a transport pool of
// 1. An empty PKIMode selects shared-ca for compatibility; callers that want
// self-signed must ask for it explicitly.
func FromDaggerKubernetes(in DaggerKubernetesConfig) Config {
	cfg := DefaultConfig()
	cfg.Dir = in.Dir
	cfg.NodeID = in.NodeID
	cfg.BindAddr = in.BindAddr
	cfg.AdvertiseAddr = in.AdvertiseAddr
	cfg.AdvertiseResolveTimeout = in.AdvertiseResolveTimeout
	cfg.Discovery.Peers = in.Peers
	cfg.Discovery.Replicas = in.Replicas
	cfg.Discovery.StatefulSetName = in.StatefulSetName
	cfg.Discovery.HeadlessService = in.HeadlessService
	cfg.Discovery.Namespace = in.Namespace
	cfg.Discovery.ClusterDomain = in.ClusterDomain
	cfg.Discovery.RaftPort = in.RaftPort
	cfg.ApplyTimeout = in.ApplyTimeout
	cfg.LeaderWaitTimeout = in.LeaderWaitTimeout
	cfg.SnapshotThreshold = in.SnapshotThreshold
	cfg.SnapshotInterval = in.SnapshotInterval
	cfg.SnapshotRetain = in.SnapshotRetain
	cfg.TrailingLogs = in.TrailingLogs
	cfg.PerformanceMultiplier = in.PerformanceMultiplier
	cfg.RaftLogCacheSize = in.RaftLogCacheSize
	cfg.MaxAppendEntries = in.MaxAppendEntries
	if in.BatchApplyCh != nil {
		cfg.BatchApplyCh = *in.BatchApplyCh
	}
	cfg.MaxEntrySize = in.MaxEntrySize
	cfg.NoSnapshotRestoreOnStart = in.NoSnapshotRestoreOnStart
	cfg.TerminationGracePeriod = in.TerminationGracePeriod
	cfg.RecoveryMode = in.RecoveryMode
	cfg.SingleNodeRecovery = in.SingleNodeRecovery
	cfg.NonVoter = in.NonVoter
	cfg.FollowerLastContactMax = in.FollowerLastContactMax
	cfg.Transport.MaxPool = in.TransportMaxPool
	cfg.Transport.Timeout = in.TransportTimeout
	cfg.Transport.MaxDialRetries = in.TransportMaxDialRetries
	cfg.Transport.DialRetryBase = in.TransportDialRetryBase
	cfg.Storage.Backend = StorageBackendRaftBoltDB
	cfg.Storage.AtRestKey = in.EncryptionKey
	cfg.TLS.Enabled = in.TLSEnabled
	cfg.TLS.Dir = in.TLSDir
	cfg.TLS.PKIMode = adapterPKIMode(in.PKIMode)
	cfg.TLS.Validity = in.TLSValidity
	cfg.TLS.CAValidity = in.CAValidity
	cfg.TLS.SafetyMargin = in.SafetyMargin
	cfg.TLS.Organization = in.TLSOrganization
	cfg.TLS.ExtraSANs = in.ExtraSANs
	cfg.TLS.CACertPath = in.CACertPath
	cfg.TLS.CertPath = in.CertPath
	cfg.TLS.KeyPath = in.KeyPath
	cfg.TLS.CASecret = in.CASecret
	cfg.TLS.CABootstrap = in.CABootstrap
	cfg.TLS.AllowAutoCAMultiNode = true
	cfg.TLS.ClientAuth = in.ClientAuth
	cfg.TLS.SecretPollTimeout = in.SecretPollTimeout
	cfg.TLS.ReloadPollInterval = in.ReloadPollInterval
	if in.KeyringRotationEnabled != nil {
		cfg.TLS.KeyringRotationEnabled = *in.KeyringRotationEnabled
	}
	cfg.TLS.RotationPeriod = in.RotationPeriod
	cfg.TLS.RotationCheckInterval = in.RotationCheckInterval
	cfg.Autopilot.Enabled = in.AutopilotEnabled
	cfg.Autopilot.CleanupDeadServers = in.CleanupDeadServers
	cfg.Autopilot.MinQuorum = in.MinQuorum
	ApplyDefaults(&cfg)
	return cfg
}

// adapterPKIMode keeps SharedCA for existing callers that do not set a mode.
// A non-empty value is passed through so Validate rejects unknown modes.
func adapterPKIMode(mode PKIMode) PKIMode {
	if mode == "" {
		return PKIModeSharedCA
	}
	return mode
}

// GohookbridgeFlags mirrors the Raft-relevant subset of the gohookbridge
// command-line flags.
type GohookbridgeFlags struct {
	Dir                      string
	NodeID                   string
	BindAddr                 string
	AdvertiseAddr            string
	AdvertiseResolveTimeout  time.Duration
	Peers                    []PeerConfig
	Replicas                 int
	StatefulSetName          string
	HeadlessService          string
	Namespace                string
	ClusterDomain            string
	RaftPort                 int
	ApplyTimeout             time.Duration
	LeaderWaitTimeout        time.Duration
	SnapshotThreshold        uint64
	SnapshotInterval         time.Duration
	SnapshotRetain           int
	TrailingLogs             uint64
	PerformanceMultiplier    float64
	RaftLogCacheSize         int
	MaxAppendEntries         int
	BatchApplyCh             *bool
	MaxEntrySize             uint64
	NoSnapshotRestoreOnStart bool
	TerminationGracePeriod   time.Duration
	RecoveryMode             bool
	SingleNodeRecovery       bool
	NonVoter                 bool
	FollowerLastContactMax   time.Duration
	TransportMaxPool         int
	TransportTimeout         time.Duration
	TransportMaxDialRetries  int
	TransportDialRetryBase   time.Duration
	TLSEnabled               bool
	TLSDir                   string
	PKIMode                  PKIMode
	TLSValidity              time.Duration
	CAValidity               time.Duration
	SafetyMargin             time.Duration
	TLSOrganization          string
	ExtraSANs                []string
	CACertPath               string
	CertPath                 string
	KeyPath                  string
	ClientAuth               bool
	ReloadPollInterval       time.Duration
	AtRestKeyFile            string
	KeyringRotation          bool
	RotationPeriod           time.Duration
	RotationCheckInterval    time.Duration
}

// FromGohookbridgeFlags maps the gohookbridge flag shape to a Config. It
// selects the shared single-file bbolt backend and keeps
// AllowAutoCAMultiNode=false (the F14 policy: multi-node requires manual
// certificates).
func FromGohookbridgeFlags(in GohookbridgeFlags) Config {
	cfg := DefaultConfig()
	cfg.Dir = in.Dir
	cfg.NodeID = in.NodeID
	cfg.BindAddr = in.BindAddr
	cfg.AdvertiseAddr = in.AdvertiseAddr
	cfg.AdvertiseResolveTimeout = in.AdvertiseResolveTimeout
	cfg.Discovery.Peers = in.Peers
	cfg.Discovery.Replicas = in.Replicas
	cfg.Discovery.StatefulSetName = in.StatefulSetName
	cfg.Discovery.HeadlessService = in.HeadlessService
	cfg.Discovery.Namespace = in.Namespace
	cfg.Discovery.ClusterDomain = in.ClusterDomain
	cfg.Discovery.RaftPort = in.RaftPort
	cfg.ApplyTimeout = in.ApplyTimeout
	cfg.LeaderWaitTimeout = in.LeaderWaitTimeout
	cfg.SnapshotThreshold = in.SnapshotThreshold
	cfg.SnapshotInterval = in.SnapshotInterval
	cfg.SnapshotRetain = in.SnapshotRetain
	cfg.TrailingLogs = in.TrailingLogs
	cfg.PerformanceMultiplier = in.PerformanceMultiplier
	cfg.RaftLogCacheSize = in.RaftLogCacheSize
	cfg.MaxAppendEntries = in.MaxAppendEntries
	if in.BatchApplyCh != nil {
		cfg.BatchApplyCh = *in.BatchApplyCh
	}
	cfg.MaxEntrySize = in.MaxEntrySize
	cfg.NoSnapshotRestoreOnStart = in.NoSnapshotRestoreOnStart
	cfg.TerminationGracePeriod = in.TerminationGracePeriod
	cfg.RecoveryMode = in.RecoveryMode
	cfg.SingleNodeRecovery = in.SingleNodeRecovery
	cfg.NonVoter = in.NonVoter
	cfg.FollowerLastContactMax = in.FollowerLastContactMax
	cfg.Transport.MaxPool = in.TransportMaxPool
	cfg.Transport.Timeout = in.TransportTimeout
	cfg.Transport.MaxDialRetries = in.TransportMaxDialRetries
	cfg.Transport.DialRetryBase = in.TransportDialRetryBase
	cfg.Storage.Backend = StorageBackendSharedBolt
	cfg.Storage.AtRestKeyFile = in.AtRestKeyFile
	cfg.TLS.Enabled = in.TLSEnabled
	cfg.TLS.Dir = in.TLSDir
	cfg.TLS.PKIMode = adapterPKIMode(in.PKIMode)
	cfg.TLS.Validity = in.TLSValidity
	cfg.TLS.CAValidity = in.CAValidity
	cfg.TLS.SafetyMargin = in.SafetyMargin
	cfg.TLS.Organization = in.TLSOrganization
	cfg.TLS.ExtraSANs = in.ExtraSANs
	cfg.TLS.CACertPath = in.CACertPath
	cfg.TLS.CertPath = in.CertPath
	cfg.TLS.KeyPath = in.KeyPath
	cfg.TLS.AllowAutoCAMultiNode = false
	cfg.TLS.ClientAuth = in.ClientAuth
	cfg.TLS.ReloadPollInterval = in.ReloadPollInterval
	cfg.TLS.KeyringRotationEnabled = in.KeyringRotation
	cfg.TLS.RotationPeriod = in.RotationPeriod
	cfg.TLS.RotationCheckInterval = in.RotationCheckInterval
	ApplyDefaults(&cfg)
	return cfg
}
