package observ

import (
	"errors"
	"strconv"

	"github.com/prometheus/client_golang/prometheus"
)

// MetricsCollector is the metrics surface used by the raft packages.
type MetricsCollector interface {
	UpdateFromRaftStats(stats map[string]string)
	IncLeaderChanges()
	ObserveFollowerHeartbeat(followerID string, ageMs float64)
	ObserveAppliedIndexDelta(followerID string, delta float64)
	IncJoinAttempts()
	IncJoinFailures()
	IncDNSResolutionFailures()
	IncDialRetries()
	IncLeadershipTransfers()
	IncDeadServersDetected()
	SetKeyringTerm(term uint64)
	SetKeyringActiveKeyAgeSeconds(seconds float64)
	IncKeyringRotations(status string)
}

// ExtendedMetricsCollector is the optional lifecycle metrics surface. It is
// accessed via type assertions so existing external MetricsCollector
// implementations remain source-compatible.
type ExtendedMetricsCollector interface {
	SetDesiredPeers(generation int64, replicas int)
	ObserveMembershipTransition(action string, count int)
	SetDrainMode(mode string, seconds float64)
	SetInstalledKeyring(term, index uint64, digest string)
	IncKeyringInstallFailures()
	SetRotationPhase(phase string)
	SetRotationGateBlockers(count int)
	SetKeyringCacheSource(source string)
	IncCleanRejoins()
	SetReadiness(ready bool)
}

// DesiredReaperMetricsCollector is the optional committed-membership and
// desired-aware reaper metrics surface. It is separate from the required
// MetricsCollector interface so existing implementations stay compatible.
type DesiredReaperMetricsCollector interface {
	SetCommittedConfigurationAvailable(available bool)
	IncCommittedConfigurationScanErrors()
	SetDesiredReaperThresholdSeconds(seconds float64)
	IncDesiredReaperSkipped(reason string)
	IncDesiredReaperRemovals()
}

// RemovalCatchUpMetricsCollector is the optional committed-removal
// notification surface. It is separate from the required MetricsCollector
// interface so existing implementations stay compatible.
type RemovalCatchUpMetricsCollector interface {
	IncRemovalCatchUpSent()
	IncRemovalTargetNotCaughtUp()
}

// NoopMetrics discards every metric update.
type NoopMetrics struct{}

// NewNoopMetrics returns a MetricsCollector that discards all updates.
func NewNoopMetrics() MetricsCollector { return NoopMetrics{} }

func (NoopMetrics) UpdateFromRaftStats(map[string]string)      {}
func (NoopMetrics) IncLeaderChanges()                          {}
func (NoopMetrics) ObserveFollowerHeartbeat(string, float64)   {}
func (NoopMetrics) ObserveAppliedIndexDelta(string, float64)   {}
func (NoopMetrics) IncJoinAttempts()                           {}
func (NoopMetrics) IncJoinFailures()                           {}
func (NoopMetrics) IncDNSResolutionFailures()                  {}
func (NoopMetrics) IncDialRetries()                            {}
func (NoopMetrics) IncLeadershipTransfers()                    {}
func (NoopMetrics) IncDeadServersDetected()                    {}
func (NoopMetrics) SetKeyringTerm(uint64)                      {}
func (NoopMetrics) SetKeyringActiveKeyAgeSeconds(float64)      {}
func (NoopMetrics) IncKeyringRotations(string)                 {}
func (NoopMetrics) SetDesiredPeers(int64, int)                 {}
func (NoopMetrics) ObserveMembershipTransition(string, int)    {}
func (NoopMetrics) SetDrainMode(string, float64)               {}
func (NoopMetrics) SetInstalledKeyring(uint64, uint64, string) {}
func (NoopMetrics) IncKeyringInstallFailures()                 {}
func (NoopMetrics) SetRotationPhase(string)                    {}
func (NoopMetrics) SetRotationGateBlockers(int)                {}
func (NoopMetrics) SetKeyringCacheSource(string)               {}
func (NoopMetrics) IncCleanRejoins()                           {}
func (NoopMetrics) SetReadiness(bool)                          {}
func (NoopMetrics) SetCommittedConfigurationAvailable(bool)    {}
func (NoopMetrics) IncCommittedConfigurationScanErrors()       {}
func (NoopMetrics) SetDesiredReaperThresholdSeconds(float64)   {}
func (NoopMetrics) IncDesiredReaperSkipped(string)             {}
func (NoopMetrics) IncDesiredReaperRemovals()                  {}
func (NoopMetrics) IncRemovalCatchUpSent()                     {}
func (NoopMetrics) IncRemovalTargetNotCaughtUp()               {}

// PrometheusMetrics is the Prometheus-backed MetricsCollector.
type PrometheusMetrics struct {
	state              prometheus.Gauge
	term               prometheus.Gauge
	lastLogIndex       prometheus.Gauge
	commitIndex        prometheus.Gauge
	appliedIndex       prometheus.Gauge
	fsmPending         prometheus.Gauge
	numPeers           prometheus.Gauge
	leaderChanges      prometheus.Counter
	joinAttempts       prometheus.Counter
	joinFailures       prometheus.Counter
	dnsFailures        prometheus.Counter
	dialRetries        prometheus.Counter
	leadershipTransfer prometheus.Counter
	deadServers        prometheus.Counter
	followerHeartbeat  *prometheus.GaugeVec
	appliedIndexDelta  *prometheus.GaugeVec
	keyringTerm        prometheus.Gauge
	keyringActiveAge   prometheus.Gauge
	keyringRotations   *prometheus.CounterVec

	desiredGeneration      prometheus.Gauge
	desiredReplicas        prometheus.Gauge
	membershipTransitions  *prometheus.CounterVec
	drainMode              *prometheus.GaugeVec
	installedKeyringTerm   prometheus.Gauge
	installedKeyringIndex  prometheus.Gauge
	installedKeyringDigest *prometheus.GaugeVec
	keyringInstallFailures prometheus.Counter
	rotationPhase          *prometheus.GaugeVec
	rotationGateBlockers   prometheus.Gauge
	cacheSource            *prometheus.GaugeVec
	cleanRejoins           prometheus.Counter
	readiness              prometheus.Gauge

	committedConfigurationAvailable  prometheus.Gauge
	committedConfigurationScanErrors prometheus.Counter
	desiredReaperThreshold           prometheus.Gauge
	desiredReaperSkipped             *prometheus.CounterVec
	desiredReaperRemovals            prometheus.Counter

	removalCatchUpSent       prometheus.Counter
	removalTargetNotCaughtUp prometheus.Counter
}

// NewPrometheusMetrics creates and registers the raft metrics on reg. A nil
// registry uses prometheus.DefaultRegisterer. Already-registered collectors
// are reused so multiple nodes in one process do not panic.
func NewPrometheusMetrics(reg prometheus.Registerer) *PrometheusMetrics {
	if reg == nil {
		reg = prometheus.DefaultRegisterer
	}
	m := &PrometheusMetrics{
		state: prometheus.NewGauge(prometheus.GaugeOpts{
			Name: "raft_state",
			Help: "Current Raft state (0=Follower, 1=Candidate, 2=Leader).",
		}),
		term: prometheus.NewGauge(prometheus.GaugeOpts{
			Name: "raft_term",
			Help: "Current Raft term.",
		}),
		lastLogIndex: prometheus.NewGauge(prometheus.GaugeOpts{
			Name: "raft_last_log_index",
			Help: "Last log index.",
		}),
		commitIndex: prometheus.NewGauge(prometheus.GaugeOpts{
			Name: "raft_commit_index",
			Help: "Commit index.",
		}),
		appliedIndex: prometheus.NewGauge(prometheus.GaugeOpts{
			Name: "raft_applied_index",
			Help: "Applied index.",
		}),
		fsmPending: prometheus.NewGauge(prometheus.GaugeOpts{
			Name: "raft_fsm_pending",
			Help: "Number of pending FSM mutations.",
		}),
		numPeers: prometheus.NewGauge(prometheus.GaugeOpts{
			Name: "raft_num_peers",
			Help: "Number of peers in the cluster.",
		}),
		leaderChanges: prometheus.NewCounter(prometheus.CounterOpts{
			Name: "raft_leader_changes_total",
			Help: "Total number of leader changes observed.",
		}),
		joinAttempts: prometheus.NewCounter(prometheus.CounterOpts{
			Name: "raft_join_attempts_total",
			Help: "Total number of join attempts.",
		}),
		joinFailures: prometheus.NewCounter(prometheus.CounterOpts{
			Name: "raft_join_failures_total",
			Help: "Total number of failed join attempts.",
		}),
		dnsFailures: prometheus.NewCounter(prometheus.CounterOpts{
			Name: "raft_dns_resolution_failures_total",
			Help: "Total number of DNS resolution failures.",
		}),
		dialRetries: prometheus.NewCounter(prometheus.CounterOpts{
			Name: "raft_dial_retries_total",
			Help: "Total number of transport dial retries.",
		}),
		leadershipTransfer: prometheus.NewCounter(prometheus.CounterOpts{
			Name: "raft_leadership_transfers_total",
			Help: "Total number of leadership transfers.",
		}),
		deadServers: prometheus.NewCounter(prometheus.CounterOpts{
			Name: "raft_dead_servers_detected_total",
			Help: "Total number of dead servers detected by autopilot.",
		}),
		followerHeartbeat: prometheus.NewGaugeVec(prometheus.GaugeOpts{
			Name: "raft_follower_heartbeat_age_ms",
			Help: "Milliseconds since the last heartbeat from each follower.",
		}, []string{"follower_id"}),
		appliedIndexDelta: prometheus.NewGaugeVec(prometheus.GaugeOpts{
			Name: "raft_applied_index_delta",
			Help: "Difference between the leader and follower applied index.",
		}, []string{"follower_id"}),
		keyringTerm: prometheus.NewGauge(prometheus.GaugeOpts{
			Name: "raft_tls_keyring_term",
			Help: "Current in-band TLS keyring term.",
		}),
		keyringActiveAge: prometheus.NewGauge(prometheus.GaugeOpts{
			Name: "raft_tls_keyring_active_key_age_seconds",
			Help: "Age of the active TLS keyring key in seconds.",
		}),
		keyringRotations: prometheus.NewCounterVec(prometheus.CounterOpts{
			Name: "raft_tls_keyring_rotations_total",
			Help: "Total number of TLS keyring rotations by status.",
		}, []string{"status"}),
		desiredGeneration: prometheus.NewGauge(prometheus.GaugeOpts{
			Name: "raft_desired_generation",
			Help: "Generation of the live desired StatefulSet specification.",
		}),
		desiredReplicas: prometheus.NewGauge(prometheus.GaugeOpts{
			Name: "raft_desired_replicas",
			Help: "Number of desired peers.",
		}),
		membershipTransitions: prometheus.NewCounterVec(prometheus.CounterOpts{
			Name: "raft_membership_transitions_total",
			Help: "Total membership transitions by action.",
		}, []string{"action"}),
		drainMode: prometheus.NewGaugeVec(prometheus.GaugeOpts{
			Name: "raft_drain_mode",
			Help: "Current drain mode (1 for the active mode).",
		}, []string{"mode"}),
		installedKeyringTerm: prometheus.NewGauge(prometheus.GaugeOpts{
			Name: "raft_tls_keyring_installed_term",
			Help: "Term of the durably installed TLS keyring.",
		}),
		installedKeyringIndex: prometheus.NewGauge(prometheus.GaugeOpts{
			Name: "raft_tls_keyring_installed_index",
			Help: "Raft log index of the durably installed TLS keyring.",
		}),
		installedKeyringDigest: prometheus.NewGaugeVec(prometheus.GaugeOpts{
			Name: "raft_tls_keyring_installed_digest",
			Help: "Currently installed TLS keyring digest.",
		}, []string{"digest"}),
		keyringInstallFailures: prometheus.NewCounter(prometheus.CounterOpts{
			Name: "raft_tls_keyring_install_failures_total",
			Help: "Total number of failed durable TLS keyring installations.",
		}),
		rotationPhase: prometheus.NewGaugeVec(prometheus.GaugeOpts{
			Name: "raft_tls_keyring_rotation_phase",
			Help: "Current keyring rotation phase (1 for the active phase).",
		}, []string{"phase"}),
		rotationGateBlockers: prometheus.NewGauge(prometheus.GaugeOpts{
			Name: "raft_tls_keyring_gate_blockers",
			Help: "Number of configured servers blocking the current rotation gate.",
		}),
		cacheSource: prometheus.NewGaugeVec(prometheus.GaugeOpts{
			Name: "raft_tls_keyring_cache_source",
			Help: "Keyring recovery source (1 for the selected source).",
		}, []string{"source"}),
		cleanRejoins: prometheus.NewCounter(prometheus.CounterOpts{
			Name: "raft_clean_rejoins_total",
			Help: "Total automatic clean rejoins.",
		}),
		readiness: prometheus.NewGauge(prometheus.GaugeOpts{
			Name: "raft_ready",
			Help: "Whether the node is ready (1) or not (0).",
		}),
		committedConfigurationAvailable: prometheus.NewGauge(prometheus.GaugeOpts{
			Name: "raft_committed_configuration_available",
			Help: "Whether a committed configuration could be proven from retained logs (1) or not (0).",
		}),
		committedConfigurationScanErrors: prometheus.NewCounter(prometheus.CounterOpts{
			Name: "raft_committed_configuration_scan_errors_total",
			Help: "Total transient committed-configuration log scan errors.",
		}),
		desiredReaperThreshold: prometheus.NewGauge(prometheus.GaugeOpts{
			Name: "raft_desired_reaper_threshold_seconds",
			Help: "Effective no-contact threshold before a non-desired server may be reaped.",
		}),
		desiredReaperSkipped: prometheus.NewCounterVec(prometheus.CounterOpts{
			Name: "raft_desired_reaper_skipped_total",
			Help: "Total desired-aware reaper passes skipped by reason.",
		}, []string{"reason"}),
		desiredReaperRemovals: prometheus.NewCounter(prometheus.CounterOpts{
			Name: "raft_desired_reaper_removals_total",
			Help: "Total committed removals performed by the desired-aware reaper.",
		}),
		removalCatchUpSent: prometheus.NewCounter(prometheus.CounterOpts{
			Name: "raft_removal_catchup_sent_total",
			Help: "Total removal catch-up AppendEntries requests sent to a lagging removed target.",
		}),
		removalTargetNotCaughtUp: prometheus.NewCounter(prometheus.CounterOpts{
			Name: "raft_removal_target_not_caught_up_total",
			Help: "Total committed removals whose target could not be proven caught up.",
		}),
	}
	m.state = registerCollector(reg, m.state)
	m.term = registerCollector(reg, m.term)
	m.lastLogIndex = registerCollector(reg, m.lastLogIndex)
	m.commitIndex = registerCollector(reg, m.commitIndex)
	m.appliedIndex = registerCollector(reg, m.appliedIndex)
	m.fsmPending = registerCollector(reg, m.fsmPending)
	m.numPeers = registerCollector(reg, m.numPeers)
	m.leaderChanges = registerCollector(reg, m.leaderChanges)
	m.joinAttempts = registerCollector(reg, m.joinAttempts)
	m.joinFailures = registerCollector(reg, m.joinFailures)
	m.dnsFailures = registerCollector(reg, m.dnsFailures)
	m.dialRetries = registerCollector(reg, m.dialRetries)
	m.leadershipTransfer = registerCollector(reg, m.leadershipTransfer)
	m.deadServers = registerCollector(reg, m.deadServers)
	m.followerHeartbeat = registerCollector(reg, m.followerHeartbeat)
	m.appliedIndexDelta = registerCollector(reg, m.appliedIndexDelta)
	m.keyringTerm = registerCollector(reg, m.keyringTerm)
	m.keyringActiveAge = registerCollector(reg, m.keyringActiveAge)
	m.keyringRotations = registerCollector(reg, m.keyringRotations)
	m.desiredGeneration = registerCollector(reg, m.desiredGeneration)
	m.desiredReplicas = registerCollector(reg, m.desiredReplicas)
	m.membershipTransitions = registerCollector(reg, m.membershipTransitions)
	m.drainMode = registerCollector(reg, m.drainMode)
	m.installedKeyringTerm = registerCollector(reg, m.installedKeyringTerm)
	m.installedKeyringIndex = registerCollector(reg, m.installedKeyringIndex)
	m.installedKeyringDigest = registerCollector(reg, m.installedKeyringDigest)
	m.keyringInstallFailures = registerCollector(reg, m.keyringInstallFailures)
	m.rotationPhase = registerCollector(reg, m.rotationPhase)
	m.rotationGateBlockers = registerCollector(reg, m.rotationGateBlockers)
	m.cacheSource = registerCollector(reg, m.cacheSource)
	m.cleanRejoins = registerCollector(reg, m.cleanRejoins)
	m.readiness = registerCollector(reg, m.readiness)
	m.committedConfigurationAvailable = registerCollector(reg, m.committedConfigurationAvailable)
	m.committedConfigurationScanErrors = registerCollector(reg, m.committedConfigurationScanErrors)
	m.desiredReaperThreshold = registerCollector(reg, m.desiredReaperThreshold)
	m.desiredReaperSkipped = registerCollector(reg, m.desiredReaperSkipped)
	m.desiredReaperRemovals = registerCollector(reg, m.desiredReaperRemovals)
	m.removalCatchUpSent = registerCollector(reg, m.removalCatchUpSent)
	m.removalTargetNotCaughtUp = registerCollector(reg, m.removalTargetNotCaughtUp)
	return m
}

func registerCollector[T prometheus.Collector](reg prometheus.Registerer, c T) T {
	if err := reg.Register(c); err != nil {
		var already prometheus.AlreadyRegisteredError
		if errors.As(err, &already) {
			if existing, ok := already.ExistingCollector.(T); ok {
				return existing
			}
		}
		panic(err)
	}
	return c
}

// UpdateFromRaftStats updates gauges from raft.Stats().
func (m *PrometheusMetrics) UpdateFromRaftStats(stats map[string]string) {
	if v, ok := stats["state"]; ok {
		switch v {
		case "Follower":
			m.state.Set(0)
		case "Candidate":
			m.state.Set(1)
		case "Leader":
			m.state.Set(2)
		}
	}
	setGauge := func(g prometheus.Gauge, key string) {
		if raw, ok := stats[key]; ok {
			if f, err := strconv.ParseFloat(raw, 64); err == nil {
				g.Set(f)
			}
		}
	}
	setGauge(m.term, "term")
	setGauge(m.lastLogIndex, "last_log_index")
	setGauge(m.commitIndex, "commit_index")
	setGauge(m.appliedIndex, "applied_index")
	setGauge(m.fsmPending, "fsm_pending")
	setGauge(m.numPeers, "num_peers")
}

func (m *PrometheusMetrics) IncLeaderChanges() { m.leaderChanges.Inc() }
func (m *PrometheusMetrics) ObserveFollowerHeartbeat(id string, v float64) {
	m.followerHeartbeat.WithLabelValues(id).Set(v)
}
func (m *PrometheusMetrics) ObserveAppliedIndexDelta(id string, v float64) {
	m.appliedIndexDelta.WithLabelValues(id).Set(v)
}
func (m *PrometheusMetrics) IncJoinAttempts()           { m.joinAttempts.Inc() }
func (m *PrometheusMetrics) IncJoinFailures()           { m.joinFailures.Inc() }
func (m *PrometheusMetrics) IncDNSResolutionFailures()  { m.dnsFailures.Inc() }
func (m *PrometheusMetrics) IncDialRetries()            { m.dialRetries.Inc() }
func (m *PrometheusMetrics) IncLeadershipTransfers()    { m.leadershipTransfer.Inc() }
func (m *PrometheusMetrics) IncDeadServersDetected()    { m.deadServers.Inc() }
func (m *PrometheusMetrics) SetKeyringTerm(term uint64) { m.keyringTerm.Set(float64(term)) }
func (m *PrometheusMetrics) SetKeyringActiveKeyAgeSeconds(v float64) {
	m.keyringActiveAge.Set(v)
}
func (m *PrometheusMetrics) IncKeyringRotations(status string) {
	m.keyringRotations.WithLabelValues(status).Inc()
}

func (m *PrometheusMetrics) SetDesiredPeers(generation int64, replicas int) {
	m.desiredGeneration.Set(float64(generation))
	m.desiredReplicas.Set(float64(replicas))
}

func (m *PrometheusMetrics) ObserveMembershipTransition(action string, count int) {
	m.membershipTransitions.WithLabelValues(action).Add(float64(count))
}

func (m *PrometheusMetrics) SetDrainMode(mode string, seconds float64) {
	m.drainMode.Reset()
	m.drainMode.WithLabelValues(mode).Set(seconds)
}

func (m *PrometheusMetrics) SetInstalledKeyring(term, index uint64, digest string) {
	m.installedKeyringTerm.Set(float64(term))
	m.installedKeyringIndex.Set(float64(index))
	m.installedKeyringDigest.Reset()
	if digest != "" {
		m.installedKeyringDigest.WithLabelValues(digest).Set(1)
	}
}

func (m *PrometheusMetrics) IncKeyringInstallFailures() { m.keyringInstallFailures.Inc() }

func (m *PrometheusMetrics) SetRotationPhase(phase string) {
	m.rotationPhase.Reset()
	if phase != "" {
		m.rotationPhase.WithLabelValues(phase).Set(1)
	}
}

func (m *PrometheusMetrics) SetRotationGateBlockers(count int) {
	m.rotationGateBlockers.Set(float64(count))
}

func (m *PrometheusMetrics) SetKeyringCacheSource(source string) {
	m.cacheSource.Reset()
	if source != "" {
		m.cacheSource.WithLabelValues(source).Set(1)
	}
}

func (m *PrometheusMetrics) IncCleanRejoins() { m.cleanRejoins.Inc() }

func (m *PrometheusMetrics) SetReadiness(ready bool) {
	if ready {
		m.readiness.Set(1)
		return
	}
	m.readiness.Set(0)
}

func (m *PrometheusMetrics) SetCommittedConfigurationAvailable(available bool) {
	if available {
		m.committedConfigurationAvailable.Set(1)
		return
	}
	m.committedConfigurationAvailable.Set(0)
}

func (m *PrometheusMetrics) IncCommittedConfigurationScanErrors() {
	m.committedConfigurationScanErrors.Inc()
}

func (m *PrometheusMetrics) SetDesiredReaperThresholdSeconds(seconds float64) {
	m.desiredReaperThreshold.Set(seconds)
}

func (m *PrometheusMetrics) IncDesiredReaperSkipped(reason string) {
	m.desiredReaperSkipped.WithLabelValues(reason).Inc()
}

func (m *PrometheusMetrics) IncDesiredReaperRemovals() {
	m.desiredReaperRemovals.Inc()
}

func (m *PrometheusMetrics) IncRemovalCatchUpSent() {
	m.removalCatchUpSent.Inc()
}

func (m *PrometheusMetrics) IncRemovalTargetNotCaughtUp() {
	m.removalTargetNotCaughtUp.Inc()
}
