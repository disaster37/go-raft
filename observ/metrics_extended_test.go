package observ

import (
	"testing"

	"github.com/prometheus/client_golang/prometheus"
)

func gatherValue(t *testing.T, reg *prometheus.Registry, name string, labels map[string]string) (float64, bool) {
	t.Helper()
	families, err := reg.Gather()
	if err != nil {
		t.Fatalf("gather: %v", err)
	}
	for _, family := range families {
		if family.GetName() != name {
			continue
		}
	metric:
		for _, metric := range family.GetMetric() {
			for key, want := range labels {
				found := false
				for _, label := range metric.GetLabel() {
					if label.GetName() == key && label.GetValue() == want {
						found = true
						break
					}
				}
				if !found {
					continue metric
				}
			}
			if metric.GetGauge() != nil {
				return metric.GetGauge().GetValue(), true
			}
			if metric.GetCounter() != nil {
				return metric.GetCounter().GetValue(), true
			}
			return 0, true
		}
	}
	return 0, false
}

func requireMetric(t *testing.T, reg *prometheus.Registry, name string, labels map[string]string, want float64) {
	t.Helper()
	got, ok := gatherValue(t, reg, name, labels)
	if !ok || got != want {
		t.Fatalf("%s%v = %v (present=%v), want %v", name, labels, got, ok, want)
	}
}

func requireMetricAbsent(t *testing.T, reg *prometheus.Registry, name string, labels map[string]string) {
	t.Helper()
	if got, ok := gatherValue(t, reg, name, labels); ok {
		t.Fatalf("%s%v unexpectedly present with value %v", name, labels, got)
	}
}

// Every ExtendedMetricsCollector method must publish its exact value and
// labels, and the labelled gauges must reset old label sets.
func TestExtendedMetricsValuesAndLabels(t *testing.T) {
	reg := prometheus.NewRegistry()
	m := NewPrometheusMetrics(reg)

	m.SetDesiredPeers(7, 3)
	requireMetric(t, reg, "raft_desired_generation", nil, 7)
	requireMetric(t, reg, "raft_desired_replicas", nil, 3)

	m.ObserveMembershipTransition("add", 2)
	m.ObserveMembershipTransition("remove", 1)
	requireMetric(t, reg, "raft_membership_transitions_total", map[string]string{"action": "add"}, 2)
	requireMetric(t, reg, "raft_membership_transitions_total", map[string]string{"action": "remove"}, 1)

	m.SetDrainMode("restart", 1.5)
	requireMetric(t, reg, "raft_drain_mode", map[string]string{"mode": "restart"}, 1.5)
	m.SetDrainMode("timeout", 2.5)
	requireMetric(t, reg, "raft_drain_mode", map[string]string{"mode": "timeout"}, 2.5)
	requireMetricAbsent(t, reg, "raft_drain_mode", map[string]string{"mode": "restart"})

	m.SetInstalledKeyring(4, 9, "digest-a")
	requireMetric(t, reg, "raft_tls_keyring_installed_term", nil, 4)
	requireMetric(t, reg, "raft_tls_keyring_installed_index", nil, 9)
	requireMetric(t, reg, "raft_tls_keyring_installed_digest", map[string]string{"digest": "digest-a"}, 1)
	m.SetInstalledKeyring(5, 10, "digest-b")
	requireMetric(t, reg, "raft_tls_keyring_installed_digest", map[string]string{"digest": "digest-b"}, 1)
	requireMetricAbsent(t, reg, "raft_tls_keyring_installed_digest", map[string]string{"digest": "digest-a"})
	m.SetInstalledKeyring(6, 11, "")
	requireMetricAbsent(t, reg, "raft_tls_keyring_installed_digest", map[string]string{"digest": "digest-b"})

	m.IncKeyringInstallFailures()
	m.IncKeyringInstallFailures()
	requireMetric(t, reg, "raft_tls_keyring_install_failures_total", nil, 2)

	m.SetRotationPhase("staged")
	requireMetric(t, reg, "raft_tls_keyring_rotation_phase", map[string]string{"phase": "staged"}, 1)
	m.SetRotationPhase("active-dual")
	requireMetric(t, reg, "raft_tls_keyring_rotation_phase", map[string]string{"phase": "active-dual"}, 1)
	requireMetricAbsent(t, reg, "raft_tls_keyring_rotation_phase", map[string]string{"phase": "staged"})
	m.SetRotationPhase("")
	requireMetricAbsent(t, reg, "raft_tls_keyring_rotation_phase", map[string]string{"phase": "active-dual"})

	m.SetRotationGateBlockers(3)
	requireMetric(t, reg, "raft_tls_keyring_gate_blockers", nil, 3)

	m.SetKeyringCacheSource("cache")
	requireMetric(t, reg, "raft_tls_keyring_cache_source", map[string]string{"source": "cache"}, 1)
	m.SetKeyringCacheSource("secret")
	requireMetric(t, reg, "raft_tls_keyring_cache_source", map[string]string{"source": "secret"}, 1)
	requireMetricAbsent(t, reg, "raft_tls_keyring_cache_source", map[string]string{"source": "cache"})

	m.IncCleanRejoins()
	requireMetric(t, reg, "raft_clean_rejoins_total", nil, 1)

	m.SetReadiness(true)
	requireMetric(t, reg, "raft_ready", nil, 1)
	m.SetReadiness(false)
	requireMetric(t, reg, "raft_ready", nil, 0)

	// NoopMetrics implements the extended surface as no-ops.
	noop := NoopMetrics{}
	noop.SetDesiredPeers(1, 1)
	noop.ObserveMembershipTransition("add", 1)
	noop.SetDrainMode("restart", 1)
	noop.SetInstalledKeyring(1, 1, "d")
	noop.IncKeyringInstallFailures()
	noop.SetRotationPhase("stable")
	noop.SetRotationGateBlockers(1)
	noop.SetKeyringCacheSource("cache")
	noop.IncCleanRejoins()
	noop.SetReadiness(true)
}

func TestDesiredReaperMetricsValuesAndLabels(t *testing.T) {
	reg := prometheus.NewRegistry()
	m := NewPrometheusMetrics(reg)

	m.SetCommittedConfigurationAvailable(true)
	requireMetric(t, reg, "raft_committed_configuration_available", nil, 1)
	m.SetCommittedConfigurationAvailable(false)
	requireMetric(t, reg, "raft_committed_configuration_available", nil, 0)

	m.IncCommittedConfigurationScanErrors()
	m.IncCommittedConfigurationScanErrors()
	requireMetric(t, reg, "raft_committed_configuration_scan_errors_total", nil, 2)

	m.SetDesiredReaperThresholdSeconds(120)
	requireMetric(t, reg, "raft_desired_reaper_threshold_seconds", nil, 120)

	m.IncDesiredReaperSkipped("not_leader")
	m.IncDesiredReaperSkipped("not_leader")
	m.IncDesiredReaperSkipped("contact_recent")
	requireMetric(t, reg, "raft_desired_reaper_skipped_total", map[string]string{"reason": "not_leader"}, 2)
	requireMetric(t, reg, "raft_desired_reaper_skipped_total", map[string]string{"reason": "contact_recent"}, 1)

	m.IncDesiredReaperRemovals()
	requireMetric(t, reg, "raft_desired_reaper_removals_total", nil, 1)

	m.IncRemovalCatchUpSent()
	m.IncRemovalCatchUpSent()
	m.IncRemovalTargetNotCaughtUp()
	requireMetric(t, reg, "raft_removal_catchup_sent_total", nil, 2)
	requireMetric(t, reg, "raft_removal_target_not_caught_up_total", nil, 1)

	noop := NoopMetrics{}
	noop.SetCommittedConfigurationAvailable(true)
	noop.IncCommittedConfigurationScanErrors()
	noop.SetDesiredReaperThresholdSeconds(1)
	noop.IncDesiredReaperSkipped("desired_read")
	noop.IncDesiredReaperRemovals()
	noop.IncRemovalCatchUpSent()
	noop.IncRemovalTargetNotCaughtUp()
}
