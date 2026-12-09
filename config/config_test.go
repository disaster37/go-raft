package config

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/spf13/viper"
)

func TestDefaultConfig(t *testing.T) {
	cfg := DefaultConfig()
	if cfg.Discovery.Replicas != 1 {
		t.Fatalf("replicas = %d", cfg.Discovery.Replicas)
	}
	if cfg.Storage.Backend != StorageBackendRaftBoltDB {
		t.Fatalf("backend = %q", cfg.Storage.Backend)
	}
	if cfg.TLS.PKIMode != PKIModeSelfSigned {
		t.Fatalf("pki mode = %q", cfg.TLS.PKIMode)
	}
	if cfg.PerformanceMultiplier != 5.0 {
		t.Fatalf("multiplier = %f", cfg.PerformanceMultiplier)
	}
	if cfg.Transport.EchoMaxConcurrent != 64 || cfg.Transport.EchoPeekTimeout != time.Second {
		t.Fatalf("transport echo defaults = %+v", cfg.Transport)
	}
}

func TestApplyDefaults(t *testing.T) {
	cfg := Config{}
	ApplyDefaults(&cfg)
	if cfg.Dir == "" || cfg.BindAddr == "" || cfg.ApplyTimeout == 0 {
		t.Fatalf("defaults not applied: %+v", cfg)
	}
	ApplyDefaults(nil)
}

func TestParseExtendedDuration(t *testing.T) {
	tests := []struct {
		in      string
		want    time.Duration
		wantErr bool
	}{
		{"7d", 7 * 24 * time.Hour, false},
		{"2w", 14 * 24 * time.Hour, false},
		{"1.5d", 36 * time.Hour, false},
		{"1.5d12h", 48 * time.Hour, false},
		{"1h30m", 90 * time.Minute, false},
		{"bad", 0, true},
		{"1x", 0, true},
		{"1d2x", 0, true},
	}
	for _, tt := range tests {
		got, err := ParseExtendedDuration(tt.in)
		if (err != nil) != tt.wantErr {
			t.Fatalf("ParseExtendedDuration(%q) err = %v, wantErr %v", tt.in, err, tt.wantErr)
		}
		if err == nil && got != tt.want {
			t.Fatalf("ParseExtendedDuration(%q) = %v, want %v", tt.in, got, tt.want)
		}
	}
}

func TestDecodeSettingsDottedKeys(t *testing.T) {
	settings := map[string]any{
		"dir":           "/tmp/raft",
		"apply_timeout": "7d",
		"discovery": map[string]any{
			"replicas": 3,
			"peers": []any{
				map[string]any{"id": "a", "address": "a:1"},
			},
		},
	}
	var cfg Config
	if err := DecodeSettings(settings, &cfg); err != nil {
		t.Fatalf("DecodeSettings: %v", err)
	}
	if cfg.Dir != "/tmp/raft" {
		t.Fatalf("dir = %q", cfg.Dir)
	}
	if cfg.ApplyTimeout != 7*24*time.Hour {
		t.Fatalf("apply timeout = %v", cfg.ApplyTimeout)
	}
	if cfg.Discovery.Replicas != 3 || len(cfg.Discovery.Peers) != 1 {
		t.Fatalf("discovery = %+v", cfg.Discovery)
	}
}

func TestLoadFromFile(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "config.yaml")
	content := "dir: /tmp/raft-test\nnode_id: node-a\napply_timeout: 7d\ndiscovery:\n  replicas: 1\n"
	if err := os.WriteFile(path, []byte(content), 0o600); err != nil {
		t.Fatal(err)
	}
	cfg, err := LoadFromFile(path, "RAFT_TEST")
	if err != nil {
		t.Fatalf("LoadFromFile: %v", err)
	}
	if cfg.Dir != "/tmp/raft-test" || cfg.NodeID != "node-a" {
		t.Fatalf("cfg = %+v", cfg)
	}
	if cfg.ApplyTimeout != 7*24*time.Hour {
		t.Fatalf("apply timeout = %v", cfg.ApplyTimeout)
	}
	if _, err := LoadFromFile(filepath.Join(dir, "missing.yaml"), "RAFT_TEST"); err != nil {
		t.Fatalf("missing file should not error: %v", err)
	}
}

func TestValidate(t *testing.T) {
	base := DefaultConfig()
	base.Discovery.Replicas = 1
	if err := Validate(&base, false); err != nil {
		t.Fatalf("single node should validate: %v", err)
	}

	tests := []struct {
		name    string
		mutate  func(*Config)
		k8s     bool
		wantErr bool
	}{
		{"nil", nil, false, true},
		{"replicas", func(c *Config) { c.Discovery.Replicas = 0 }, false, true},
		{"multi no discovery", func(c *Config) { c.Discovery.Replicas = 3 }, false, true},
		{"multi insecure", func(c *Config) {
			c.Discovery.Replicas = 3
			c.Discovery.StatefulSetName = "sts"
			c.Discovery.HeadlessService = "svc"
			c.Discovery.Namespace = "ns"
		}, false, true},
		{"multi tls manual partial", func(c *Config) {
			c.Discovery.Replicas = 3
			c.Discovery.StatefulSetName = "sts"
			c.Discovery.HeadlessService = "svc"
			c.Discovery.Namespace = "ns"
			c.TLS.Enabled = true
			c.TLS.CACertPath = "/ca"
		}, false, true},
		{"multi tls f14", func(c *Config) {
			c.Discovery.Replicas = 3
			c.Discovery.StatefulSetName = "sts"
			c.Discovery.HeadlessService = "svc"
			c.Discovery.Namespace = "ns"
			c.TLS.Enabled = true
		}, false, true},
		{"multi tls auto no k8s", func(c *Config) {
			c.Discovery.Replicas = 3
			c.Discovery.StatefulSetName = "sts"
			c.Discovery.HeadlessService = "svc"
			c.Discovery.Namespace = "ns"
			c.TLS.Enabled = true
			c.TLS.AllowAutoCAMultiNode = true
			c.TLS.CASecret = "ca"
		}, false, true},
		{"multi tls auto ok", func(c *Config) {
			c.Discovery.Replicas = 3
			c.Discovery.StatefulSetName = "sts"
			c.Discovery.HeadlessService = "svc"
			c.Discovery.Namespace = "ns"
			c.TLS.Enabled = true
			c.TLS.AllowAutoCAMultiNode = true
			c.TLS.CASecret = "ca"
		}, true, false},
		{"unroutable", func(c *Config) {
			c.Discovery.Replicas = 3
			c.Discovery.StatefulSetName = "sts"
			c.Discovery.HeadlessService = "svc"
			c.Discovery.Namespace = "ns"
			c.TLS.Enabled = true
			c.TLS.AllowAutoCAMultiNode = true
			c.TLS.CASecret = "ca"
			c.AdvertiseAddr = "127.0.0.1:8081"
		}, true, true},
		{"negative multiplier", func(c *Config) { c.PerformanceMultiplier = -1 }, false, true},
		{"bad backend", func(c *Config) { c.Storage.Backend = "bad" }, false, true},
		{"bad pki", func(c *Config) { c.TLS.PKIMode = "bad" }, false, true},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			var cfg *Config
			if tt.mutate != nil {
				c := DefaultConfig()
				tt.mutate(&c)
				cfg = &c
			}
			err := Validate(cfg, tt.k8s)
			if (err != nil) != tt.wantErr {
				t.Fatalf("Validate() err = %v, wantErr %v", err, tt.wantErr)
			}
		})
	}
}

func TestDaggerKubernetesAdapterMappings(t *testing.T) {
	rotation := false
	batchApply := false
	dk := FromDaggerKubernetes(DaggerKubernetesConfig{
		Dir:                      "/tmp/dk",
		NodeID:                   "n0",
		BindAddr:                 "127.0.0.1:8081",
		AdvertiseAddr:            "127.0.0.1:8081",
		AdvertiseResolveTimeout:  3 * time.Minute,
		Replicas:                 3,
		StatefulSetName:          "sts",
		HeadlessService:          "svc",
		Namespace:                "ns",
		ClusterDomain:            "example.local",
		RaftPort:                 9000,
		ApplyTimeout:             7 * time.Second,
		LeaderWaitTimeout:        90 * time.Second,
		SnapshotThreshold:        500,
		SnapshotInterval:         5 * time.Minute,
		SnapshotRetain:           4,
		TrailingLogs:             128,
		PerformanceMultiplier:    3,
		RaftLogCacheSize:         256,
		MaxAppendEntries:         32,
		BatchApplyCh:             &batchApply,
		MaxEntrySize:             2048,
		NoSnapshotRestoreOnStart: true,
		TerminationGracePeriod:   45 * time.Second,
		RecoveryMode:             true,
		SingleNodeRecovery:       true,
		NonVoter:                 true,
		FollowerLastContactMax:   20 * time.Second,
		TransportMaxPool:         2,
		TransportTimeout:         3 * time.Second,
		TransportMaxDialRetries:  2,
		TransportDialRetryBase:   250 * time.Millisecond,
		TLSEnabled:               true,
		TLSDir:                   "/tmp/dk/tls",
		PKIMode:                  PKIModeSelfSigned,
		TLSValidity:              12 * time.Hour,
		CAValidity:               20 * 365 * 24 * time.Hour,
		SafetyMargin:             48 * time.Hour,
		TLSOrganization:          "acme",
		ExtraSANs:                []string{"extra.example"},
		ReloadPollInterval:       2 * time.Second,
		KeyringRotationEnabled:   &rotation,
		RotationPeriod:           12 * time.Hour,
		RotationCheckInterval:    10 * time.Second,
		EncryptionKey:            "0123456789abcdef",
		AutopilotEnabled:         true,
		CleanupDeadServers:       true,
		MinQuorum:                2,
	})
	checks := []struct {
		name string
		got  any
		want any
	}{
		{"advertise resolve", dk.AdvertiseResolveTimeout, 3 * time.Minute},
		{"snapshot retain", dk.SnapshotRetain, 4},
		{"max append entries", dk.MaxAppendEntries, 32},
		{"batch apply", dk.BatchApplyCh, false},
		{"max entry size", dk.MaxEntrySize, uint64(2048)},
		{"no snapshot restore", dk.NoSnapshotRestoreOnStart, true},
		{"termination grace", dk.TerminationGracePeriod, 45 * time.Second},
		{"recovery mode", dk.RecoveryMode, true},
		{"single node recovery", dk.SingleNodeRecovery, true},
		{"non voter", dk.NonVoter, true},
		{"follower last contact", dk.FollowerLastContactMax, 20 * time.Second},
		{"transport timeout", dk.Transport.Timeout, 3 * time.Second},
		{"transport max dial retries", dk.Transport.MaxDialRetries, 2},
		{"transport dial retry base", dk.Transport.DialRetryBase, 250 * time.Millisecond},
		{"pki mode", dk.TLS.PKIMode, PKIModeSelfSigned},
		{"tls validity", dk.TLS.Validity, 12 * time.Hour},
		{"ca validity", dk.TLS.CAValidity, 20 * 365 * 24 * time.Hour},
		{"safety margin", dk.TLS.SafetyMargin, 48 * time.Hour},
		{"organization", dk.TLS.Organization, "acme"},
		{"extra sans", len(dk.TLS.ExtraSANs), 1},
		{"reload poll interval", dk.TLS.ReloadPollInterval, 2 * time.Second},
		{"rotation enabled", dk.TLS.KeyringRotationEnabled, false},
		{"rotation period", dk.TLS.RotationPeriod, 12 * time.Hour},
		{"rotation check interval", dk.TLS.RotationCheckInterval, 10 * time.Second},
	}
	for _, check := range checks {
		if check.got != check.want {
			t.Fatalf("%s = %v, want %v", check.name, check.got, check.want)
		}
	}
}

func TestDaggerKubernetesAdapterDefaults(t *testing.T) {
	cfg := FromDaggerKubernetes(DaggerKubernetesConfig{})
	if cfg.TLS.PKIMode != PKIModeSharedCA {
		t.Fatalf("empty adapter PKI mode = %q, want shared-ca", cfg.TLS.PKIMode)
	}
	if cfg.TLS.CAValidity != 30*365*24*time.Hour {
		t.Fatalf("ca validity = %v", cfg.TLS.CAValidity)
	}
	if cfg.TLS.SafetyMargin != 7*24*time.Hour {
		t.Fatalf("safety margin = %v", cfg.TLS.SafetyMargin)
	}
	if !cfg.TLS.KeyringRotationEnabled {
		t.Fatal("nil rotation override must keep the default enabled")
	}
	if cfg.TLS.RotationPeriod != 24*time.Hour || cfg.TLS.RotationCheckInterval != 30*time.Second {
		t.Fatalf("rotation defaults = %v/%v", cfg.TLS.RotationPeriod, cfg.TLS.RotationCheckInterval)
	}
	if cfg.TLS.ReloadPollInterval != 5*time.Second {
		t.Fatalf("reload poll interval = %v", cfg.TLS.ReloadPollInterval)
	}
	if cfg.TerminationGracePeriod != 60*time.Second {
		t.Fatalf("termination grace = %v", cfg.TerminationGracePeriod)
	}
	if cfg.AdvertiseResolveTimeout != 2*time.Minute || cfg.SnapshotRetain != 2 || cfg.MaxAppendEntries != 64 {
		t.Fatalf("adapter defaults = %+v", cfg)
	}
	if !cfg.BatchApplyCh || cfg.MaxEntrySize != 1024*1024 || cfg.FollowerLastContactMax != 15*time.Second {
		t.Fatalf("adapter defaults = %+v", cfg)
	}
	if cfg.Transport.Timeout != 10*time.Second || cfg.Transport.MaxDialRetries != 4 || cfg.Transport.DialRetryBase != 500*time.Millisecond {
		t.Fatalf("transport defaults = %+v", cfg.Transport)
	}
}

func TestDaggerKubernetesAdapterPKIMode(t *testing.T) {
	explicit := FromDaggerKubernetes(DaggerKubernetesConfig{PKIMode: PKIModeSelfSigned})
	if explicit.TLS.PKIMode != PKIModeSelfSigned {
		t.Fatalf("explicit PKI mode = %q", explicit.TLS.PKIMode)
	}
	enabled := true
	dk := FromDaggerKubernetes(DaggerKubernetesConfig{KeyringRotationEnabled: &enabled})
	if !dk.TLS.KeyringRotationEnabled {
		t.Fatal("explicit rotation enable was not mapped")
	}
	invalid := FromDaggerKubernetes(DaggerKubernetesConfig{PKIMode: "bogus"})
	if invalid.TLS.PKIMode != "bogus" {
		t.Fatalf("invalid PKI mode was rewritten: %q", invalid.TLS.PKIMode)
	}
	if err := Validate(&invalid, false); err == nil {
		t.Fatal("invalid adapter PKI mode must fail validation")
	}
}

func TestGohookbridgeAdapterMappings(t *testing.T) {
	batchApply := false
	gh := FromGohookbridgeFlags(GohookbridgeFlags{
		Dir:                      "/tmp/gh",
		NodeID:                   "n0",
		BindAddr:                 "127.0.0.1:6001",
		AdvertiseAddr:            "127.0.0.1:6001",
		AdvertiseResolveTimeout:  4 * time.Minute,
		Replicas:                 1,
		ApplyTimeout:             9 * time.Second,
		LeaderWaitTimeout:        100 * time.Second,
		SnapshotThreshold:        700,
		SnapshotInterval:         4 * time.Minute,
		SnapshotRetain:           5,
		TrailingLogs:             64,
		PerformanceMultiplier:    2,
		RaftLogCacheSize:         128,
		MaxAppendEntries:         16,
		BatchApplyCh:             &batchApply,
		MaxEntrySize:             4096,
		NoSnapshotRestoreOnStart: true,
		TerminationGracePeriod:   30 * time.Second,
		RecoveryMode:             true,
		SingleNodeRecovery:       true,
		NonVoter:                 true,
		FollowerLastContactMax:   25 * time.Second,
		TransportMaxPool:         3,
		TransportTimeout:         4 * time.Second,
		TransportMaxDialRetries:  5,
		TransportDialRetryBase:   300 * time.Millisecond,
		TLSEnabled:               true,
		TLSDir:                   "/tmp/gh/tls",
		PKIMode:                  PKIModeSelfSigned,
		TLSValidity:              6 * time.Hour,
		CAValidity:               15 * 365 * 24 * time.Hour,
		SafetyMargin:             24 * time.Hour,
		TLSOrganization:          "hooks",
		ExtraSANs:                []string{"hooks.example"},
		ReloadPollInterval:       3 * time.Second,
		KeyringRotation:          true,
		RotationPeriod:           8 * time.Hour,
		RotationCheckInterval:    15 * time.Second,
	})
	checks := []struct {
		name string
		got  any
		want any
	}{
		{"advertise resolve", gh.AdvertiseResolveTimeout, 4 * time.Minute},
		{"apply timeout", gh.ApplyTimeout, 9 * time.Second},
		{"leader wait", gh.LeaderWaitTimeout, 100 * time.Second},
		{"snapshot threshold", gh.SnapshotThreshold, uint64(700)},
		{"snapshot interval", gh.SnapshotInterval, 4 * time.Minute},
		{"snapshot retain", gh.SnapshotRetain, 5},
		{"trailing logs", gh.TrailingLogs, uint64(64)},
		{"performance multiplier", gh.PerformanceMultiplier, 2.0},
		{"raft log cache", gh.RaftLogCacheSize, 128},
		{"max append entries", gh.MaxAppendEntries, 16},
		{"batch apply", gh.BatchApplyCh, false},
		{"max entry size", gh.MaxEntrySize, uint64(4096)},
		{"no snapshot restore", gh.NoSnapshotRestoreOnStart, true},
		{"termination grace", gh.TerminationGracePeriod, 30 * time.Second},
		{"recovery mode", gh.RecoveryMode, true},
		{"single node recovery", gh.SingleNodeRecovery, true},
		{"non voter", gh.NonVoter, true},
		{"follower last contact", gh.FollowerLastContactMax, 25 * time.Second},
		{"transport max pool", gh.Transport.MaxPool, 3},
		{"transport timeout", gh.Transport.Timeout, 4 * time.Second},
		{"transport max dial retries", gh.Transport.MaxDialRetries, 5},
		{"transport dial retry base", gh.Transport.DialRetryBase, 300 * time.Millisecond},
		{"pki mode", gh.TLS.PKIMode, PKIModeSelfSigned},
		{"tls validity", gh.TLS.Validity, 6 * time.Hour},
		{"ca validity", gh.TLS.CAValidity, 15 * 365 * 24 * time.Hour},
		{"safety margin", gh.TLS.SafetyMargin, 24 * time.Hour},
		{"organization", gh.TLS.Organization, "hooks"},
		{"extra sans", len(gh.TLS.ExtraSANs), 1},
		{"reload poll interval", gh.TLS.ReloadPollInterval, 3 * time.Second},
		{"rotation enabled", gh.TLS.KeyringRotationEnabled, true},
		{"rotation period", gh.TLS.RotationPeriod, 8 * time.Hour},
		{"rotation check interval", gh.TLS.RotationCheckInterval, 15 * time.Second},
	}
	for _, check := range checks {
		if check.got != check.want {
			t.Fatalf("%s = %v, want %v", check.name, check.got, check.want)
		}
	}
}

func TestGohookbridgeAdapterDefaults(t *testing.T) {
	cfg := FromGohookbridgeFlags(GohookbridgeFlags{})
	if cfg.TLS.PKIMode != PKIModeSharedCA {
		t.Fatalf("empty adapter PKI mode = %q, want shared-ca", cfg.TLS.PKIMode)
	}
	if cfg.TLS.CAValidity != 30*365*24*time.Hour || cfg.TLS.SafetyMargin != 7*24*time.Hour {
		t.Fatalf("tls defaults = %+v", cfg.TLS)
	}
	if cfg.TLS.KeyringRotationEnabled {
		t.Fatal("gohookbridge rotation must stay opt-in")
	}
	if cfg.TLS.RotationPeriod != 24*time.Hour || cfg.TLS.RotationCheckInterval != 30*time.Second {
		t.Fatalf("rotation defaults = %v/%v", cfg.TLS.RotationPeriod, cfg.TLS.RotationCheckInterval)
	}
	if cfg.TLS.ReloadPollInterval != 5*time.Second || cfg.TerminationGracePeriod != 60*time.Second {
		t.Fatalf("adapter defaults = %+v", cfg)
	}
	if cfg.AdvertiseResolveTimeout != 2*time.Minute || cfg.SnapshotRetain != 2 || cfg.MaxAppendEntries != 64 {
		t.Fatalf("adapter defaults = %+v", cfg)
	}
	if cfg.MaxEntrySize != 1024*1024 || cfg.FollowerLastContactMax != 15*time.Second {
		t.Fatalf("adapter defaults = %+v", cfg)
	}
	if cfg.Transport.Timeout != 10*time.Second || cfg.Transport.MaxDialRetries != 4 || cfg.Transport.DialRetryBase != 500*time.Millisecond {
		t.Fatalf("transport defaults = %+v", cfg.Transport)
	}
	if !cfg.BatchApplyCh {
		t.Fatal("nil batch-apply override must keep the default enabled")
	}
	invalid := FromGohookbridgeFlags(GohookbridgeFlags{PKIMode: "bogus"})
	if err := Validate(&invalid, false); err == nil {
		t.Fatal("invalid gohookbridge PKI mode must fail validation")
	}
}

func TestAdapters(t *testing.T) {
	dk := FromDaggerKubernetes(DaggerKubernetesConfig{
		Dir:                   "/tmp/dk",
		NodeID:                "n0",
		BindAddr:              "127.0.0.1:8081",
		Replicas:              3,
		StatefulSetName:       "sts",
		HeadlessService:       "svc",
		Namespace:             "ns",
		TLSEnabled:            true,
		CASecret:              "ca",
		AutopilotEnabled:      true,
		CleanupDeadServers:    true,
		MinQuorum:             2,
		PerformanceMultiplier: 5,
		TransportMaxPool:      1,
	})
	if dk.Storage.Backend != StorageBackendRaftBoltDB || !dk.TLS.AllowAutoCAMultiNode {
		t.Fatalf("dagger adapter = %+v", dk)
	}
	gh := FromGohookbridgeFlags(GohookbridgeFlags{
		Dir:             "/tmp/gh",
		NodeID:          "n0",
		BindAddr:        "127.0.0.1:6001",
		Replicas:        1,
		TLSEnabled:      true,
		KeyringRotation: true,
	})
	if gh.Storage.Backend != StorageBackendSharedBolt || gh.TLS.AllowAutoCAMultiNode {
		t.Fatalf("gohookbridge adapter = %+v", gh)
	}
}

func TestRegisterViperDefaultsAndEnv(t *testing.T) {
	v := viper.New()
	RegisterViperDefaults(v, "raft")
	if v.GetString("raft.dir") == "" {
		t.Fatal("default not registered")
	}
	RegisterViperDefaults(nil, "")
	t.Setenv("RAFT_TEST_DIR", "/tmp/env-dir")
	cfg, err := LoadFromFile("", "RAFT_TEST")
	if err != nil {
		t.Fatalf("LoadFromFile env: %v", err)
	}
	if cfg.Dir != "/tmp/env-dir" {
		t.Fatalf("dir = %q", cfg.Dir)
	}
}

func TestDecodeSettingsError(t *testing.T) {
	if err := DecodeSettings(map[string]any{"apply_timeout": "bad"}, &Config{}); err == nil {
		t.Fatal("expected duration error")
	}
}

func TestValidateRaw(t *testing.T) {
	base := DefaultConfig()
	if err := ValidateRaw(&base); err != nil {
		t.Fatalf("default config should validate raw: %v", err)
	}
	zero := DefaultConfig()
	zero.Discovery.Replicas = 0
	if err := ValidateRaw(&zero); err == nil {
		t.Fatal("expected zero replicas error before defaults")
	}
	wildcard := DefaultConfig()
	wildcard.AdvertiseAddr = "0.0.0.0:8081"
	if err := ValidateRaw(&wildcard); err == nil {
		t.Fatal("expected wildcard advertise error")
	}
	ambiguous := DefaultConfig()
	ambiguous.Discovery.Peers = []PeerConfig{{ID: "a", Address: "a:1"}}
	ambiguous.Discovery.StatefulSetName = "sts"
	ambiguous.Discovery.HeadlessService = "svc"
	ambiguous.Discovery.Namespace = "ns"
	if err := ValidateRaw(&ambiguous); err == nil {
		t.Fatal("expected ambiguous discovery error")
	}
	conflict := DefaultConfig()
	conflict.BindAddr = "127.0.0.1:9001"
	conflict.Discovery.RaftPort = 9002
	if err := ValidateRaw(&conflict); err == nil {
		t.Fatal("expected explicit port conflict")
	}
}

func TestApplyDefaultsDerivesRaftPort(t *testing.T) {
	cfg := Config{BindAddr: "127.0.0.1:9123"}
	ApplyDefaults(&cfg)
	if cfg.Discovery.RaftPort != 9123 {
		t.Fatalf("raft port = %d", cfg.Discovery.RaftPort)
	}
}

func TestValidateManualTLS(t *testing.T) {
	cfg := DefaultConfig()
	cfg.Discovery.Replicas = 3
	cfg.Discovery.StatefulSetName = "sts"
	cfg.Discovery.HeadlessService = "svc"
	cfg.Discovery.Namespace = "ns"
	cfg.TLS.Enabled = true
	cfg.TLS.CACertPath = "/ca"
	cfg.TLS.CertPath = "/cert"
	cfg.TLS.KeyPath = "/key"
	if err := Validate(&cfg, false); err != nil {
		t.Fatalf("manual TLS should validate: %v", err)
	}
	cfg.TLS.CertPath = ""
	if err := Validate(&cfg, false); err == nil {
		t.Fatal("expected all-or-nothing error")
	}
}

func TestApplyDefaultsPartial(t *testing.T) {
	cfg := Config{
		Discovery: DiscoveryConfig{Replicas: 2},
		TLS:       TLSConfig{Enabled: true},
		Storage:   StorageConfig{Backend: StorageBackendSharedBolt},
	}
	ApplyDefaults(&cfg)
	if cfg.Discovery.ClusterDomain == "" || cfg.TLS.PKIMode == "" || cfg.Storage.BoltTimeout == 0 {
		t.Fatalf("defaults not applied: %+v", cfg)
	}
}

func TestParseExtendedDurationEdgeCases(t *testing.T) {
	tests := []struct {
		in      string
		want    time.Duration
		wantErr bool
	}{
		{"+1d", 24 * time.Hour, false},
		{"0.5w", 84 * time.Hour, false},
		{"1w2d3h", 9*24*time.Hour + 3*time.Hour, false},
		{"1h 2m", 0, true},
		{"1h!", 0, true},
		{"1h2m3", 0, true},
		{strings.Repeat("9", 400) + "d", 0, true},
		{"999999999999999999999h", 0, true},
	}
	for _, tt := range tests {
		got, err := ParseExtendedDuration(tt.in)
		if (err != nil) != tt.wantErr {
			t.Fatalf("ParseExtendedDuration(%q) err = %v, wantErr %v", tt.in, err, tt.wantErr)
		}
		if err == nil && got != tt.want {
			t.Fatalf("ParseExtendedDuration(%q) = %v, want %v", tt.in, got, tt.want)
		}
	}
}

func TestLoadFromFileErrorBranches(t *testing.T) {
	dir := t.TempDir()
	invalidYAML := filepath.Join(dir, "invalid.yaml")
	if err := os.WriteFile(invalidYAML, []byte("discovery: [unterminated\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := LoadFromFile(invalidYAML, "RAFT_TEST"); err == nil {
		t.Fatal("expected config read error")
	}

	badDuration := filepath.Join(dir, "duration.yaml")
	if err := os.WriteFile(badDuration, []byte("apply_timeout: not-a-duration\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := LoadFromFile(badDuration, "RAFT_TEST"); err == nil {
		t.Fatal("expected decode error")
	}

	zeroReplicas := filepath.Join(dir, "replicas.yaml")
	if err := os.WriteFile(zeroReplicas, []byte("discovery:\n  replicas: 0\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := LoadFromFile(zeroReplicas, "RAFT_TEST"); err == nil {
		t.Fatal("expected raw validation error")
	}

	t.Setenv("RAFT_DIR", "/tmp/default-prefix")
	cfg, err := LoadFromFile("", "")
	if err != nil {
		t.Fatalf("LoadFromFile with default prefix: %v", err)
	}
	if cfg.Dir != "/tmp/default-prefix" {
		t.Fatalf("default-prefix dir = %q", cfg.Dir)
	}
}

func TestDecodeSettingsWeakSlice(t *testing.T) {
	var cfg Config
	if err := DecodeSettings(map[string]any{
		"tls": map[string]any{"extra_sans": "one.example,two.example"},
	}, &cfg); err != nil {
		t.Fatal(err)
	}
	if len(cfg.TLS.ExtraSANs) != 2 || cfg.TLS.ExtraSANs[1] != "two.example" {
		t.Fatalf("extra sans = %v", cfg.TLS.ExtraSANs)
	}
	cfg = Config{}
	if err := DecodeSettings(map[string]any{
		"tls": map[string]any{"extra_sans": ""},
	}, &cfg); err != nil {
		t.Fatal(err)
	}
	if len(cfg.TLS.ExtraSANs) != 0 {
		t.Fatalf("empty extra sans = %v", cfg.TLS.ExtraSANs)
	}
	var target struct {
		Value string
	}
	if err := DecodeSettings(map[string]any{"value": "plain"}, &target); err != nil || target.Value != "plain" {
		t.Fatalf("plain string = %q err=%v", target.Value, err)
	}
	if err := DecodeSettings(map[string]any{}, nil); err == nil {
		t.Fatal("expected decoder creation error for nil result")
	}
}

func TestInsertSettingNestedPrefixAndTypedMap(t *testing.T) {
	dst := map[string]any{}
	insertSetting(viper.New(), dst, "a.b.c", "v", nil)
	if dst["a"].(map[string]any)["b"].(map[string]any)["c"] != "v" {
		t.Fatalf("nested insert = %+v", dst)
	}
	if got := exactKeyPrefix(map[string]string{"a.b": "v"}, "a.b.c"); got != "a.b" {
		t.Fatalf("exactKeyPrefix = %q", got)
	}
	if got := exactKeyPrefix(42, "a"); got != "" {
		t.Fatalf("exactKeyPrefix non-map = %q", got)
	}
}

func TestValidateRawAdditionalBranches(t *testing.T) {
	negative := DefaultConfig()
	negative.Discovery.Replicas = -1
	if err := ValidateRaw(&negative); err == nil {
		t.Fatal("expected negative replicas error")
	}
	outOfRange := DefaultConfig()
	outOfRange.Discovery.RaftPort = 70000
	if err := ValidateRaw(&outOfRange); err == nil {
		t.Fatal("expected raft port range error")
	}
	if err := ValidateRaw(nil); err == nil {
		t.Fatal("expected nil config error")
	}
	if got := bindPort("not-a-host-port"); got != 0 {
		t.Fatalf("bindPort = %d", got)
	}
}

func TestValidateAdditionalBranches(t *testing.T) {
	tests := []struct {
		name   string
		mutate func(*Config)
	}{
		{"wildcard advertise", func(c *Config) { c.AdvertiseAddr = "0.0.0.0:8081" }},
		{"ambiguous discovery", func(c *Config) {
			c.Discovery.Peers = []PeerConfig{{ID: "a", Address: "a:1"}}
			c.Discovery.StatefulSetName = "sts"
			c.Discovery.HeadlessService = "svc"
			c.Discovery.Namespace = "ns"
		}},
		{"short at-rest key", func(c *Config) { c.Storage.AtRestKey = "short" }},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			cfg := DefaultConfig()
			tt.mutate(&cfg)
			if err := Validate(&cfg, false); err == nil {
				t.Fatal("expected validation error")
			}
		})
	}
	if isUnroutable("example.com:8081") {
		t.Fatal("routable address classified as unroutable")
	}
}

func TestAutopilotDesiredPeerReapAfter(t *testing.T) {
	cfg := DefaultConfig()
	if cfg.Autopilot.DesiredPeerReapAfter != 0 {
		t.Fatalf("desired peer reap default = %s, want 0 (derive)", cfg.Autopilot.DesiredPeerReapAfter)
	}
	if err := Validate(&cfg, false); err != nil {
		t.Fatalf("zero reap threshold should validate: %v", err)
	}

	cfg.Autopilot.DesiredPeerReapAfter = cfg.TerminationGracePeriod
	if err := Validate(&cfg, false); err == nil {
		t.Fatal("threshold below 2*termination_grace_period was accepted")
	}

	cfg.Autopilot.DesiredPeerReapAfter = 2 * cfg.TerminationGracePeriod
	if err := Validate(&cfg, false); err != nil {
		t.Fatalf("minimum threshold should validate: %v", err)
	}

	cfg.Autopilot.DesiredPeerReapAfter = 3 * cfg.TerminationGracePeriod
	if err := Validate(&cfg, false); err != nil {
		t.Fatalf("larger threshold should validate: %v", err)
	}

	cfg.Autopilot.DesiredPeerReapAfter = -time.Second
	if err := Validate(&cfg, false); err == nil {
		t.Fatal("negative threshold was accepted")
	}
}

func TestRegisterViperDefaultsDesiredPeerReapAfter(t *testing.T) {
	v := viper.New()
	RegisterViperDefaults(v, "raft")
	if v.GetDuration("raft.autopilot.desired_peer_reap_after") != 0 {
		t.Fatalf("viper default = %s", v.GetDuration("raft.autopilot.desired_peer_reap_after"))
	}
}
