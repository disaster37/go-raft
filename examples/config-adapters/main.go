package main

import (
	"fmt"
	"time"

	"github.com/disaster37/go-raft/config"
)

func main() {
	rotation := true
	// New installations choose self-signed explicitly. Existing SharedCA
	// installs leave PKIMode empty, which keeps config.PKIModeSharedCA.
	cfg := config.FromDaggerKubernetes(config.DaggerKubernetesConfig{
		Dir:                    "/var/lib/raft",
		NodeID:                 "node-0",
		BindAddr:               "127.0.0.1:8081",
		AdvertiseAddr:          "127.0.0.1:8081",
		Replicas:               1,
		PKIMode:                config.PKIModeSelfSigned,
		CAValidity:             10 * 365 * 24 * time.Hour,
		SafetyMargin:           7 * 24 * time.Hour,
		KeyringRotationEnabled: &rotation,
		RotationPeriod:         24 * time.Hour,
		RotationCheckInterval:  30 * time.Second,
		ReloadPollInterval:     5 * time.Second,
		TerminationGracePeriod: 60 * time.Second,
	})
	fmt.Printf("pki=%s ca_validity=%s rotation=%t period=%s\n",
		cfg.TLS.PKIMode, cfg.TLS.CAValidity, cfg.TLS.KeyringRotationEnabled, cfg.TLS.RotationPeriod)

	// An empty PKIMode preserves SharedCA for existing callers.
	legacy := config.FromDaggerKubernetes(config.DaggerKubernetesConfig{Dir: "/var/lib/raft"})
	fmt.Printf("legacy pki=%s\n", legacy.TLS.PKIMode)
}
