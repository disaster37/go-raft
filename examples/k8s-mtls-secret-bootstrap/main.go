package main

import (
	"context"
	"log"
	"os"
	"os/signal"
	"syscall"
	"time"

	raft "github.com/disaster37/go-raft"
	"github.com/disaster37/go-raft/config"
	"github.com/disaster37/go-raft/k8s"
)

func main() {
	clientset, err := k8s.NewClientset()
	if err != nil {
		log.Fatal(err)
	}
	namespace := os.Getenv("POD_NAMESPACE")
	if namespace == "" {
		namespace = "default"
	}
	podName := os.Getenv("POD_NAME")
	if podName == "" {
		hostname, hostErr := os.Hostname()
		if hostErr != nil {
			log.Fatal(hostErr)
		}
		podName = hostname
	}
	statefulSet := envOr("STATEFULSET_NAME", "raft")
	headless := envOr("HEADLESS_SERVICE", "raft-headless")

	cfg := config.DefaultConfig()
	cfg.Dir = "/var/lib/raft"
	cfg.NodeID = podName
	cfg.BindAddr = ":8081"
	// Replicas only seeds static fallbacks. NodeOptions.DesiredPeers supplies
	// the live StatefulSet desired set.
	cfg.Discovery.Replicas = 1
	cfg.Discovery.StatefulSetName = statefulSet
	cfg.Discovery.HeadlessService = headless
	cfg.Discovery.Namespace = namespace
	cfg.TLS.Enabled = true
	// New installations choose self-signed explicitly. Existing SharedCA
	// clusters must keep config.PKIModeSharedCA until migrated.
	cfg.TLS.PKIMode = config.PKIModeSelfSigned
	cfg.TLS.CASecret = "raft-ca"
	cfg.TLS.AllowAutoCAMultiNode = true
	config.ApplyDefaults(&cfg)

	desired := k8s.NewDesiredPeerResolver(
		clientset, namespace, statefulSet, headless, cfg.Discovery.ClusterDomain, cfg.Discovery.RaftPort,
	)
	provider := k8s.NewSecretBootstrapProvider(k8s.SecretBootstrapConfig{
		Clientset:    clientset,
		Namespace:    namespace,
		SecretName:   cfg.TLS.CASecret,
		CACommonName: "raft-ca",
		Organization: "raft",
		// goca clamps CA validity to 10 years; use the effective value.
		CAValidity:  10 * 365 * 24 * time.Hour,
		PollTimeout: cfg.TLS.SecretPollTimeout,
		PKIMode:     cfg.TLS.PKIMode,
	})

	ctx, stop := signal.NotifyContext(context.Background(), syscall.SIGTERM, syscall.SIGINT)
	defer stop()

	n, err := raft.NewNode(ctx, &cfg, raft.NodeOptions{
		BootstrapProvider: provider,
		DesiredPeers:      desired,
	})
	if err != nil {
		log.Fatal(err)
	}
	if err := n.Start(ctx); err != nil {
		log.Fatal(err)
	}
	defer func() { _ = n.Close() }()

	waitCtx, cancel := context.WithTimeout(ctx, 5*time.Minute)
	defer cancel()
	if err := n.WaitForLeader(waitCtx); err != nil {
		log.Fatalf("wait for leader: %v", err)
	}
	log.Printf("raft node %s joined cluster %s", n.NodeID(), n.Stats()["state"])

	<-ctx.Done()
	drainCtx, drainCancel := context.WithTimeout(context.Background(), cfg.TerminationGracePeriod/2)
	defer drainCancel()
	mode, err := n.DrainForShutdown(drainCtx)
	if err != nil {
		log.Printf("drain failed: %v", err)
		return
	}
	log.Printf("drained: %s", mode)
}

func envOr(key, fallback string) string {
	if value := os.Getenv(key); value != "" {
		return value
	}
	return fallback
}
