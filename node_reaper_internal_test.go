package raft

import (
	"context"
	"errors"
	"testing"
	"time"

	hraft "github.com/hashicorp/raft"

	"github.com/disaster37/go-raft/autopilot"
	"github.com/disaster37/go-raft/config"
	"github.com/disaster37/go-raft/discovery"
	"github.com/disaster37/go-raft/observ"
)

func contactSource(states map[string]*autopilot.FollowerState) func(hraft.ServerID) (*autopilot.FollowerState, bool) {
	return func(id hraft.ServerID) (*autopilot.FollowerState, bool) {
		state, ok := states[string(id)]
		return state, ok
	}
}

func TestDesiredPeerReapThreshold(t *testing.T) {
	cfg := config.DefaultConfig()
	if got := desiredPeerReapThreshold(&cfg); got != 2*cfg.TerminationGracePeriod || got != 120*time.Second {
		t.Fatalf("derived threshold = %s", got)
	}
	cfg.Autopilot.DesiredPeerReapAfter = 3 * time.Minute
	if got := desiredPeerReapThreshold(&cfg); got != 3*time.Minute {
		t.Fatalf("explicit threshold = %s", got)
	}
	if got := desiredPeerReapThreshold(nil); got != 2*time.Minute {
		t.Fatalf("nil config threshold = %s", got)
	}
	if got := desiredPeerReapStabilization(&config.Config{}); got != 10*time.Second {
		t.Fatalf("default stabilization = %s", got)
	}
	cfg.Autopilot.StabilizationTime = 3 * time.Second
	if got := desiredPeerReapStabilization(&cfg); got != 3*time.Second {
		t.Fatalf("explicit stabilization = %s", got)
	}
}

func TestSelectDesiredReapCandidateNeverChoosesDesiredNode(t *testing.T) {
	now := time.Now()
	desired := []discovery.Peer{{ID: "node-1", Address: "node-1:1"}}
	configuration := testConfiguration("node-0", "node-1")
	contact := contactSource(map[string]*autopilot.FollowerState{
		"node-1": {ID: "node-1", Healthy: false, LastHeartbeat: now.Add(-time.Hour)},
	})
	if _, reason, ok := selectDesiredReapCandidate([]hraft.ServerID{"node-1"}, desired, configuration, contact, "node-0", now, time.Minute); ok || reason != "not_desired" {
		t.Fatalf("desired node was reaped: ok=%v reason=%q", ok, reason)
	}
}

func TestSelectDesiredReapCandidateThresholdBoundary(t *testing.T) {
	now := time.Now()
	threshold := time.Minute
	configuration := testConfiguration("node-0", "node-1")
	desired := []discovery.Peer{{ID: "node-0", Address: "node-0:1"}}

	exact := contactSource(map[string]*autopilot.FollowerState{
		"node-1": {ID: "node-1", Healthy: false, LastHeartbeat: now.Add(-threshold)},
	})
	if _, reason, ok := selectDesiredReapCandidate([]hraft.ServerID{"node-1"}, desired, configuration, exact, "node-0", now, threshold); ok || reason != "contact_recent" {
		t.Fatalf("exactly-at-threshold candidate was eligible: ok=%v reason=%q", ok, reason)
	}

	older := contactSource(map[string]*autopilot.FollowerState{
		"node-1": {ID: "node-1", Healthy: false, LastHeartbeat: now.Add(-threshold - time.Millisecond)},
	})
	if server, _, ok := selectDesiredReapCandidate([]hraft.ServerID{"node-1"}, desired, configuration, older, "node-0", now, threshold); !ok || string(server.ID) != "node-1" {
		t.Fatalf("strictly-old candidate was not eligible: %+v ok=%v", server, ok)
	}

	unknown := contactSource(map[string]*autopilot.FollowerState{})
	if _, reason, ok := selectDesiredReapCandidate([]hraft.ServerID{"node-1"}, desired, configuration, unknown, "node-0", now, threshold); ok || reason != "not_configured" {
		t.Fatalf("unknown contact was eligible: ok=%v reason=%q", ok, reason)
	}

	future := contactSource(map[string]*autopilot.FollowerState{
		"node-1": {ID: "node-1", LastHeartbeat: now.Add(time.Hour)},
	})
	if _, _, ok := selectDesiredReapCandidate([]hraft.ServerID{"node-1"}, desired, configuration, future, "node-0", now, threshold); ok {
		t.Fatal("future contact timestamp was eligible")
	}
}

func TestSelectDesiredReapCandidateHighestCommittedOrdinalOnly(t *testing.T) {
	now := time.Now()
	desired := []discovery.Peer{{ID: "sts-0", Address: "sts-0:1"}}
	configuration := testConfiguration("sts-0", "sts-1", "sts-2", "sts-10")
	contact := contactSource(map[string]*autopilot.FollowerState{
		"sts-1":  {ID: "sts-1", LastHeartbeat: now.Add(-time.Hour)},
		"sts-2":  {ID: "sts-2", LastHeartbeat: now.Add(-time.Hour)},
		"sts-10": {ID: "sts-10", LastHeartbeat: now.Add(-time.Hour)},
	})
	server, reason, ok := selectDesiredReapCandidate([]hraft.ServerID{"sts-1", "sts-2", "sts-10", "sts-3"}, desired, configuration, contact, "sts-0", now, time.Minute)
	if !ok || reason != "" || string(server.ID) != "sts-10" {
		t.Fatalf("selected %+v reason=%q ok=%v", server, reason, ok)
	}
}

func TestSelectDesiredReapCandidateSkipsSelfAndAbsent(t *testing.T) {
	now := time.Now()
	configuration := testConfiguration("sts-0", "sts-1")
	contact := contactSource(map[string]*autopilot.FollowerState{
		"sts-0": {ID: "sts-0", LastHeartbeat: now.Add(-time.Hour)},
		"gone":  {ID: "gone", LastHeartbeat: now.Add(-time.Hour)},
	})
	if _, _, ok := selectDesiredReapCandidate([]hraft.ServerID{"sts-0"}, []discovery.Peer{{ID: "sts-1"}}, configuration, contact, "sts-0", now, time.Minute); ok {
		t.Fatal("self was eligible for reaping")
	}
	if _, _, ok := selectDesiredReapCandidate([]hraft.ServerID{"gone"}, []discovery.Peer{{ID: "sts-0"}}, configuration, contact, "sts-0", now, time.Minute); ok {
		t.Fatal("candidate absent from committed configuration was eligible")
	}
}

type alwaysFailingLogStore struct {
	hraft.LogStore
}

func (s *alwaysFailingLogStore) FirstIndex() (uint64, error) {
	return 0, errors.New("persistent transient scan failure")
}

func TestReapDesiredDeadServersSkipsWithoutMutation(t *testing.T) {
	silent := &Node{desired: fixedDesired{}, metrics: observ.NewNoopMetrics(), logger: observ.NewNoopLogger()}
	if err := silent.reapDesiredDeadServers(context.Background(), []hraft.ServerID{"node-1"}); err != nil {
		t.Fatalf("not-leader reaper: %v", err)
	}

	draining := newInternalNode(t)
	stopNodeBackgroundLoops(draining)
	draining.desired = fixedDesired{peers: []discovery.Peer{{ID: draining.nodeID, Address: draining.advertise}}}
	draining.draining.Store(true)
	if err := draining.reapDesiredDeadServers(context.Background(), []hraft.ServerID{"node-2"}); err != nil {
		t.Fatalf("draining reaper: %v", err)
	}

	readFailure := newInternalNode(t)
	stopNodeBackgroundLoops(readFailure)
	readFailure.desired = failingDesired{}
	if err := readFailure.reapDesiredDeadServers(context.Background(), []hraft.ServerID{"node-2"}); err != nil {
		t.Fatalf("desired read failure reaper: %v", err)
	}

	unavailable := newInternalNode(t)
	stopNodeBackgroundLoops(unavailable)
	unavailable.desired = fixedDesired{peers: []discovery.Peer{
		{ID: unavailable.nodeID, Address: unavailable.advertise},
		{ID: "node-2", Address: "node-2:8081"},
	}}
	unavailable.committedConfig = committedConfigurationCache{}
	original := unavailable.backend
	failing := &alwaysFailingLogStore{LogStore: original.LogStore()}
	unavailable.backend = &overrideLogBackend{Backend: original, logs: failing}
	if err := unavailable.reapDesiredDeadServers(context.Background(), []hraft.ServerID{"node-2"}); err != nil {
		t.Fatalf("unavailable committed view reaper: %v", err)
	}
}

func TestReapDesiredDeadServersForcesOneRemoval(t *testing.T) {
	node := newInternalNode(t)
	stopNodeBackgroundLoops(node)
	configuration, configurationIndex, available := node.CommittedConfiguration()
	if !available {
		t.Fatal("committed configuration unavailable")
	}
	target := hraft.Server{ID: "last-voter", Suffrage: hraft.Voter, Address: "last-voter:1"}
	configuration.Servers = []hraft.Server{target}
	if err := node.ensureRemovalSafe(configuration, target); err == nil {
		t.Fatal("removing the last voter was considered safe")
	}
	if configurationIndex == 0 {
		t.Fatal("missing configuration index")
	}
}
