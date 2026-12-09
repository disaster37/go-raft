package raft

import (
	"errors"
	"fmt"
	"sync"

	hraft "github.com/hashicorp/raft"

	"github.com/disaster37/go-raft/observ"
)

const committedConfigurationScanLimit = 4096

type committedConfigurationCache struct {
	mu                    sync.Mutex
	commitIndex           uint64
	configuration         hraft.Configuration
	configurationIndex    uint64
	available             bool
	complete              bool
	lastLoggedErrorCommit uint64
}

// scanCommittedConfiguration returns the newest LogConfiguration entry at or
// below commitIndex. It never reads snapshot metadata or Raft's latest
// (possibly uncommitted) configuration. A nil error with available=false is a
// deterministic result: the retained log cannot prove the committed
// membership. A non-nil error is transient and must be retried.
func scanCommittedConfiguration(logs hraft.LogStore, commitIndex uint64) (hraft.Configuration, uint64, bool, error) {
	if logs == nil || commitIndex == 0 {
		return hraft.Configuration{}, 0, false, nil
	}
	first, err := logs.FirstIndex()
	if err != nil {
		return hraft.Configuration{}, 0, false, fmt.Errorf("read committed configuration: first index: %w", err)
	}
	if first == 0 || first > commitIndex {
		return hraft.Configuration{}, 0, false, nil
	}
	lower := first
	if commitIndex-first+1 > committedConfigurationScanLimit {
		lower = commitIndex - committedConfigurationScanLimit + 1
	}
	for index := commitIndex; ; index-- {
		var entry hraft.Log
		if err := logs.GetLog(index, &entry); err != nil {
			if errors.Is(err, hraft.ErrLogNotFound) {
				return hraft.Configuration{}, 0, false, nil
			}
			return hraft.Configuration{}, 0, false, fmt.Errorf("read committed configuration: log %d: %w", index, err)
		}
		if entry.Type == hraft.LogConfiguration {
			configuration := hraft.DecodeConfiguration(entry.Data)
			return configuration.Clone(), entry.Index, true, nil
		}
		if index == lower || index == 0 {
			break
		}
	}
	return hraft.Configuration{}, 0, false, nil
}

// CommittedConfiguration returns the newest membership configuration whose log
// entry is at or below the local commit index. available=false means the
// caller must not treat the result as membership evidence. Completed scans,
// successful or deterministically unavailable, are cached per commit index;
// transient read failures are retried.
func (n *Node) CommittedConfiguration() (hraft.Configuration, uint64, bool) {
	if n == nil || n.raft == nil || n.backend == nil {
		n.publishCommittedConfiguration(false)
		return hraft.Configuration{}, 0, false
	}
	cache := &n.committedConfig
	cache.mu.Lock()
	defer cache.mu.Unlock()

	commitIndex := n.raft.CommitIndex()
	if commitIndex == 0 {
		n.publishCommittedConfiguration(false)
		return hraft.Configuration{}, 0, false
	}
	if cache.complete && cache.commitIndex == commitIndex {
		n.publishCommittedConfiguration(cache.available)
		return cache.configuration.Clone(), cache.configurationIndex, cache.available
	}

	configuration, configurationIndex, available, err := scanCommittedConfiguration(n.backend.LogStore(), commitIndex)
	if err != nil {
		cache.commitIndex = commitIndex
		cache.complete = false
		cache.available = false
		if cache.lastLoggedErrorCommit != commitIndex {
			cache.lastLoggedErrorCommit = commitIndex
			n.loggerForConfiguration().Warn("committed configuration scan failed; will retry", map[string]any{
				"commit_index": commitIndex,
				"error":        err.Error(),
			})
			if metrics, ok := n.metrics.(observ.DesiredReaperMetricsCollector); ok {
				metrics.IncCommittedConfigurationScanErrors()
			}
		}
		n.publishCommittedConfiguration(false)
		return hraft.Configuration{}, 0, false
	}

	cache.commitIndex = commitIndex
	cache.configuration = configuration.Clone()
	cache.configurationIndex = configurationIndex
	cache.available = available
	cache.complete = true
	n.publishCommittedConfiguration(available)
	return configuration.Clone(), configurationIndex, available
}

// committedSelfRemoval reports the committed configuration index and whether
// self is absent. available=false means no conclusion may be drawn.
func (n *Node) committedSelfRemoval() (configurationIndex uint64, removed bool, available bool) {
	configuration, configurationIndex, available := n.CommittedConfiguration()
	if !available {
		return 0, false, false
	}
	for _, server := range configuration.Servers {
		if string(server.ID) == n.nodeID {
			return configurationIndex, false, true
		}
	}
	return configurationIndex, true, true
}

func (n *Node) publishCommittedConfiguration(available bool) {
	if n == nil {
		return
	}
	if metrics, ok := n.metrics.(observ.DesiredReaperMetricsCollector); ok {
		metrics.SetCommittedConfigurationAvailable(available)
	}
}

func (n *Node) loggerForConfiguration() observ.Logger {
	if n.logger != nil {
		return n.logger
	}
	return observ.NewNoopLogger()
}
