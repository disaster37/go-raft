# ADR-006: Committed membership and survivor-side removal

- **Status:** Accepted
- **Date:** 2026-12-08
- **Issue:** https://github.com/disaster37/go-raft/issues/4
- **Related:** `node_configuration.go`, `node_membership.go`,
  `node_shutdown.go`, `autopilot/autopilot.go`

## Context

HashiCorp Raft documents `GetConfiguration` as the latest configuration and
explicitly notes that it may not be committed. The library previously used that
view for `IsRemoved`, drain, and reconciliation. A departing node could
therefore conclude it had been removed after a mere append, and a desired leader
could remove itself while still serving the old configuration.

The previous drain path called `RemoveServer(self)` only when the undesired node
was leader at entry. If a follower became leader mid-drain, or if the leader had
already transferred, no path guaranteed a survivor committed the removal. That
is issue #4.

## Decisions

1. **Committed membership is read from retained logs.** `CommittedConfiguration`
   scans backward from the commit index to the first `LogConfiguration` entry,
   bounded to 4096 entries. It never substitutes `GetConfiguration`, latest
   stats, or snapshot metadata. Completed results are cached per commit index;
   transient log errors are retried, and returned configurations are clones.
2. **Unavailable means "no evidence", not "absent".** Compaction, an empty or
   truncated range, or exceeding the scan bound returns `available=false`.
   `IsRemoved` returns false, reconciliation performs no add/update/remove,
   drain cannot succeed, and reaping performs no mutation.
3. **The departing node never writes membership.** Undesired drain only observes
   committed absence. A leader at entry, or elected mid-drain, makes a bounded
   targeted transfer to the lowest-ordinal healthy desired voter at most once per
   second. `ShutdownScaleDown` requires committed absence and tombstones the
   exact configuration index.
4. **Only a desired, non-draining leader removes peers.** `RemoveServerAt`
   retains HashiCorp's previous-index guard and waits for log-derived committed
   evidence that excludes the target. Self-removal, undesired leaders, draining
   writers, and still-desired targets are rejected.
5. **Graceful reconciliation and dead-server reaping stay separate.** Graceful
   reconciliation may remove a live undesired scale-down target. Reaping is the
   slower no-contact safety net: it only removes a non-desired, committed,
   highest-ordinal server after `desired_peer_reap_after`, and it is serialized
   by the same transition lock. A desired server is never reaped.
6. **Autopilot delegates instead of writing Raft.** In desired-aware mode the
   autopilot callback copies dead candidates, releases its mutex, and calls the
   Node handler once. The Node handler revalidates everything under
   `clusterTransitionMu` and performs at most one committed removal.

## Consequences and deliberate deviations

- **Compacted configuration checkpoint.** If a leader's only configuration entry
  has been compacted, the committed view would otherwise remain unavailable
  forever and reconciliation could never append the entry that makes it
  available again. The leader re-appends its current latest configuration as an
  identical self `AddVoter`/`AddNonvoter` checkpoint. This is the only place the
  latest view influences a write, it removes nobody, and committed proof still
  comes from the new log entry.
- **Final commit notification.** HashiCorp may stop replicating to a removed
  follower before that follower advances its commit index, so the departing
  process cannot always prove absence from its own log. After a committed
  removal, the leader sends a no-entry AppendEntries commit notification to the
  live target. Raft's previous-index check rejects it when the target is not at
  the removal entry, and a dead target is simply skipped.
- **Positive readiness fallback.** A snapshot-restored node can retain no
  configuration log entry. `IsVoter`/`IsNonVoter` fall back to the latest
  configuration only to observe positive local membership for readiness;
  absence, removal, drain, and reaping never use that fallback.
- **Log-scan cost.** Each commit index may trigger one backward scan until a
  configuration entry is found. The 4096-entry bound keeps the worst case
  bounded; deployments that compact very aggressively should expect
  `raft_committed_configuration_available == 0` and checkpoint recovery.
- **No snapshot or latest authority.** The design accepts temporary inability to
  mutate membership after compaction rather than guessing membership from an
  uncommitted view.

## Rejected alternatives

- **Self-removal at drain:** a departing leader is the unsafe writer; SIGKILL
  also bypasses it entirely.
- **`GetConfiguration` as evidence:** HashiCorp permits it to be uncommitted.
- **Snapshot metadata as a substitute:** it can be older than later committed
  configuration changes and cannot prove absence.
- **Blind retry without a checkpoint:** after compaction there is no future log
  entry to discover, so retrying alone cannot recover.
