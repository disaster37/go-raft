# ADR-006: Committed membership and survivor-side removal

- **Status:** Accepted
- **Date:** 2026-12-08
- **Issue:** https://github.com/disaster37/go-raft/issues/4,
  https://github.com/disaster37/go-raft/issues/7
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
  comes from the new log entry. HashiCorp only processes configuration changes
  through `configurationChangeChIfStable`, which requires
  `latestIndex == committedIndex` before any request is appended, so the
  checkpoint cannot smuggle in a different in-flight configuration: at
  processing time the latest configuration is by definition the committed one.
  Two leaders appending checkpoints in different terms write content-identical
  entries, because committed entries are identical on every node that holds
  them.
- **Final commit notification.** HashiCorp stops replicating to a removed server
  as soon as the removal entry is appended (`startStopReplication` runs on
  append, not commit), so nothing else can ever advance that server's commit
  index; without a notification the departing process cannot prove committed
  absence from its own log and `ShutdownScaleDown` would be unreachable in the
  survivor-removal flow. After a committed removal, the leader sends a
  no-entry AppendEntries commit notification to the live target. The request is
  structurally identical to a leader heartbeat: no entries, the true term of
  the entry preceding the removal, and the leader's commit index as
  `LeaderCommitIndex`. The receiving side funnels through its normal Raft RPC
  pipeline, so a stale term is rejected, the follower's commit advance is
  bounded by its own last index, and a mismatched previous index causes no log
  mutation. The sender mutates none of its own Raft state. The final
  replication of the removal entry may still be in flight when the first
  notification arrives, so the notification retries until the target's last
  index actually covers the removal entry; an unreachable target is skipped
  and its drain fails closed.
- **Bounded removal catch-up.** A removed follower may be lagging far enough
  that `LastLog < removalIndex`. Advancing only the commit index can never
  expose the removal in that case: the target applies
  `min(leaderCommitIndex, lastIndex)` and no later AppendEntries arrives
  because replication to it has stopped. This is issue #7, and it was an
  intermittent real-StatefulSet failure. The notification therefore inspects
  `AppendEntriesResponse.LastLog` and, when the target is behind, sends one
  bounded AppendEntries carrying the exact suffix
  `[targetLastLog+1 .. removalIndex]`, using the leader's own retained entries.
  `PrevLogEntry`/`PrevLogTerm` are read from the leader's log; the request is a
  normal valid AppendEntries, never a fabricated term or index. Its
  `LeaderCommitIndex` is the leader's commit index, and the request is limited
  to 1024 missing entries. If the preceding entry or any required suffix entry
  has been compacted, or the target rejects the catch-up, the notification
  returns `ErrRemovalTargetNotCaughtUp` immediately instead of spinning until
  the drain deadline. Transport failures still retry inside the same
  one-second budget, which is enforced by one notifier goroutine per committed
  removal rather than one goroutine per attempt. `raft_removal_catchup_sent_total`
  and `raft_removal_target_not_caught_up_total` expose both outcomes. The
  removal itself stays committed and `RemoveServerAt` still returns its
  removal index: a target that cannot be caught up is a dead-node case for
  desired-aware reaping, not a reason to un-commit a completed removal.
- **Positive readiness fallback.** A snapshot-restored node can retain no
  configuration log entry. `IsVoter`/`IsNonVoter` fall back to the latest
  configuration only to observe positive local membership for readiness;
  absence, removal, drain, and reaping never use that fallback.
- **Log-scan cost.** Each commit index may trigger one backward scan until a
  configuration entry is found. The 4096-entry bound keeps the worst case
  bounded; deployments that compact very aggressively should expect
  `raft_committed_configuration_available == 0` and checkpoint recovery.
- **Removal confirmation.** `RemoveServerAt` returns once the newest committed
  configuration excludes the target, or once the log entry at the returned
  removal index itself is proven to be a committed configuration excluding the
  target. The HashiCorp future resolves only on commit, so the second check is
  direct committed evidence even when a concurrent scale-up has already
  re-added the target and would otherwise keep the first condition false
  forever.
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
- **Persisting the last committed configuration index in stable store:** it
  would preserve a cache across restarts and compaction, but the stable store
  is not part of the replicated log, so a crash between a configuration commit
  and the store update could serve a stale index as evidence; the log-derived
  scan keeps the single authority inside Raft's own log at the cost of
  bounded unavailability plus the checkpoint recovery above.
- **Waiting for the removed follower's next successful contact instead of
  sending a notification:** HashiCorp stops replicating to a removed server at
  append time, so contact never resumes and the follower would remain stuck
  below the removal entry forever; only the operator's grace-period kill would
  end the drain, with no tombstone and no `ShutdownScaleDown`.
- **Refusing to finalise a graceful removal until the target is known to have
  caught up:** this would replace a rare drain timeout with a membership
  change that can never complete when the target is slow or already gone, and
  it would let a dead ordinal block a scale-down that the retained quorum has
  already committed. The bounded catch-up keeps the commit path unchanged and
  fails closed only on the notification.
- **Removing the notification and trusting the latest view on the departing
  node:** that reintroduces exactly the uncommitted-view bug this change
  fixes.
