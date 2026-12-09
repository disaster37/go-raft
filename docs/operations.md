# Operations

## Scaling up

Increase the StatefulSet `spec.replicas`. When `NodeOptions.DesiredPeers` is
configured, the live desired set is the membership authority; the static
`discovery.replicas` value only seeds non-live fallback configurations. The
leader's join loop resolves the new peers and adds them one at a time. New pods
start with no Raft state and receive a snapshot/log replay from the leader.

## Scaling down

Decrease the StatefulSet `spec.replicas`. The desired leader removes peers that
are no longer desired in descending ordinal order, one committed removal per
pass, and only when the retained voters can still commit the new configuration.
For graceful termination, call `Node.DrainForShutdown` from the
preStop/termination path. It marks the node unready, performs only a bounded
targeted leadership transfer when the ordinal remains desired, and for an
undesired ordinal waits for the live desired leader to commit the removal. A
draining leader—including one elected mid-drain—transfers to a healthy desired
voter; it never removes itself. Drain is terminal until `Close`; an ordinary
`Close` never changes membership. Do not call signal-time `LeaveCluster` as the
shutdown path.

If a removed follower is lagging behind the removal entry, the survivor's final
notification sends one bounded catch-up AppendEntries with the missing suffix.
If the required prefix was compacted, the gap exceeds 1024 entries, or the
target rejects the catch-up, the leader reports
`ErrRemovalTargetNotCaughtUp` and moves on: the removal is still committed, and
the target is treated as a dead-node case covered by desired-aware reaping.
This is the issue #7 fix for an intermittent scale-down timeout where the
survivor had committed the removal but the removed follower's commit index
could never reach it.

Committed membership is read from retained logs, never from the latest
(uncommitted) configuration. If compaction hides every configuration entry the
view is unavailable, and drain/removal/reaping fail closed. A leader that has
compacted its only configuration entry appends an identical membership
checkpoint before resuming reconciliation.

Autopilot dead-server cleanup is desired-aware when `DesiredPeers` is set. A
desired server is never reaped, regardless of crash duration. A non-desired
server is eligible only when its contact age is strictly greater than
`autopilot.desired_peer_reap_after` (zero derives
`2 * termination_grace_period`), it is present in the committed configuration,
and the retained voters still have quorum. Only the highest-ordinal eligible
server is removed, one at a time, after the stabilization interval. The legacy
`dead_server_last_contact_threshold` (24h) remains the fallback without a live
desired source.

## Single-node recovery

When a cluster loses quorum but the StatefulSet is scaled to one replica:

1. Set `single_node_recovery=true`.
2. Provide a `ReplicaCountAuthorizer` (for example
   `k8s.NewStatefulSetReplicaReader`). Recovery is authorized only when
   `spec.replicas == 1`.
3. On startup the node calls `raft.RecoverCluster` with a single-voter
   configuration, preserving the FSM state.

## Manual quorum recovery

If the configuration is lost entirely, set `recovery_mode=true` on the
bootstrap node. This wipes `raft.db`/`<nodeID>.db`, snapshots, and
`peers.json`, then bootstraps a fresh single-voter cluster. Other nodes must
be wiped and rejoined.

## Generation fencing

`k8s.GenerationStore` stores a cluster generation in the CA Secret. On
recovery the bootstrap node bumps it. Returning pods compare the cluster
generation with `<dir>/generation`; if the cluster is newer, they wipe stale
local state and rejoin as empty followers. Generation/API/parse failures fail
closed: they never wipe data or authorize a replacement cluster.

## At-rest key rotation

`storage.AESGCMKeeper` supports multiple key IDs. To rotate:

1. Add a new key to the key file and make it `primary`.
2. Keep the old key in `keys` so existing ciphertext still opens.
3. Restart or reload the keeper.
4. Re-seal values lazily; `OpenString` already accepts legacy plaintext.

## Monitoring

Key metrics:

- `raft_state`, `raft_term`, `raft_commit_index`, `raft_applied_index`
- `raft_fsm_pending`, `raft_num_peers`, `raft_ready`
- `raft_follower_heartbeat_age_ms`, `raft_applied_index_delta`
- `raft_tls_keyring_term`, `raft_tls_keyring_active_key_age_seconds`
- `raft_tls_keyring_installed_term`, `raft_tls_keyring_installed_index`,
  `raft_tls_keyring_installed_digest`
- `raft_tls_keyring_rotation_phase`, `raft_tls_keyring_gate_blockers`,
  `raft_tls_keyring_install_failures_total`
- `raft_tls_keyring_rotations_total{status}`
- `raft_drain_mode{mode}`, `raft_dead_servers_detected_total`,
  `raft_dial_retries_total`
- `raft_committed_configuration_available`,
  `raft_committed_configuration_scan_errors_total`
- `raft_desired_reaper_threshold_seconds`,
  `raft_desired_reaper_skipped_total{reason}`,
  `raft_desired_reaper_removals_total`
- `raft_removal_catchup_sent_total`,
  `raft_removal_target_not_caught_up_total`

Alert on:

- no leader for more than 2× election timeout
- `raft_fsm_pending > 0` for more than 1 minute
- `raft_tls_keyring_gate_blockers > 0` for longer than the rotation check
  interval with a growing active-key age (a numeric term resting in STAGED or
  ACTIVE_DUAL is normal while a server is down)
- `raft_tls_keyring_install_failures_total` increasing or `raft_ready == 0`
  after drain, close, or a failed installation
- follower heartbeat age above the dead-server threshold
- `raft_committed_configuration_available == 0` while membership changes are
  pending, or a rising `raft_committed_configuration_scan_errors_total`
- unexpected `raft_desired_reaper_removals_total` growth, especially while a
  scale operation or partition is in progress
- `raft_drain_mode{mode="timeout"}` after a scale-down: the survivor did not
  commit the removal inside the drain budget
- `raft_removal_target_not_caught_up_total` rising: the survivor committed the
  removal but could not prove the target caught up (compacted prefix, rejected
  catch-up, or unreachable target); the target will be treated as dead

Readiness is false from the moment drain starts and remains false through a
drain timeout; `Close` publishes false as well. A failed keyring install keeps
readiness false even if an older FSM state retries. `/readyz` calls
`IsCleanState` directly; the metric is reconciled on a 1-second loop and on
explicit readiness wake-ups.

## Migration, recovery, and rollback

See [`migration-recovery.md`](migration-recovery.md) for the v1.0 preconditions,
SharedCA-first upgrade, retained-PVC behavior, claimed-Secret recovery, and
settled-SharedCA-only rollback.
