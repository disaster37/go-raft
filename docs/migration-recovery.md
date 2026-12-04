# Migration, recovery, and rollback runbook

This is the public operator runbook for upgrading a v1.0 cluster, recovering
from the accepted failure modes, and rolling back. It describes the implemented
behavior; it does not authorize an automatic cluster replacement.

## Preconditions for an in-place upgrade

Before upgrading an existing cluster:

1. **Settled SharedCA.** The cluster is healthy and settled on a single
   `shared-ca` keyring (or a v1.0 static SharedCA configuration). No rotation is
   in STAGED or ACTIVE_DUAL. Do not start the upgrade mid-rotation.
2. **Synchronized Secret.** The CA Secret and every pod's local keyring/cache
   represent the same cluster identity and CA material. The v1.0 writer must
   have finished synchronizing after the last CA change. Confirm `cluster-id`,
   `keyring-term`, `keyring-index`, and `keyring-digest` agree across pods and
   the Secret.
3. **Current snapshot.** A recent Raft snapshot exists on every pod, or at
   least on the pod(s) you may need to restore. A stale snapshot is not a
   substitute; the restore path is fail-closed and verifies keyring
   installation.
4. **No degraded quorum.** The upgrade is a rolling reconfiguration, not a
   quorum-loss recovery. Restore quorum before upgrading.

If a precondition is not met, stop and fix it first. The library does not infer
or repair a missing v1.0 identity.

## SharedCA-first upgrade

New installations default to `self-signed`, but **existing installs must pin
`shared-ca` explicitly** during the first upgrade. `FromDaggerKubernetes`
retains `shared-ca` when the adapter `PKIMode` is empty; a chart that renders
new-install defaults must render `shared-ca` for an existing release.

1. Pin `pki_mode=shared-ca` and keep the existing Secret/manual certificate
   paths. Keep `allow_auto_ca_multi_node` consistent with the current install.
2. Roll one pod at a time and wait for full convergence (Ready, exact
   membership, stable cluster ID, keyring digest matching the Secret) before
   continuing.
3. Verify the cluster is again settled on a single-key SharedCA keyring and
   that a write is visible on every pod.
4. Only after the SharedCA upgrade is settled may you optionally migrate to
   `self-signed`. That migration is a rolling one-pod-at-a-time reconfiguration
   with quorum and application writes available; it is not a live mutation of a
   running rotator. Verify fresh full-mesh TLS dials at every phase and reject
   pruned credentials.

### `leaf.pem` migration

v1.0 wrote `node.crt`/`node.key`. The first v1.1 startup reads that pair once as
migration input, validates it against the selected keyring, writes only
`leaf.pem` atomically, and removes the legacy pair after a successful
conversion. `leaf.pem` is a derived presentation-leaf cache, not a trust
authority: every startup revalidates it against the selected keyring and
automatically reissues on any absent, torn, stale, corrupt, or mismatched file.
No manual file deletion is required. Manual-certificate deployments keep their
own `FileWatcher` files.

## Publication and recovery behavior

The lifecycle keeps this order:

```text
Raft STAGED commit
  -> re-read the exact index-normalized committed keyring
  -> publish the STAGED Secret/bundle (bounded, idempotent, retried)
  -> exact durable-install gate
  -> Raft ACTIVE_DUAL commit
  -> exact durable-install gate
  -> Raft prune commit
  -> publish the settled Secret/bundle
  -> best-effort snapshot
```

- A crash between commit and publication is recovered in place from committed
  state. It does not require a second restart.
- A Secret loaded at runtime is a derived cache. It is installed only when the
  cluster ID and generation match, the version is strictly newer, the keyring,
  certificates, sealed keys, digest, and no-divergence checks pass, and the node
  is started and not draining. It never writes the FSM or advances Raft indexes.
- A durable Secret hint may satisfy an echo before the local FSM applies that
  entry. This is safe because publication is post-commit and the exact
  transport/cache state named by the digest is durable. Older FSM retries
  cannot clear a newer required recovery state or make the node Ready.
- Installation gates compare the exact `(Term, AppliedIndex, Digest)` and the
  installation error. `Incarnation` is diagnostic and is not an installation
  proof. Equal version with a different digest is divergence and blocks
  readiness.

## Retained PVCs, empty PVCs, and tombstoned scale-down

- A retained PVC keeps its node ID, cluster ID, generation, Raft log/stable
  state, FSM state, keyring cache, `leaf.pem`, and (for ordinal 0) the local
  bootstrap intent. A restart with existing state never bootstraps.
- An **empty replacement PVC** has no Raft state or bootstrap intent. It joins
  as an empty follower and receives a snapshot/log replay; it must not create a
  second cluster. A replacement ordinal-0 PVC has no intent and therefore also
  joins rather than bootstrapping.
- A **tombstoned** PVC that becomes desired again performs a clean rejoin before
  TLS/Raft startup: it wipes stale Raft, FSM, keyring cache, and derived leaves,
  reloads the versioned Secret, and removes the tombstone only after cleanup
  succeeds. The stable node ID and bootstrap intent are preserved. An unrelated
  or tampered tombstone never wipes data.
- Generation fencing runs before startup: a pod with an older local generation
  wipes stale state and rejoins. API, parse, or generation failures fail closed
  and never wipe data or authorize a replacement cluster.

## Claimed Secret recovery (manual, narrow)

A Secret can be left at `bootstrap-state=claimed` with no committed cluster if
the bootstrap claimant crashes after claiming it and the ordinal-0 PVC (and its
local bootstrap intent) is also lost. The claim has **no expiry**, and there is
**no automatic re-claim**. This is intentional fail-closed behavior.

Manual recovery is permitted **only** when all of the following are true:

1. The operator has confirmed there is no live cluster for that identity (no
   quorum, no node with committed Raft state, and writes are not being served).
2. The workload has been stopped/scaled down so no pod can race the recovery.
3. The Secret and any surviving PVCs have been backed up.

Then, as an explicit operator action:

1. Restore the original bootstrap intent if a backup exists; otherwise delete
   the stale claimed Secret after the backup.
2. Start exactly one fresh ordinal-0 pod with persistence. It creates a new
   local intent and claims a new initial identity; the other ordinals join it.
3. Verify one cluster ID, one keyring, exact membership, and a visible write
   before resuming traffic.

Secret deletion alone is not authorization for a new cluster, and it must never
be used while an old cluster may still exist. There is no claim lease or
expiry to wait for.

## No automatic cluster replacement

The library never mints a replacement CA/cluster identity because a Secret is
missing, unreadable, or generation-fenced. Secret deletion, API failure, parse
failure, and lost quorum do not authorize recovery. Single-node recovery
requires an authoritative replica count of 1; full configuration loss requires
the explicit `recovery_mode` procedure, after wiping and rejoining the other
nodes.

## Rollback

Roll back **only** from a converged, settled, single-key **SharedCA** state:

1. If `self-signed` is active, rotate back to SharedCA and verify the Secret,
   snapshots, and full convergence first.
2. Verify the keyring is STABLE with one SharedCA key, readiness is true on
   every desired ordinal, and no rotation is in STAGED/ACTIVE_DUAL.
3. Then deploy the previous supported version, one pod at a time, and verify
   Ready membership and writes.

Never roll back during STAGED or ACTIVE_DUAL, and never downgrade directly from
an activated self-signed keyring. A rollback from an unsettled or self-signed
state is unsupported and can leave peers with incompatible trust.

## CA validity note

`goca` clamps every CA to 3650 days (10 years). A configured `ca_validity` of
30 years (the default `262800h`) therefore produces a 10-year effective CA.
Plan the upgrade/rotation and rollback window against 10 years, not the
configured value.
