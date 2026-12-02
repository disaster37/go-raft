# StatefulSet lifecycle

go-raft treats the live Kubernetes StatefulSet `spec.replicas` as the only
membership authority. The leader reconciles one server at a time:

1. validate a nonempty, duplicate-free, contiguous ordinal-prefix desired set;
2. update same-ID addresses/suffrage with native `AddVoter`/`AddNonvoter`;
3. add missing ordinals in ascending order;
4. remove undesired servers in descending order, one committed removal per pass,
   only when the retained voters can still commit the new configuration.

`NodeOptions.DesiredPeers` supplies this set. When set, autopilot dead-server
cleanup is disabled; autopilot keeps health/metrics only. API read failures
never shrink membership.

## Drain and retained PVCs

`DrainForShutdown` marks the node unready and stops new transitions. If the
ordinal is still desired it performs only a bounded leadership transfer. If the
ordinal is undesired it removes itself while leader (no transfer first) or
waits for the live leader to remove it, then persists a removal tombstone
(`removed.json`: cluster ID, node ID, removal index) and returns
`ShutdownScaleDown`. Ordinary `Close` never changes membership.

A tombstoned PVC that starts in a desired ordinal performs an automatic clean
rejoin before TLS/Raft startup: Raft state, FSM state, keyring cache, and derived
leaves are removed; the versioned Secret is reloaded; the tombstone is removed
only after cleanup succeeds. Stable node ID and the bootstrap intent are
preserved. An unrelated or tampered tombstone never wipes data.

## Bootstrap claim

A fresh ordinal-0 node writes a local bootstrap intent (cluster ID + random
token), claims the Secret with `bootstrap-state=claimed`, bootstraps exactly one
single-voter cluster using its derived FQDN, then marks the Secret ready.
Existing local Raft state never bootstraps. A replacement PVC lacks the local
intent and therefore joins rather than creating a second cluster. Secret
deletion does not authorize a new cluster.

## Keyring rotation

Rotation is a three-phase replicated state machine derived solely from the
keyring:

- `STABLE`: `[old]`, active old.
- `STAGED`: `[old,new]`, active old; the recovery bundle is published as soon
  as the STAGED state is observed, before the installation gate waits for
  acknowledgements. A node restarting mid-rotation therefore loads the
  dual-trust STAGED state and can still receive the STAGED entry.
- `ACTIVE_DUAL`: `[old,new]`, active new; both trust roots remain.
- `STABLE`: `[new]`, active new after the old key is pruned.

A transition commits only when every configured server (voters and non-voters)
reports the exact durable `(Term, AppliedIndex, Digest)` with no install error.
A Raft applied index alone is not an acknowledgement. A true single-server
cluster is acknowledged by its local durable install. Removed servers stop
blocking naturally. Membership changes and rotation transitions share one lock.

## Durable cache and recovery bundle

The local cache (`<tlsDir>/keyring.json`) is a bounded, versioned envelope with
cluster ID, generation, canonical digest, and checksum. Startup selects the
highest valid version from the local cache and the Secret `keyring.json` for the
same cluster ID. Older state can never downgrade the transport view; equal
version with a different digest is divergence and blocks readiness. The Secret
carries `ca.crt`, `ca.key`, `ca-bundle.crt`, `keyring.json`, `cluster-id`,
`bootstrap-token`, `bootstrap-state`, `keyring-term`, `keyring-index`,
`keyring-digest`, and the preserved recovery `generation`. Publication is
conflict-safe and rejects regressing writes; NotFound recreates only the
supplied material.

## PKI modes

New installations default to `self-signed`. Self-signed transport pins trust to
the exact certificates in the selected keyring and verifies time validity, self
signature, key usage/EKU, and the expected key-ID/SNI. SharedCA keeps ordinary
CA-chain and pod-FQDN verification. Mixed states verify each certificate by its
own key's mode. SharedCA leaves are issued per CA and per pod FQDN; self-signed
leaves use the replicated key directly. SNI carries the presentation key ID in
self-signed mode; the presentation leaf is the active key, or the newest pending
key while STAGED.

## Recovery exclusions

Scale-to-zero, disaster recovery after quorum loss, arbitrary simultaneous node
deletion, and HPA-driven voter scaling are not supported. Use the documented
manual recovery procedure instead. Generation/API/parse failures fail closed and
never wipe data or authorize recovery; single-node recovery requires an
authoritative replica count of 1.
