# TLS lifecycle

## PKI modes

### `self-signed` (default, Vault-compatible)

Each keyring key is a self-signed certificate generated with a random per-key
identity. All nodes use the replicated key for presentation. Trust is pinned to
the exact certificates in the selected keyring; ordinary DNS SAN verification is
not required. Outbound SNI carries the presentation key ID and server
certificate selection matches key ID first, active leaf first.

### `shared-ca`

A `goca` root CA signs per-node leaf certificates. The keyring stores the CA
certificate and (sealed) CA private key. Each node mints or reuses its own
per-pod FQDN leaf under the active CA and trusts every CA currently in the
keyring. SharedCA keeps ordinary CA-chain and hostname verification. Existing
clusters that explicitly set `shared-ca` never switch modes implicitly.

`goca` clamps every CA to a maximum of 3650 days (10 years), including a
configured `ca_validity` of 30 years. The default `ca_validity` is
`262800h` (30 years), so the effective CA lifetime is 10 years. Size the
upgrade/rotation window against the effective value, not the configured one.

## Trust-only CA anchors (`shared-ca`)

A `shared-ca` key with `trust_only: true` contributes its CA certificate to the
verification pool and to `ca-bundle.crt`, but carries no private key. It is
created with `keyring.NewTrustOnlyKeyFromCAPEM(certPEM)`, which:

- parses exactly one currently valid CA certificate (`IsCA`, no trailing or
  non-certificate PEM blocks), canonicalizes it, and uses
  `CreatedTime=cert.NotBefore`, `NotAfter=cert.NotAfter`;
- derives the deterministic ID `raft-trust-<hex(sha256(cert.Raw)[0:16])>`, so
  independently seeded nodes agree on anchor identity;
- sets `PKIMode=shared-ca`, `KeyPEM=""`, `IsCA=true`, and zero `AppliedIndex`.

A trust-only key can never present, issue, or be selected as active outside
STAGED. Validation rejects a malformed, expired, or non-CA certificate, a
trust-only key carrying a private key, a trust-only self-signed key, duplicate
anchors, two trust-only keys, and a stable sole/active trust-only key.

`Validate`/publication deliberately do not call `tls.X509KeyPair` for a
trust-only key. Ordinary keys keep that check, so a full key with a missing or
mismatched private key is still rejected.

### Digest/format compatibility

Ordinary keyrings keep `KeyringFormatVersion = 1` and their v1.1.1 canonical
digest bytes. A keyring containing at least one trust-only key uses
`KeyringFormatVersionTrustOnly = 2`, and `trust_only` is part of the digest.
This is the mixed-version fence: a v1.1.1 reader ignores the unknown JSON field
(it has no `trust_only`), has an empty private key for the anchor, and computes
a format-1 digest that does not match the Secret/cache metadata. It therefore
fails closed instead of silently dropping the anchor. It never requires a
private key for a trust-only key, so a correctly upgraded reader accepts the
same state.

### Dual-trust phase table

| Phase | Keys | Active | Presentation | Bundle |
|---|---|---|---|---|
| STAGED | legacy trust-only anchor + new full CA | legacy anchor | new full key | both |
| ACTIVE_DUAL | same two keys | new full CA | new full CA | both |
| STABLE after prune | new full CA only | new full CA | new full CA | new only |

The anchor is trusted in STAGED and ACTIVE_DUAL and dropped at prune. It is
never added to `KeyringView.Leaves`, so no new connection can present it. No
private legacy key is represented, required, generated, or logged. During
STAGED the active key is the trust-only anchor, so publication writes an empty
`ca.key`; the provider also removes a stale cached `ca.key`. The new managed
private key remains sealed in `keyring.json`.

The anchor's certificate must stay valid for the whole migration. An expired
anchor fails validation and blocks installation; complete prune before
`NotAfter`.

## Bootstrap before Raft

1. **Manual files**: `FileBootstrapProvider` loads `ca.crt`, `node.crt`, and
   `node.key`. A `FileWatcher` hot-reloads replacements. These files remain
   the source of truth for manual-certificate deployments.
2. **Kubernetes Secret**: ordinal 0 creates the Secret with `ca.crt`/`ca.key`;
   followers poll until it appears. An existing empty Secret is overwritten.
3. **Local CA**: single-node deployments generate `<dir>/tls/ca.crt` and
   `ca.key` (`0600`).

Bootstrap material is used only before a replicated keyring exists. As soon as
the first in-band keyring is installed, the selected replicated keyring is the
sole identity, version, and trust authority. There is no separate Term-3
bootstrap-CA drop step: `Manager.DropBootstrapTrust` is retained for source
compatibility and is a no-op. A node that cannot read a valid replicated
keyring stays unready rather than trusting pre-Raft material indefinitely.

## Phased rotation

Rotation is a three-phase replicated state machine derived solely from the
keyring contents. It is not a two-phase stage/commit index protocol.

- `STABLE`: `[old]`, active old.
- `STAGED`: `[old,new]`, active old, pending new. Every node trusts both keys;
  the newest pending key presents new connections so a restarting node can
  accept the leader's pending-key client certificate.
- `ACTIVE_DUAL`: `[old,new]`, active new. Both trust roots remain.
- `STABLE` again: `[new]`, active new after the old key is pruned.

The leader advances at most one transition per tick:

1. **Stage**: generate the new key, apply `[old,new]` with old active, re-read
   and verify the exact committed `(Term, AppliedIndex)`, compute its canonical
   digest, and publish the STAGED recovery bundle **after** the Raft commit.
2. **Gate**: wait until every configured server (voters and non-voters) reports
   durable installation of the exact `(Term, AppliedIndex, Digest)` with no
   install error. `MinFollowerAppliedIndex` is not an installation proof.
3. **Activate**: promote the pending key (`ACTIVE_DUAL`), apply, then wait for
   the exact durable-install gate again.
4. **Prune**: apply `[new]`, re-read the exact committed settled state, publish
   the settled recovery bundle, and take a best-effort snapshot.

Publication is retried with a bounded context on later ticks and after a new
leader is observed. A publish failure never rolls back a committed Raft state;
it blocks the next transition until the committed bundle is reconciled.
Membership changes and rotation transitions share one lock.

### Acknowledgement semantics

Followers return their installed term, applied index, digest, presentation key
ID, and installation error. The gate compares the exact tuple; `Incarnation`
is diagnostic and is not part of the installation proof. A durable Secret
bundle may satisfy the echo requirement before the local FSM applies the same
entry. That is safe because publication happens only after Raft commit and the
transport/cache state named by the digest is durable. Older FSM retries cannot
clear a newer required recovery state or make the node ready.

### Failure handling

- **Crash after Stage commit, before publish**: the next tick re-reads committed
  STAGED and publishes it before the gate. A node that restarted in that window
  converges after publication without a second restart.
- **Lagging/offline follower**: activation blocks while the gate is incomplete.
  The keyring is capped at two keys so the offline follower still trusts the old
  key on reconnect.
- **Leader change**: the new leader re-reads the keyring from the FSM, resets
  publication tracking, and resumes the phase derived from committed state.
- **Settled publish outage**: prune does not roll back; the STABLE bundle is
  reconciled on later ticks and on the next leadership observation.

## Derived leaf cache

`<tlsDir>/leaf.pem` is a single-file, atomically written cache containing the
presentation SharedCA certificate and private key. It is a **derived cache**,
never a trust or version authority. On every use the leaf is revalidated
against the keyring-selected CA, current CN/SANs, validity, and safety margin.
An absent, torn, stale, corrupt, or mismatched leaf is a cache miss and is
reissued automatically; it never becomes a permanent startup failure.

Legacy `node.crt`/`node.key` are read once as migration input only and are
removed after a successful conversion. Manual-certificate deployments keep
their separate `FileWatcher` semantics. Self-signed leaves are reconstructed
from the selected replicated key.

`keyring.json` and `leaf.pem` are each atomic but are not one filesystem
transaction. Startup selects the newest valid keyring from the cache/Secret and
rebuilds the leaf from that key, so either crash-between-writes orientation
self-repairs. Selection never takes trust from `leaf.pem`.

## Hot reload

`DynamicTLSProvider` stores immutable state behind `atomic.Pointer`:

- `GetCertificate` returns the active leaf (or an SNI match).
- `GetClientCertificate` returns the active leaf (or an acceptable-CA match).
- `GetConfigForClient` returns a per-connection server config with the
  current `ClientCAs`, so CA rotations apply to new handshakes.
- `DialTLSConfig(serverName)` builds a fresh client config with the current
  `RootCAs` on every dial.

## Runbooks

### Emergency manual rotation

1. Generate a new CA and leaves with `goca`.
2. Write the new files atomically.
3. The `FileWatcher` reloads them within `reload_poll_interval`.
4. Verify `/readyz` and peer connectivity before removing the old CA.

### Recover a stuck rotation

1. Check `raft_tls_keyring_rotation_phase`, `raft_tls_keyring_gate_blockers`,
   `raft_tls_keyring_installed_term`, and
   `raft_tls_keyring_installed_index`/`_digest`.
2. Inspect follower applied indexes and install errors via autopilot and
   diagnostics. A keyring term can legitimately rest in STAGED or ACTIVE_DUAL
   while a server is down; do not alert on a single numeric term.
3. If a follower is permanently gone, remove it through the live desired-peer
   reconciliation (or let autopilot remove it when desired peers are not
   configured); the exact gate then completes.
4. If the Secret cannot be published, restore Secret write access. The leader
   retries the committed bundle on later ticks; no Raft state is rolled back.

See [`migration-recovery.md`](migration-recovery.md) for the public
upgrade/recovery/rollback runbook.
