# ADR-007: Trust-only CA anchors for dual-trust rotation

- **Status:** Accepted
- **Date:** 2026-12-10
- **Release:** `v1.1.2`
- **Related:** `keyring/keyring.go`, `keyring/manager.go`,
  `k8s/secret_bootstrap.go`, `node_membership.go`
- **Consumers:** `/projects/gohookbridge` dual-trust managed-CA migration

## Context

A live cluster's CA private key was unavailable, so the managed bootstrap Secret
could not be imported as a raw `ca.crt`/`ca.key` pair. The approved migration
generates a new managed SharedCA and trusts the legacy CA **by certificate
only**. v1.1.1 could not represent that state:

- a keyring key always implied a usable private key;
- SharedCA leaf preparation failed for a key without one;
- publication validated every key with `tls.X509KeyPair`;
- raw import required both `ca.crt` and nonempty `ca.key`;
- a keyring-less FSM had no path to adopt preloaded managed material.

## Decisions

1. **Represent the anchor explicitly.** `TLSKey.TrustOnly` is an additive,
   `omitempty` JSON field. `NewTrustOnlyKeyFromCAPEM` accepts exactly one
   currently valid CA certificate, canonicalizes its PEM, requires CA basic
   constraints, uses the certificate's validity as the key timestamps, and
   derives the deterministic ID `raft-trust-<sha256(cert.Raw)[0:16]>`.
2. **Trust-only means trust, never identity.** The anchor contributes only a
   root to `CAPool` and to `ca-bundle.crt`. It is never passed to `leafForKey`,
   never added to `KeyringView.Leaves`, and never selected by
   `PresentationKey`. It cannot be active outside STAGED.
3. **Fail closed on malformed trust.** Validation rejects a malformed, expired,
   or non-CA certificate, a trust-only key with `KeyPEM`, a trust-only
   self-signed key, duplicate anchors, two trust-only keys, and a stable sole or
   active trust-only key. Publication skips pair validation only for
   `TrustOnly`; ordinary keys keep the previous pair check.
4. **Phase is explicit, not timestamp-guessed.** Active trust-only + full
   pending is STAGED; full active + trust-only pending is ACTIVE_DUAL. Both
   phases trust both anchors. Prune keeps only the full active key. The anchor
   therefore never blocks the installation gate as a missing private key.
5. **Digest compatibility is the mixed-version fence.** Ordinary keyrings keep
   `KeyringFormatVersion=1` and byte-identical v1.1.1 digests. Any keyring with a
   trust-only key uses `KeyringFormatVersionTrustOnly=2`, and `trust_only` is in
   the digest. A v1.1.1 reader ignores the unknown JSON field, has no private key
   for the anchor, and computes a mismatching format-1 digest. It fails closed
   on the Secret/cache digest and, if that is bypassed, on pair/leaf
   preparation. The anchor is never silently dropped.
6. **Import is generated and exclusive.** `AdditionalTrustAnchorPEM` is used
   only while generating a new initial keyring. `ImportGeneratedBootstrap`
   requires a cluster ID/token, `bootstrap-state=ready`, an explicit non-zero
   generation, and a legacy anchor; it creates the Secret atomically and refuses
   every existing Secret, including an empty one or an identity match. The
   STAGED Secret has an empty `ca.key`; the new private key is sealed only in
   `keyring.json`. A raw legacy import cannot combine with the anchor field.
7. **A keyring-less FSM adopts preloaded material once.** When the FSM has no
   keyring and preloaded managed material exists, `seedKeyring` validates it and
   returns a deep clone with zeroed applied indexes. The FSM's applying log
   index then becomes authoritative, exactly as for a bootstrap-CA seed.
   Cluster identity, generation, and version selection were already enforced by
   the preload path; this adds no alternate authority.
8. **Migration ordering preserves old readers.** The managed Secret is created
   while old manual pods still ignore it. The new binary rolls out in manual
   mode, then preloads without FSM seeding, and only then enables rotation. No
   v1.1.1 voter is ever asked to consume a format-2 keyring. Rollback after the
   FSM seed stays on the v1.1.2-based build.

## Consequences

- The legacy CA certificate must remain valid for the whole migration; an
  expired anchor is rejected at validation/installation. Complete prune before
  `NotAfter`.
- `ca.crt`/`ca.key` in the managed Secret follow the active key. During STAGED
  with a trust-only active key, `ca.key` is empty; the presence of a managed
  CA private key only begins at ACTIVE_DUAL. Operators must protect managed
  Secret backups from that point.
- A v1.1.1 reader cannot participate after the STAGED FSM commit. This is
  deliberate and observable as a digest mismatch, not as silent trust loss.
- Ordinary keyrings and their digests are unchanged, so existing upgrades and
  rotation state do not need migration.

## Rejected alternatives

- **Insert the legacy certificate as a normal key:** SharedCA leaf preparation
  requires a private key, so this fails and could present the wrong identity.
- **Add an out-of-band extra trust-list field:** it would not be replicated,
  versioned, gated, or pruned with the keyring, and could diverge per node.
- **Keep format 1 and rely on JSON field omission:** an old reader would ignore
  `trust_only`, compute the same digest, and then fail unpredictably later
  instead of at the durable version boundary.
- **Fabricate a private key or reuse the stale auto-CA:** both violate the
  migration's explicit no-fabrication/no-stale-CA constraints.
- **Let an old node adopt a trust-only keyring and wait:** the old reader cannot
  install it, so it can never acknowledge the gate; the migration order avoids
  requiring that state.
