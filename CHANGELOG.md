# Changelog

All notable changes to this project are documented here. The format follows
[Keep a Changelog](https://keepachangelog.com/en/1.1.0/) and this project
adheres to [Semantic Versioning](https://semver.org/).

## [Unreleased]

## [1.1.2] - 2026-12-10

Additive dual-trust support for a legacy CA whose private key is unavailable.
A trust-only anchor contributes a CA certificate to verification and
`ca-bundle.crt` without a private key, and can never present or issue.

### Added

- `keyring.TLSKey.TrustOnly` (`trust_only` JSON field, omitted for ordinary
  keys) and `keyring.NewTrustOnlyKeyFromCAPEM`. Trust-only keys are always
  `shared-ca`, carry no private key, have a deterministic
  `raft-trust-<sha256[0:16]>` ID, and use `cert.NotBefore`/`NotAfter` as their
  timestamps.
- `keyring.KeyringFormatVersionTrustOnly = 2`. It is selected only when a
  keyring contains a trust-only key; ordinary keyrings keep format 1 and their
  v1.1.1 digest bytes. Older readers therefore fail closed on a digest
  mismatch instead of silently dropping the flag.
- `k8s.SecretBootstrapConfig.AdditionalTrustAnchorPEM` and
  `k8s.SecretBootstrapProvider.ImportGeneratedBootstrap`. The importer creates
  a two-key STAGED Secret (legacy cert-only anchor active, new managed CA
  pending) with the new private key sealed in `keyring.json` and an empty
  `ca.key`.
- A keyring-less FSM now adopts the exact preloaded managed keyring once in
  `Node.seedKeyring`, instead of waiting for bootstrap-CA material that is
  absent on imported clusters.

### Changed

- Keyring validation accepts a trust-only CA certificate without
  `tls.X509KeyPair`, while still rejecting a malformed, expired, or non-CA
  certificate, a trust-only key carrying a private key, duplicate anchors, two
  trust-only keys, and any stable/ACTIVE_DUAL presentation of a trust-only
  key. Publication skips pair validation only for `TrustOnly`.
- `ca-bundle.crt` continues to be derived from the keyring, so it contains the
  legacy anchor and the managed CA during STAGED/ACTIVE_DUAL and only the
  managed CA after prune. The provider removes a stale cached `ca.key` when
  the active key is trust-only.
- Trust-only rotation follows the existing three phases: active anchor +
  pending managed key is STAGED, managed active + pending anchor is
  ACTIVE_DUAL, and prune leaves the managed key alone. The anchor is never a
  presentation leaf and never blocks an installation gate for a missing
  private key.

## [1.1.1] - 2026-12-09

### Added

- `ErrRemovalTargetNotCaughtUp` and optional metrics
  `raft_removal_catchup_sent_total` /
  `raft_removal_target_not_caught_up_total` for the committed-removal
  notification path.

### Fixed

- Issue #7: a removed follower that had not yet received the removal entry could
  never prove committed absence. The final notification now uses the target's
  reported `LastLog` and sends one bounded catch-up AppendEntries with the
  exact missing suffix from the leader's retained log (maximum 1024 entries).
  A compacted prefix, rejected catch-up, or oversized gap returns
  `ErrRemovalTargetNotCaughtUp` instead of spinning until the drain deadline.
  The removal stays committed; an uncatchable target is a dead-node case for
  desired-aware reaping.

## [1.1.0] - 2026-12-09

Lifecycle-completion release: committed membership, survivor-side scale-down
removal, and desired-aware dead-server cleanup. The minor version reflects a
managed reaping behaviour change for existing `DesiredPeers` deployments even
though the API is additive.

### Added

- Framework-agnostic `httpext.Forwarder`, `NewForwardHTTPClient`,
  `HopByHopHeaders`, `IsHopByHopHeader`, and `ReadyzStatus`/`StartupStatus`/
  `LivezStatus` helpers for CloudWeGo Hertz and `net/http` consumers.
- RFC 5869 HKDF-SHA256 at-rest key derivation (`DeriveAESGCMKey`,
  `DeriveAESGCMKeeper`, `LoadOrDeriveAESGCMKeeper`) and automatic sealer
  initialization in `Node.Start` from `storage.at_rest_key_file` /
  `storage.at_rest_key`.
- `observ.NewStdlibAdapter` for standard library `log.Logger` consumers.
- `config.PeerConfig.NonVoter` propagation through discovery.
- Additive flat adapter fields for `PKIMode`, `CAValidity`, safety margin,
  keyring rotation enable/period/check interval, reload interval, termination
  grace, snapshot/transport, and related settings. An empty adapter `PKIMode`
  keeps `shared-ca` for existing installs; nil rotation/batch overrides keep
  the enabled defaults.
- Public migration/recovery runbook covering v1.0 preconditions, SharedCA-first
  upgrade, retained/empty PVC behavior, claimed-Secret recovery, no automatic
  cluster replacement, and settled-SharedCA-only rollback.
- Deterministic opaque bootstrap key IDs derived from the bootstrap CA
  certificate; rotated keys keep random IDs.
- `Node.CommittedConfiguration` (log-derived committed membership with
  per-commit caching and clones), `Node.RemoveServerAt` (indexed removal with
  committed proof), and `Node.TransferLeadershipTo` (targeted transfer).
- `autopilot.NewWithDeadServerHandler` so `Node` can delegate desired-aware
  dead-server removal to a custom handler instead of calling Raft removal
  directly.
- `AutopilotConfig.DesiredPeerReapAfter` (`autopilot.desired_peer_reap_after`):
  zero derives `2 * termination_grace_period` (120s for a 60s grace); positive
  values below that minimum are rejected.
- Sentinel errors `ErrRecoveryUnauthorized`,
  `ErrCommittedConfigurationUnavailable`, `ErrNotDesiredLeader`,
  `ErrSelfRemovalForbidden`, and `ErrDesiredServerRemoval`.
- Optional committed-view and desired-reaper metrics:
  `raft_committed_configuration_available`,
  `raft_committed_configuration_scan_errors_total`,
  `raft_desired_reaper_threshold_seconds`,
  `raft_desired_reaper_skipped_total{reason}`, and
  `raft_desired_reaper_removals_total`.

### Fixed

- Manual TLS `FileWatcher` now updates the exact `DynamicTLSProvider` used by
  `Node`.
- Stream layers evict closed connections, cascade `CloseIdleConnections` to
  inner layers, and retry plaintext dials on `ECONNREFUSED`.
- `EnvelopeFSM.Restore` caps snapshot headers at 16 MiB.
- `BoltKVFSM.ListPrefix("", prefix)` no longer leaks named-bucket keys.
- `SharedBoltStore` applies the full tuned bbolt options.
- `Autopilot` reports real follower heartbeat age, updates Raft stats, and
  counts leader changes; `PrometheusMetrics` reuses existing collectors.
- `dagger/main.go` `Docs` returns the generated file and `Coverage` enforces
  per-package thresholds.
- A node restarting between STAGED commit and Secret publication now converges
  from the exact committed state without a second restart, and settled
  publication retries across failures and leader changes.
- An older Secret/FSM retry can no longer clear a newer keyring installation
  error or restore readiness on stale trust.
- Torn or stale `leaf.pem`/legacy leaf pairs self-repair instead of wedging
  startup.
- Issue #4: a scale-down node that becomes leader mid-drain no longer removes
  itself. It transfers leadership to a healthy desired survivor, which performs
  the removal once committed absence is proven. `DrainForShutdown` never mutates
  membership, a leader-side commit notification lets the departing process prove
  committed absence, and `ShutdownScaleDown` requires that committed proof.
- Removal, drain, reconciliation, and reaping fail closed when a compacted log
  cannot prove committed membership. A leader re-appends an identical
  membership checkpoint to recover from losing its only configuration entry,
  and readiness may fall back to the latest configuration for positive local
  membership after snapshot restore.

### Changed

- **Behaviour change — managed dead-server cleanup.** `DesiredPeers` no longer
  force-disables dead-server cleanup; `AutopilotConfig.CleanupDeadServers`
  keeps its `true` default for configured desired sets. Managed reaping is
  desired-aware, committed, highest-ordinal-only, and one-at-a-time, so a dead
  undesired peer is now removed without operator action. The no-contact
  threshold is `AutopilotConfig.DesiredPeerReapAfter`, which defaults to
  `2 × termination_grace_period` (120s with the default 60s grace); positive
  values below that minimum are rejected. Operators who do not want dead peers
  reaped must set `autopilot.cleanup_dead_servers: false` explicitly. The API
  is additive, but this changes runtime behaviour for existing `DesiredPeers`
  deployments on upgrade.
- License updated to Apache-2.0.
- `PerformanceMultiplier` accepts values below `1.0` (floored at 5ms) so tests
  run quickly; `NewInmemNode` uses a unique temporary directory and cleans it
  up on `Close`.
- TLS keyring rotation is documented and enforced as a three-phase
  STAGED/ACTIVE_DUAL/prune state machine with exact
  `(Term, AppliedIndex, Digest)` installation gates and post-commit,
  bounded/idempotent Secret publication. `MinFollowerAppliedIndex` is no longer
  the installation proof.
- `leaf.pem` is the atomically written derived SharedCA presentation-leaf
  cache, revalidated and reissued on every startup; legacy
  `node.crt`/`node.key` are migration-only input. The selected replicated
  keyring remains the sole identity/version/trust authority.
- Runtime Secret refresh installs only a newer, same-cluster/generation,
  valid, non-draining committed cache hint and never advances Raft.
- Shutdown drain is terminal until `Close`; readiness and metrics reflect
  drain, close, and keyring install failures, and follower echo input is
  bounded to 64 KiB with trailing-payload rejection.
- Snapshots fail closed on keyring restore installation errors, and FSM
  restore remains the process/pod retry boundary.
- `DrainForShutdown` returns `ShutdownScaleDown` only after committed absence
  and tombstone persistence; the tombstone records the exact committed
  configuration index. Undesired drains poll every 100ms and retry targeted
  transfer at most once per second. Ordinary `Close` remains membership-neutral.

## [0.1.0] - 2026-11-05

### Added

- Root `raft.Node` facade with lifecycle, readiness, membership, recovery,
  and keyring helpers.
- `config`, `discovery`, `transport`, `pki`, `keyring`, `storage`, `fsm`,
  `autopilot`, `k8s`, `observ`, `httpext`, and `testutil` packages.
- `raft-boltdb/v2` and shared single-file bbolt storage backends.
- Dynamic mTLS with leaf and CA hot reload.
- Vault-style in-band phased TLS keyring rotation with `goca`.
- Kubernetes Secret bootstrap, generation fencing, and StatefulSet replica
  authorization.
- In-memory and Bolt-backed transactional KV FSMs with atomic `set-multi`.
- AES-256-GCM at-rest encryption with key rotation.
- Dagger CI module, GitHub Actions workflows, examples, docs, and ADRs.
