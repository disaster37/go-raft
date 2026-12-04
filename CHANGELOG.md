# Changelog

All notable changes to this project are documented here. The format follows
[Keep a Changelog](https://keepachangelog.com/en/1.1.0/) and this project
adheres to [Semantic Versioning](https://semver.org/).

## [Unreleased]

Lifecycle-completion changes proposed for the next minor release. No release
date, tag, or version approval is implied.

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

### Changed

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
