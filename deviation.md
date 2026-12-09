# Deviation note — go-raft Kubernetes StatefulSet lifecycle

- **Date:** 2026-12-03
- **Branch:** `fix/raft-statefulset-lifecycle`
- **PR:** https://github.com/disaster37/go-raft/pull/2 (draft)
- **Plan:** `.opencode/plans/fix-raft-statefulset-lifecycle.md`
- **Latest implementation commit when written:** `9d19540`
- **Refreshed:** 2026-12-09 for `fix/issue-4-scale-down-survivor-removal` (PR #5); see §11 for the current status. Sections 1–10 keep their original rationale history.
- **Purpose:** explain every place where the implementation deviates from the plan, why the deviation exists, the risk it carries, and what decision the architect should make when revising the plan.

## 1. Executive summary

The implementation covers plan Tasks 0–10 and the core design contracts in §3.1–§3.8. The full Task 11 integration matrix is **not** complete, and six implementation choices deviate from the literal plan. One review finding (STAGED bundle publication ordering) was a genuine defect and was fixed; it is recorded here so the architect can see why the current code differs from the first implementation.

- **Deviations:** D1–D6.
- **Residual risks:** R1–R3.
- **Coverage gaps (not design deviations):** G1–G3.
- **Review-fixed defects:** X1–X5.
- **Behavior/compatibility changes:** B1–B4.
- **Local verification (at the time of writing):** `gofmt`, `goimports`, `go build`, `go vet`, `go test -race -covermode=atomic ./...`, and `golangci-lint run` all pass. Dagger CI could not run locally because the engine reported `no engine capacity`; this is superseded by §11, where the canonical gate passes.

## 2. Deviation register

| ID | Severity | Plan reference | Status | Summary |
|---|---|---|---|---|
| D1 | Medium–High | §3.4, Task 7 | Open — architect decision | `leaf.pem` is written atomically but is not read in production; legacy `node.crt`/`node.key` are still written non-atomically and reused without key-pair validation |
| D2 | Low–Medium | §3.3, Task 6 | Accepted with rationale | `Incarnation` is reported/stored but not compared by the installation gate; exact `(Term, Index, Digest)` equality is used instead |
| D3 | Low | §3.4, Task 5 | Accepted with rationale | FSM `Restore` fails closed on keyring installation error instead of retrying in-process |
| D4 | Low | Task 0 | Accepted with rationale | Harness lives in `test/integration`, not `testutil/cluster.go` |
| D5 | Medium | §3.4, Task 7 | Open — architect decision | `leaf.pem` and the keyring cache are each atomic, but not one atomic transaction; a crash between them leaves a newer cache with an older leaf |
| D6 | Low | Task 10 | Open — optional | `raft_ready` is refreshed by the 1-second keyring retry loop, not on every readiness edge |

## 3. Detailed deviations

### D1 — Legacy leaf files are still an active, non-atomic path

**Plan requirement (§3.4):**
> Replace separate `node.crt`/`node.key` updates with one atomically written `leaf.pem` containing the active SharedCA certificate and private key. Read legacy files only as migration input and always validate `tls.X509KeyPair` before reuse.

**Actual implementation:**
- `keyring.Manager.persist` writes `leaf.pem` with `fileutil.AtomicWriteFile0600` (`keyring/manager.go:223-241`, write at line 232).
- For the active SharedCA key, `Manager.buildView` calls `pki.IssueOrReuseNodeCert` (`keyring/manager.go:347-357`), which reads and writes `node.crt` and `node.key` (`pki/cert_check.go:26-49`).
- The reuse branch returns the existing certificate and key without calling `tls.X509KeyPair` (`pki/cert_check.go:30-38`). `ReusableNodeCert` checks CA signature, CN, validity, and SANs, but not that the private key matches the certificate.
- `node.crt`/`node.key` are written with non-atomic `fileutil.WriteFile0600` (`internal/fileutil/fileutil.go:33-47`), not `AtomicWriteFile0600` (`:52-88`).
- No production code reads `leaf.pem`; it is written and removed, but startup reconstructs the transport leaf from the keyring cache plus `node.crt`/`node.key`. The only cleanup of the legacy files is the clean-rejoin path (`node_shutdown.go:248-250`).

**Why the deviation exists:**
- It preserves the existing SharedCA certificate reuse/issuance contract and the manual-certs compatibility surface.
- It avoids changing certificate issuance semantics in the same release as the lifecycle rewrite.
- `leaf.pem` was added as a forward-compatible durable artifact without yet making it the startup read path.

**Risk:**
- A crash after writing the new `node.crt` but before writing the new `node.key` leaves a mismatched pair.
- On restart the reuse branch accepts the new certificate and the old key; `tls.X509KeyPair` then fails during installation. The retry loop (`node.go:500-525`) reinstalls the same FSM state and repeats the same failure, so the node stays unready and cannot acknowledge the keyring gate. Clean rejoin removes the files, but an ordinary restart does not.
- This is a narrow crash window, but the failure is not self-healing until the files are deleted or a clean rejoin runs.

**Evidence:**
`pki/cert_check.go:30-38`, `pki/cert_check.go:44-49`, `internal/fileutil/fileutil.go:33-47`, `keyring/manager.go:347-357`, `node.go:500-525`.

**Decision needed:**
Either (a) make the legacy `node.crt`/`node.key` writes atomic and validate the key pair before reuse, or (b) make `leaf.pem` the startup read path and stop writing/reusing legacy files except for one migration read. Add a test that simulates a certificate/key mismatch on disk and proves automatic repair.

### D2 — `Incarnation` is not enforced by the installation gate

**Plan requirement (§3.3):**
> `Incarnation` is a random process/boot identifier. Delayed echoes from older incarnations cannot satisfy a different digest.

**Actual implementation:**
- Followers report `Incarnation` (`node.go:1207`), and autopilot stores it (`autopilot/autopilot.go:169-170`).
- `Node.KeyringInstalled` compares only `InstalledTerm`, `InstalledLogIndex`, and `InstalledDigest` (`node_shutdown.go:339`). It does not compare `Incarnation` with the current process incarnation.

**Why the deviation exists:**
- The exact digest is the property that matters: a node can satisfy the gate only by reporting the exact `(Term, Index, Digest)` that the leader requires.
- A stale incarnation that reports the same digest is still reporting the same durable installed state, so rejecting it would cause unnecessary gate stalls after a restart.
- Comparing incarnation alone does not prove installation; it only proves process identity.

**Risk:** Low. A buggy or malicious cluster peer could echo a digest it did not install, but peers are mTLS-authenticated and the digest is not a cryptographic proof in either design. The plan’s intended property (old incarnations cannot satisfy a *different* digest) holds because the digest must match exactly.

**Decision needed:** Accept digest-only matching, or add an incarnation generation to the stored acknowledgement and require the currently observed incarnation. If added, define how a restarted node with the same installed keyring re-acknowledges.

### D3 — FSM restore fails closed instead of retrying in-process

**Plan requirement (§3.4):**
> A persistence or preparation failure leaves the previous provider state active, records the installation error, retries from FSM state, and makes readiness false.

**Actual implementation:**
`fsm.EnvelopeFSM.Restore` restores the inner FSM first, then calls the keyring install callback; an install error is returned (`fsm/envelope.go:162-166`), which aborts the Raft snapshot restore and node startup.

**Why the deviation exists:**
- Restoring the inner FSM first prevents a partially switched provider if the inner restore fails.
- Retrying inside `Restore` would run before Raft/transport is fully usable and could loop indefinitely during startup.
- Kubernetes restarts the pod on startup failure, which provides the retry at process level.

**Risk:** Low availability risk. A transient install failure during restore requires a pod restart rather than an in-process retry. No safety invariant is weakened; the node does not become ready or acknowledge the keyring.

**Decision needed:** Accept fail-closed restore, or specify a bounded retry that runs before Raft starts and still fails the startup after exhaustion.

### D4 — Lifecycle harness location differs from Task 0

**Plan requirement (Task 0):** files include `test/integration/helpers_test.go`, new `test/integration/statefulset_lifecycle_test.go`, and `testutil/cluster.go`.

**Actual implementation:** the persistent harness is in `test/integration/helpers_test.go` and `test/integration/statefulset_lifecycle_test.go`; `testutil/cluster.go` is unchanged.

**Why:** the new harness needs file-backed BoltDB, replaceable listeners, mutable fake desired-peer sources, and restart semantics that are specific to the lifecycle tests; keeping it in the integration package avoids changing the shared test utility API.

**Risk:** Low. The harness is less reusable outside `test/integration`, but there is no production impact.

**Decision needed:** Accept the location, or require the reusable pieces to move to `testutil` before v1.1.0.

### D5 — `leaf.pem` and cache are atomically written separately, not as one transaction

**Plan requirement (§3.4):**
> Persist cache and active leaf atomically, then update in-memory/provider state.

**Actual implementation:** `Manager.persist` first writes `leaf.pem` atomically, then writes the keyring cache atomically (`keyring/manager.go:223-241`). If the process stops between the two writes, the cache can be older or newer than the leaf.

**Why:** two files cannot be replaced in one portable filesystem transaction without a journal or directory-swap scheme. Each file is individually durable and readers never observe a torn file.

**Risk:** Medium. Startup selects the newest keyring from the cache/Secret and rebuilds the leaf, so a mismatched leaf is usually harmless because `leaf.pem` is not read. The risk becomes real only if D1 is resolved by making `leaf.pem` authoritative; then the two files must be reconciled by version, not by write order.

**Decision needed:** If `leaf.pem` becomes the startup source, define a single authoritative artifact or a versioned two-file reconciliation rule.

### D6 — Readiness metric refresh cadence

**Plan requirement (Task 10):** add readiness metrics and reflect readiness edges.

**Actual implementation:** `startKeyringRetryLoop` refreshes `SetReadiness(n.IsCleanState())` once per second (`node.go:500-509`), not on every state transition.

**Why:** the retry loop already runs at 1 second, and `IsCleanState` is cheap; a separate edge-driven publisher would add channels and lifecycle complexity.

**Risk:** Low. Metrics can lag a readiness transition by up to one second. Probe endpoints use `IsCleanState` directly, so Kubernetes readiness is not affected.

**Decision needed:** Accept the 1-second metric lag, or require edge-driven metric publication.

## 4. Residual risks

### R1 — Narrow STAGED restart race

The rotator commits the STAGED keyring first and publishes the STAGED recovery bundle at the start of the next STAGED tick (`keyring/rotator.go:181-193`, `:309-331`). A pod that starts in the window between the commit and the publish reads the older Secret/cache, presents the old key, and rejects the leader’s pending-key client certificate. The leader cannot deliver the STAGED entry over that connection, so the node needs one more restart after the bundle is published. The window is bounded by the rotation check interval (default 30s) and is no longer a permanent wedge, but it is a single-restart availability cost.

Evidence: `keyring/rotator.go:181-193`, `keyring/rotator.go:309-331`, `node_recovery.go:155-235`.

Decision needed: publish the STAGED bundle before committing STAGED, or accept the bounded restart requirement and document it in the runbook.

### R2 — Claimed Secret without a cluster

If the bootstrap claimant crashes after claiming the Secret but before committing the bootstrap, the Secret remains `bootstrap-state=claimed` with no cluster. A fresh ordinal-0 PVC cannot bootstrap because it has no local bootstrap intent. This is the intended fail-closed behavior in §3.8, but it means recovery requires deleting the Secret (or an explicit recovery procedure) rather than automatic re-claim.

Decision needed: document the operational runbook, or add a claim-lease/expiry mechanism. The latter weakens the “no second cluster” invariant and should be designed explicitly.

### R3 — Unbounded echo JSON decode

The follower echo path decodes a JSON payload without an explicit size bound (`node.go:1157-1220`). It is mitigated by a 5-second connection deadline and mTLS-authenticated cluster peers.

Decision needed: add a bounded reader if the threat model includes a compromised cluster peer; otherwise document as accepted.

## 5. Coverage gaps (not design deviations)

### G1 — Task 11 matrix is partial

Covered at integration level:
- fresh parallel convergence;
- ordinary leader restart without membership change;
- live 3→1 scale-down and retained-PVC clean rejoin;
- both storage backends where applicable;
- both PKI modes in the lifecycle tests;
- race-enabled suite.

Not separately exercised end-to-end:
- restart at STAGED, ACTIVE_DUAL, immediately after prune, with blocked and stale snapshots;
- replicas-only 1→3→5 and direct 5→1, then scale back to 3 with retained PVCs;
- scale-down during STAGED/ACTIVE_DUAL;
- Secret conflict/outage at node startup with and without valid local cache;
- `DrainForShutdown` context timeout;
- leadership transfer at every phase and during multi-ordinal shrink;
- online SharedCA↔self-signed migration with fresh dials;
- empty follower/ordinal-0 PVC mid-rotation.

Some of these are unit-covered or covered indirectly, but the plan requires the persistent matrix. The reviewer classifies the first three as P1 release blockers.

### G2 — Acceptance checklist items not explicitly asserted

- `IsCleanState` returning false on a failed keyring install is implemented in logic but not asserted by a dedicated integration test.
- The `raft_ready` metric is not asserted on every readiness edge (see D6).
- Legacy v1.0.0 Secret migration still depends on the documented pre-upgrade synchronization precondition; it is not automatic.

### G3 — Companion repository work

The `dagger-kubernetes` companion E2E and the `v1.1.0` tag (§5.7) are outside this branch. The additive API and migration documentation exist, but the companion plan must pin the release and run the real StatefulSet E2E before rollout.

## 6. Defects found and fixed during review (context)

These are not deviations from the plan; they explain why the final code differs from the first implementation.

| ID | Defect | Fix commit |
|---|---|---|
| X1 | STAGED recovery bundle was published only after the installation gate passed, causing a permanent TLS deadlock for a node restarting mid-STAGED | `bfb4524` |
| X2 | Rotation phase and presentation key were derived from key slice position; a reordered keyring could flip STAGED↔ACTIVE_DUAL | `56ae86c` |
| X3 | Drain stopped membership reconciliation but not keyring rotation transitions | `9d19540` |
| X4 | `n.generation` was not synchronized after a recovery bump, so cache/publish metadata could record a stale generation | `9d19540` |
| X5 | A foreign-cluster keyring cache was ignored rather than deleted | `9d19540` |

The reviewer also wired `SetRotationGateBlockers` into the gate in `9d19540`.

## 7. Behavior and compatibility changes

- **B1 — Self-signed default.** New installations default to `self-signed` per §3.6/§5.5. Existing clusters must explicitly keep `shared-ca` until migrated.
- **B2 — Deterministic bootstrap key ID.** `KeyringFromBootstrapCA` derives the SharedCA key ID from a SHA-256 of the bootstrap certificate (`keyring/keyring.go:394-397`), while generated keys use a random UUID-like ID (`keyring/keyring.go:410-423`). This lets multiple nodes seeded from the same pre-Raft material agree on key identity. Key material and trust are unchanged; the ID format differs from earlier releases.
- **B3 — `DropBootstrapTrust` is a no-op.** Trust now comes only from the selected replicated keyring, so the method is retained for source compatibility (`keyring/manager.go:423-425`).
- **B4 — Legacy Secret support.** A Secret without `keyring.json` is treated as version zero and remains readable; §5.3 migration preconditions still apply.

## 8. Questions for the architect

1. Should D1 be fixed by making legacy leaf writes atomic with key-pair validation, or by making `leaf.pem` the only startup read path?
2. Should D5 define a single versioned leaf/cache artifact, or is per-file atomicity sufficient?
3. Should D2 enforce `Incarnation`, or is exact digest equality the intended contract?
4. Should D3 remain fail-closed on restore, or gain a bounded pre-Raft retry?
5. Which Task 11 P1 cases block merge, and which block the `v1.1.0` tag?
6. Should the harness move to `testutil`, or remain integration-local?
7. Is a 1-second `raft_ready` metric lag acceptable (D6)?
8. Should R1 publish the STAGED bundle before committing STAGED, or is a documented one-restart race acceptable?
9. Is the deterministic bootstrap key ID (B2) an acceptable compatibility change?
10. Who owns the companion `dagger-kubernetes` E2E and the release tag?

## 9. Verification snapshot (historical, 2026-12-03)

These results are retained for the original `9d19540` slice. The current gate
result is in §11.

Run from `/projects/go-raft` on `fix/raft-statefulset-lifecycle` at `9d19540`:

| Command | Result |
|---|---|
| `gofmt -s -l .` | pass (no output) |
| `goimports -l -local github.com/disaster37/go-raft .` | pass (no output) |
| `go build ./...` | pass |
| `go vet ./...` | pass |
| `go test -race -count=1 -covermode=atomic ./...` | pass, all packages |
| `golangci-lint run` | pass, 0 issues |
| `dagger call -m ./dagger --src . ci export --path out` | not runnable locally: `no engine capacity`; CI should run it |

## 10. Final dispositions after Task 5

This section is appended after the lifecycle-completion work on
`fix/raft-statefulset-lifecycle-completion` (Tasks 0–5). The rationale history
above is intentionally retained. An item is marked resolved only when the named
test exists and passes in this slice; the full gate output is recorded in the
Task 5 hand-off.

| ID | Final status | Disposition | Covering tests |
|---|---|---|---|
| D1 | **Resolved** | `leaf.pem` is the only production SharedCA presentation-leaf path. It is a derived cache, revalidated against the selected keyring on every startup; legacy `node.crt`/`node.key` are migration-only input and are removed after conversion. Any torn/stale/corrupt/mismatched leaf is reissued automatically. | `TestLoadOrIssueLeafRepairsTornLegacyPair`, `TestLoadOrIssueLeafRepairsCorruptAndStaleCache`, `TestLoadOrIssueLeafPreservesManualLegacyFiles`, `TestIssueOrReuseNodeCertRejectsTornPair`, `TestManagerRevalidatesSharedCALeafAgainstSelectedKey`, `TestManagerPersistsLeafAndCache`, `TestManagerStagedPresentationUsesPendingKey`, `TestManagerCacheFailureLeavesProviderUnchanged`, `TestNodeStartRepairsTornLegacyPairBeforeBootstrap`, `TestNodeRestartRevalidatesSharedCALeaf` |
| D2 | **Accepted (final)** | Exact `(Term, AppliedIndex, Digest)` matching with no install error remains the gate. `Incarnation` is diagnostic only and is not an installation proof. This is the §1 decision. | `TestTask4ExactGateCases`, `TestKeyringInstalledSingleServerGate`, `TestPhasedRotatorPublishesExactCommittedStagedBeforeGate`, `TestPhasedRotatorPublishesStagedBundleBeforeGatePass` |
| D3 | **Accepted (final)** | FSM snapshot restore fails closed on a keyring installation error; the pod/process restart is the retry boundary. This is the §1 decision. | `TestEnvelopeFSMRestoreCallbackFailureKeepsPreviousState`, `TestRestoreErrors`, `TestTask4RestartEveryOrdinalInEveryPhase` |
| D4 | **Accepted (final)** | The persistent lifecycle harness remains in `test/integration`; `testutil` is unchanged. This is the §1 decision. | `TestRestartedNodeBetweenStagedCommitAndPublicationConverges`, `TestTask4FreshClaimsAndMembershipStability`, and the rest of `test/integration/task4_*_test.go` |
| D5 | **Resolved** | Per-file atomicity is sufficient per §1. `leaf.pem` is derived and never authoritative; startup selects the newest valid keyring from cache/Secret and rebuilds the leaf from it, so either crash-between-writes orientation self-repairs. No two-file transaction was invented. | `TestManagerPersistsLeafAndCache`, `TestManagerRevalidatesSharedCALeafAgainstSelectedKey`, `TestNodeRestartRevalidatesSharedCALeaf`, `TestManagerStagedPresentationUsesPendingKey` |
| D6 | **Resolved** | Readiness is published false on drain start, close, and keyring install failure through a wakeable reconciliation loop, and terminal drain metrics cover every outcome. | `TestDrainIsTerminalAndPublishesReadinessAndMetrics`, `TestDrainErrorAndTimeoutMetricsIncludeEmptyMode`, `TestKeyringInstallFailurePublishesReadinessFalse`, `TestExtendedMetricsValuesAndLabels` |
| R1 | **Resolved** | STAGED is re-read from the exact committed index and published before the gate; settled publication is reconciled on later ticks, bounded, and re-published after leadership changes. A restart between commit and publication converges without a second restart. | `TestPhasedRotatorPublishesStagedBundleBeforeGatePass`, `TestPhasedRotatorPublishesExactCommittedStagedBeforeGate`, `TestPhasedRotatorStagedPublicationFailureRetriesCommittedState`, `TestPhasedRotatorSettledPublicationRetriesAndBlocksRotation`, `TestPhasedRotatorPublicationContextIsBounded`, `TestPhasedRotatorNewLeaderRepublishesSettled`, `TestRestartedNodeBetweenStagedCommitAndPublicationConverges` |
| R2 | **Accepted (final)** | The bootstrap claim remains fail-closed with no claim expiry. Manual recovery is documented only for claimant crash plus loss of the ordinal-0 PVC/intent; Secret deletion alone is not authorization and there is no automatic cluster replacement. | `TestNodeBootstrapClaimAndReplacementPVC`, `TestClaimBootstrapIsExclusive`, `TestTask4SecretOutageFreshNodeNeverClaims`, documented in `docs/migration-recovery.md` |
| R3 | **Resolved** | Follower echo input is bounded to 64 KiB plus one byte; oversize and trailing payloads are rejected without recording follower state. | `TestInternalHandleEchoRejectsOversizedAndTrailingPayloads`, `TestInternalHandleEchoSuccess` |
| B1 | **Accepted** | New installs default to `self-signed`; existing installs explicitly keep `shared-ca`, including the adapter's empty-`PKIMode` compatibility path. | `TestDefaultConfig`, `TestDaggerKubernetesAdapterDefaults`, `TestGohookbridgeAdapterDefaults`, `TestDaggerKubernetesAdapterPKIMode` |
| B2 | **Accepted** | Deterministic bootstrap key IDs are opaque identifiers derived from the bootstrap CA; rotated keys stay random. Documentation now states this explicitly. | `TestKeyringFromBootstrapCA`, `TestKeyringFromBootstrapCAWithSealer`, `TestKeyringFromBootstrapCAEmptyKey` |
| B3 | **Accepted** | `DropBootstrapTrust` remains a compatibility no-op because trust comes only from the selected replicated keyring. | `TestDropBootstrapTrustNoCurrent`, `TestManagerDropBootstrapTrustApplyError` |
| B4 | **Accepted** | Legacy Secrets without `keyring.json` remain readable under the documented synchronization preconditions; migration is not automatic. | `TestLegacySynchronizedSecretStartup`, `TestSecretBootstrapOrdinal0ReusesExisting` |
| G1 | **Covered** | The Task 11 matrix is now covered in `test/integration` for both PKI modes and both storage backends where applicable. See the matrix below. | `test/integration/task4_*_test.go` |
| G2 | **Covered** | Failed-install readiness, readiness metrics, and legacy synchronized-Secret startup are now asserted. The v1.0 migration precondition remains documented and is not automatic. | `TestTask4InstallFailureBlocksGatesAndRecovers`, `TestKeyringInstallFailurePublishesReadinessFalse`, `TestDrainIsTerminalAndPublishesReadinessAndMetrics`, `TestLegacySynchronizedSecretStartup` |
| G3 | **External blocker** | Companion `dagger-kubernetes` wiring/E2E and release tagging are outside this repository. The canonical Dagger CI for this repository now passes with the pinned local engine (§11); only the companion E2E remains external. | n/a |

### G1 matrix now covered

| Task 11 case | Test |
|---|---|
| 1. Fresh parallel 1/3-node claims and membership stability | `TestTask4FreshClaimsAndMembershipStability` |
| 2. Restart every ordinal in every phase and stale-snapshot restore | `TestTask4RestartEveryOrdinalInEveryPhase`, `TestTask4StaleSnapshotRestoreThenLogReplay` |
| 3. 1→3→5, direct 5→1, retained PVCs | `TestTask4ScaleMatrixAndRetainedPVCs` |
| 4. Scale-down during STAGED/ACTIVE_DUAL; stop/heal; non-voters and gate invalidation | `TestTask4ScaleDownDuringRotation`, `TestTask4StopHealAcrossRotationGates`, `TestTask4NonVoterAndMemberAdditionGate` |
| 5. Empty follower and ordinal-0 PVC replacement during rotation | `TestTask4ReplaceEmptyPVCsDuringRotation` |
| 6. Secret NotFound/API outage, cache/Secret selection, publication recovery | `TestTask4SecretUnavailableStartupSelection`, `TestTask4SecretOutageFreshNodeNeverClaims`, `TestTask4CacheSecretSelectionAndPublicationRecovery` |
| 7. Install/cache failure readiness and recovery | `TestTask4InstallFailureBlocksGatesAndRecovers`, `TestKeyringInstallFailurePublishesReadinessFalse` |
| 8. Drain timeout, restart, leader self-removal, transfer across phases/shrink | `TestTask4DrainTimeoutLeavesConfigurationAndState`, `TestTask4DrainOrdinaryRestart`, `TestTask4DrainingLeaderTransfersToDesiredSurvivor`, `TestTask4FollowerElectedMidDrainDoesNotSelfRemove`, `TestTask4LeadershipTransferAcrossPhases`, `TestTask4LeadershipTransferDuringShrink` |
| 9. Online SharedCA↔self-signed migration | `TestTask4OnlinePKIMigration` |
| 10. DNS delay/refusal and desired-read failure with pending shrink | `TestTask4DeterministicDNSDelayAndRefusalRecovery`, `TestTask4DesiredReadFailureDuringPendingShrink` |
| 11. Concurrent membership/rotation/writes/restart/snapshot/restore | `TestTask4ConcurrentLifecycleConverges` |
| Focused exact-gate and snapshot non-rollback | `TestTask4ExactGateCases`, `TestPhasedRotatorSnapshotFailureDoesNotRollback` |
| Extended metric values/labels and legacy Secret | `TestExtendedMetricsValuesAndLabels`, `TestLegacySynchronizedSecretStartup` |

### Remaining blockers

- Companion `dagger-kubernetes` Tasks 6–7 are out of scope for this repository.
- Canonical Dagger CI is **green** as of §11: `ci --static=true` exits 0 with the
  pinned local engine. Earlier `no engine capacity` and cloud-502 reports were
  infrastructure failures, not gate results, and no longer apply.
- The coverage gate passes at **91.1%** (threshold 90%; `config` 98.8%,
  `discovery` 97.0%, `keyring` 96.3%). The old ≈83% measurement describes only
  the historical `9d19540` slice and must not be used for the current branch.
- No tag, publication, version bump to `v1.1.0`, or release approval is part of
  this slice. Validation precedes those actions.

## Appendix: issue-#4 correction (steps 1–2)

**Date:** 2026-12-08
**Branch:** `fix/issue-4-scale-down-survivor-removal`
**Issue:** https://github.com/disaster37/go-raft/issues/4

The lifecycle text above describes the v1.0.1 behavior, including self-removal
by an undesired leader. The steps-1–2 implementation replaces it:

- `DrainForShutdown` never calls `RemoveServer`, `RemoveServerAt`, or
  `LeaveCluster`. An undesired node waits for committed absence; a leader at
  entry or elected mid-drain transfers to a healthy desired voter. Only after
  committed absence is a tombstone written with the exact configuration index.
- `IsRemoved`, drain, reconciliation, and reaping use
  `CommittedConfiguration`, which scans retained logs at or below the commit
  index. Compaction returns `available=false`; callers fail closed.
- `DesiredPeers` no longer disables autopilot cleanup. Managed reaping requires a
  non-desired, committed, highest-ordinal candidate with no contact for strictly
  longer than `desired_peer_reap_after` (zero derives `2 * grace`).

Two deliberate corrections were required by the real HashiCorp behavior and are
recorded in ADR-006:

1. A leader whose only configuration entry was compacted re-appends an identical
   self membership checkpoint; otherwise the committed view could never become
   available again and reconciliation would deadlock.
2. After a committed removal, the leader sends a final no-entry AppendEntries
   commit notification to the live target. HashiCorp stops replicating to a
   removed server when the removal entry is appended, so nothing else can ever
   advance that server's commit index; without this the departing process
   cannot prove committed absence from its own log. The notification retries
   until the target's log covers the removal entry (the final replication can
   still be in flight) and is bounded to one second.

Readiness may use the latest configuration only to observe positive local
membership after a snapshot restore; absence is never inferred from it.

Covering tests: `TestTask4DrainingLeaderTransfersToDesiredSurvivor`,
`TestTask4FollowerElectedMidDrainDoesNotSelfRemove`,
`TestStatefulSetReplicasOnlyScaleDownAndRetainedPVCRejoin`,
`TestScanCommittedConfigurationSelectsNewestAtOrBelowCommit`,
`TestCommittedConfigurationCompactedUnavailable`,
`TestCommittedConfigurationScanLimit`,
`TestCommittedConfigurationRetriesReadError`,
`TestCommittedConfigurationCachesPerCommitAndReturnsClone`,
`TestIsRemovedUnavailableIsFalse`,
`TestSelectDesiredReapCandidateNeverChoosesDesiredNode`,
`TestSelectDesiredReapCandidateThresholdBoundary`,
`TestSelectDesiredReapCandidateHighestCommittedOrdinalOnly`,
`TestReapDesiredDeadServersSkipsWithoutMutation`,
`TestAutopilotDeadServerHandlerReleasesMutexAndDoesNotRemove`.

## 11. Status refresh — 2026-12-09 (PR #5)

**Branch:** `fix/issue-4-scale-down-survivor-removal`
**Head at refresh:** `c37c734` (this docs commit follows it)
**Commands:** `dagger call -m ./dagger --src . format-check` and
`dagger call -m ./dagger --src . ci --static=true export --path out`, using the
pinned Dagger v0.21.8 CLI against a local Docker engine and the committed module
sources (no local-path, worktree or dependency overrides).

**Result:** `ci --static=true` exits 0. Format-check, lint, vulncheck, gosec,
race-enabled tests with the six fuzz targets, build and docs all pass.
**Coverage: 91.1% ≥ 90.0%.** Per-package thresholds: `config` 98.8%,
`discovery` 97.0%, `keyring` 96.3%. The gap was closed with tests (commit
`c37c734`), not by lowering or widening the gate; no `nolint` or
coverage-ignore markers were added.

### Genuine deviations and gaps still open

- **No real-cluster validation.** The Task 11 matrix runs in-process in
  `test/integration`; k8s/kind/envtest was not run because no cluster exists in
  this environment. Companion `dagger-kubernetes` E2E remains external (G3).
- **Defensive branch not exercised.** `node_membership.go:122`
  (`RemoveServerAt` reporting a missing removal index when a successfully
  applied config-change future returns index 0) cannot be triggered without
  faking `*hraft.Raft`. It is a defensive guard, not dead code, and remains
  uncovered.
- **Pre-existing `-race` flake.** `TestInternalTransferLeadershipError` checks
  `IsLeader()` and then calls `TransferLeadership` in a two-voter cluster after
  closing the only other voter; the leader can step down in that window and
  `ErrNotLeader` is mapped to a nil success. It reproduces on base `fbe979d`
  (6/30 failures under CPU load, same `expected transfer error` assertion), and
  the test/helper code is unchanged by this branch. A clean full `-race` run
  passes.
