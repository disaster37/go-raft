# ADR-002: In-band phased TLS keyring with goca

## Status
Accepted.

## Context
Overwriting a single trusted CA breaks peers that have not rotated yet.
Vault solves this with an in-band keyring that trusts old and new material
during a transition.

## Decision
Replicate a `TLSKeyring` inside the Raft FSM via `fsm.EnvelopeFSM` system
commands. Rotation is a three-phase replicated state machine: `STABLE`,
`STAGED` (dual trust, old active), `ACTIVE_DUAL` (dual trust, new active), then
`STABLE` again after prune. Before activation, every configured server must
report durable installation of the exact `(Term, AppliedIndex, Digest)` with no
install error. `MinFollowerAppliedIndex` is only a diagnostic fallback for
external appliers, not the installation proof. Recovery bundles are published
only after the corresponding Raft commit, with a bounded retry context. Keys are
generated with `github.com/disaster37/goca` in either `shared-ca` or
`self-signed` mode; `goca` caps CA validity at 10 years. The keyring is capped
at two keys.

## Consequences
Zero-downtime CA rotation, crash/leader-change recovery, and offline follower
safety. A crash between commit and publication self-heals from committed state
without a second restart. The envelope framing (`0xFF 'R' 'S' 'Y'`) prevents
collisions with user payloads; snapshots use the `RSN1` frame and remain
backward compatible.
