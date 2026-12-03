package integration

import "testing"

// The regressions below belong to plan Tasks 2 and 3. They are recorded here so
// the Task 0 harness proves the intended failure modes, but the production fix
// is deliberately out of scope for the Task 0/1 change. Remove the skip only
// together with the Task 2/3 production work.

// Task 2/R1: a restart between the Raft STAGED commit and publication must
// converge after the bundle is published without a second restart or FSM
// regression.
func TestRegressionStagedCommitPublishRestartSelfHeals(t *testing.T) {
	t.Skip("TODO(plan Task 2, R1): needs STAGED post-commit publication and restart recovery")
}

// Task 2/R1: a settled publication failure must retry across leader changes
// and equal-digest publication must remain a store no-op.
func TestRegressionSettledPublishRetriesAfterOutage(t *testing.T) {
	t.Skip("TODO(plan Task 2, R1): needs settled publication reconciliation and bounded retry")
}

// Task 2: runtime refresh must reject cluster/generation mismatches, skip
// while draining, and self-heal a stalled node from a newer Secret.
func TestRegressionRefreshSelfHealsStalledFollower(t *testing.T) {
	t.Skip("TODO(plan Task 2): needs the runtime recovery refresh loop")
}

// Task 3: drain-requested state is terminal until Close; readiness stays false
// and no membership or rotation transition runs after the timeout.
func TestRegressionDrainRemainsTerminalUntilClose(t *testing.T) {
	t.Skip("TODO(plan Task 3): needs irreversible drain and edge-driven readiness")
}

// Task 3/R3: the echo handler must accept at most 64 KiB and reject trailing or
// oversized payloads without recording follower state.
func TestRegressionEchoRejectsOversizedPayload(t *testing.T) {
	t.Skip("TODO(plan Task 3, R3): needs a 64 KiB limited echo reader")
}
