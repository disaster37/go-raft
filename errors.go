package raft

import (
	"errors"

	"github.com/disaster37/go-raft/fsm"
)

var (
	// ErrNotLeader is returned when a write is attempted on a follower.
	ErrNotLeader = errors.New("raft: node is not the leader")
	// ErrRaftTimeout is returned when an apply or membership operation times out.
	ErrRaftTimeout = errors.New("raft: apply timed out")
	// ErrNodeRemoved is returned when the local node has been removed from the
	// cluster configuration.
	ErrNodeRemoved = errors.New("raft: node has been removed from cluster")
	// ErrAlreadyClosed is returned when an operation is attempted on a closed node.
	ErrAlreadyClosed = errors.New("raft: node is already closed")
	// ErrInvalidConfig is returned when the supplied configuration is invalid.
	ErrInvalidConfig = errors.New("raft: invalid configuration")
	// ErrBootstrapTimeout is returned when pre-Raft bootstrap material does not
	// appear within the configured timeout.
	ErrBootstrapTimeout = errors.New("raft: bootstrap material poll timed out")
	// ErrConflict is returned when a create-only KV mutation targets an
	// existing key.
	ErrConflict = fsm.ErrConflict
	// ErrNotFound is returned when a requested key does not exist.
	ErrNotFound = fsm.ErrNotFound
	// ErrRecoveryUnauthorized is returned when recovery is requested but the
	// authoritative replica count is unavailable or not 1.
	ErrRecoveryUnauthorized = errors.New("raft: recovery is not authorized")
	// ErrCommittedConfigurationUnavailable is returned when the committed
	// membership cannot be proven from retained logs.
	ErrCommittedConfigurationUnavailable = errors.New("raft: committed configuration is unavailable")
	// ErrNotDesiredLeader is returned when the leader is absent from the fresh
	// desired peer set.
	ErrNotDesiredLeader = errors.New("raft: leader is not in the desired peer set")
	// ErrSelfRemovalForbidden is returned when a node attempts to remove itself.
	ErrSelfRemovalForbidden = errors.New("raft: a node must not remove itself")
	// ErrDesiredServerRemoval is returned when a removal targets a desired peer.
	ErrDesiredServerRemoval = errors.New("raft: refusing to remove a desired server")
	// ErrRemovalTargetNotCaughtUp is returned when the leader cannot prove that
	// a removed live target has received the committed removal. The removal
	// itself may still be committed; the target must be treated as a dead-node
	// case instead of waiting for the drain deadline.
	ErrRemovalTargetNotCaughtUp = errors.New("raft: removal target could not be caught up to the committed removal")
)
