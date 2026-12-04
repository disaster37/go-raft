package keyring

import (
	"context"
	"fmt"
	"net"
	"sync"
	"time"

	"github.com/disaster37/go-raft/config"
	"github.com/disaster37/go-raft/observ"
	"github.com/disaster37/go-raft/storage"
)

// KeyringApplier abstracts Raft leadership and FSM keyring persistence for
// PhasedRotator.
type KeyringApplier interface {
	IsLeader() bool
	AppliedIndex() uint64
	MinFollowerAppliedIndex() uint64
	ReadKeyring() (*TLSKeyring, error)
	ApplyKeyring(ctx context.Context, kr *TLSKeyring) (uint64, error)
}

// TransitionGate reports whether every configured server has durably installed
// the exact keyring state identified by (Term, AppliedIndex, Digest). It must
// fail closed for untracked servers.
type TransitionGate interface {
	KeyringInstalled(ctx context.Context, kr *TLSKeyring, digest string) (bool, error)
}

// RotatorConfig configures a PhasedRotator.
type RotatorConfig struct {
	PKIMode        config.PKIMode
	CommonName     string
	Organization   string
	DNSNames       []string
	IPAddrs        []net.IP
	Validity       time.Duration
	RotationPeriod time.Duration
	CheckInterval  time.Duration
	Sealer         storage.Sealer
	Manager        *Manager
	Applier        KeyringApplier
	Logger         observ.Logger
	Metrics        observ.MetricsCollector
	NowFunc        func() time.Time
	// Seed optionally supplies the initial keyring (for example from a
	// versioned recovery source). It is the only initial-seed authority.
	Seed func(ctx context.Context) (*TLSKeyring, error)
	// Gate validates that every configured server installed the required
	// transition. When nil, legacy MinFollowerAppliedIndex semantics apply.
	Gate TransitionGate
	// TransitionMu is shared with membership reconciliation so a membership
	// change cannot slip between a successful gate and its transition.
	TransitionMu *sync.Mutex
	// BeforeActivate publishes the staged recovery bundle as soon as the
	// STAGED state is observed and before ACTIVE_DUAL is committed. Plan §3.2
	// orders publication before the installation acknowledgements: a node
	// that restarts while the gate is blocked must be able to load the
	// dual-trust STAGED state, otherwise its old-only transport view rejects
	// the leader's pending-key client certificate and it can never receive
	// the STAGED entry, so the gate could never pass.
	BeforeActivate func(ctx context.Context, staged *TLSKeyring) error
	// AfterPrune publishes the final recovery bundle after the old key is
	// pruned.
	AfterPrune func(ctx context.Context, settled *TLSKeyring) error
	// SnapshotNow forces a Raft snapshot. Failures are logged and metricized
	// but never roll back a committed state.
	SnapshotNow func() error
	// IsDraining stops all rotation transitions once shutdown drain begins.
	IsDraining func() bool
}

// PhasedRotator runs the three-phase key/CA rotation loop on the leader.
type PhasedRotator struct {
	cfg RotatorConfig

	publishMu           sync.Mutex
	stagedPublishedTerm uint64
	stagedPublishedIdx  uint64
	stagedPublishedDig  string
	settledPublishedDig string
	leaderObserved      bool
}

// NewPhasedRotator returns a phased rotator.
func NewPhasedRotator(cfg RotatorConfig) *PhasedRotator {
	if cfg.Logger == nil {
		cfg.Logger = observ.NewNoopLogger()
	}
	if cfg.Metrics == nil {
		cfg.Metrics = observ.NewNoopMetrics()
	}
	if cfg.NowFunc == nil {
		cfg.NowFunc = time.Now
	}
	if cfg.RotationPeriod <= 0 {
		cfg.RotationPeriod = 24 * time.Hour
	}
	if cfg.CheckInterval <= 0 {
		cfg.CheckInterval = 30 * time.Second
	}
	if cfg.Validity <= 0 {
		cfg.Validity = 365 * 24 * time.Hour
	}
	return &PhasedRotator{cfg: cfg}
}

// Start runs the rotation loop until ctx is cancelled.
func (r *PhasedRotator) Start(ctx context.Context) {
	ticker := time.NewTicker(r.cfg.CheckInterval)
	defer ticker.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-ticker.C:
			if r.cfg.Applier == nil || r.draining() {
				continue
			}
			if !r.cfg.Applier.IsLeader() {
				r.observeLeadership(false)
				continue
			}
			if _, err := r.RotateOnce(ctx); err != nil {
				r.cfg.Logger.Warn("keyring rotation failed", map[string]any{"error": err.Error()})
				r.cfg.Metrics.IncKeyringRotations("error")
			}
			if _, err := r.CheckCommitted(ctx); err != nil {
				r.cfg.Logger.Warn("keyring activation failed", map[string]any{"error": err.Error()})
				r.cfg.Metrics.IncKeyringRotations("error")
			}
		}
	}
}

// RotateOnce advances the state machine by at most one transition. The phase
// is derived solely from replicated keyring state.
func (r *PhasedRotator) RotateOnce(ctx context.Context) (time.Time, error) {
	if r.draining() {
		return time.Time{}, nil
	}
	if r.cfg.Applier == nil || !r.cfg.Applier.IsLeader() {
		r.observeLeadership(false)
		return time.Time{}, nil
	}
	r.observeLeadership(true)
	r.lock()
	defer r.unlock()

	now := r.cfg.NowFunc()
	kr, err := r.cfg.Applier.ReadKeyring()
	if err != nil {
		return time.Time{}, fmt.Errorf("read keyring: %w", err)
	}
	if kr == nil {
		if err := r.seed(ctx, now); err != nil {
			return time.Time{}, err
		}
		return now, nil
	}
	if len(kr.Keys) == 0 || len(kr.Keys) > 2 {
		return time.Time{}, fmt.Errorf("keyring has %d keys, expected 1 or 2", len(kr.Keys))
	}
	phase := kr.Phase()
	switch phase {
	case PhaseStable:
		active := kr.GetActive()
		if active == nil {
			return time.Time{}, fmt.Errorf("keyring has no active key")
		}
		if len(kr.Keys) != 1 {
			return time.Time{}, fmt.Errorf("stable keyring has %d keys, expected 1", len(kr.Keys))
		}
		// Reconcile the settled bundle before starting any new rotation. A
		// failed settled publication must not roll back Raft, and it blocks
		// the next rotation until the committed STABLE state is published.
		if err := r.publishSettled(ctx, kr); err != nil {
			return time.Time{}, err
		}
		if now.Sub(active.CreatedTime) < r.cfg.RotationPeriod {
			return time.Time{}, nil
		}
		key, err := GenerateTLSKeyWithGoca(r.cfg.PKIMode, r.cfg.CommonName, r.cfg.Organization, r.cfg.DNSNames, r.cfg.IPAddrs, r.cfg.Validity, r.cfg.Sealer, now)
		if err != nil {
			return time.Time{}, err
		}
		next := &TLSKeyring{
			Keys:        []*TLSKey{kr.Keys[0].CloneKey(), key},
			ActiveKeyID: kr.Keys[0].ID,
			Term:        kr.Term + 1,
		}
		index, err := r.cfg.Applier.ApplyKeyring(ctx, next)
		if err != nil {
			return time.Time{}, fmt.Errorf("stage new key: %w", err)
		}
		committed, err := r.committedKeyring(next.Term, index)
		if err != nil {
			return time.Time{}, fmt.Errorf("verify committed staged keyring: %w", err)
		}
		digest, err := committed.CanonicalDigest(r.clusterID())
		if err != nil {
			return time.Time{}, err
		}
		// Publish the exact committed STAGED state before returning. If the
		// publication fails, the committed STAGED state is retained and the
		// STAGED branch retries from the same exact index on the next tick.
		if err := r.publishStaged(ctx, committed, digest); err != nil {
			return time.Time{}, err
		}
		r.cfg.Metrics.IncKeyringRotations("staged")
		return now, nil

	case PhaseStaged:
		digest, err := kr.CanonicalDigest(r.clusterID())
		if err != nil {
			return time.Time{}, err
		}
		// Publish the staged recovery bundle before waiting for installation
		// acknowledgements. A node restarting while the gate is blocked loads
		// the dual-trust STAGED state from the published bundle and can then
		// receive the STAGED entry; without publication its old-only view
		// rejects the leader and the gate can never pass.
		if err := r.publishStaged(ctx, kr, digest); err != nil {
			return time.Time{}, err
		}
		ready, err := r.installed(ctx, kr, digest)
		if err != nil {
			return time.Time{}, err
		}
		if !ready {
			return time.Time{}, nil
		}
		pending := kr.PendingKey()
		if pending == nil {
			return time.Time{}, fmt.Errorf("staged keyring has no pending key")
		}
		next := kr.Clone()
		next.ActiveKeyID = pending.ID
		next.Term = kr.Term + 1
		if _, err := r.cfg.Applier.ApplyKeyring(ctx, next); err != nil {
			return time.Time{}, fmt.Errorf("activate new key: %w", err)
		}
		r.cfg.Metrics.IncKeyringRotations("active-dual")
		r.snapshot()
		return now, nil

	case PhaseActiveDual:
		digest, err := kr.CanonicalDigest(r.clusterID())
		if err != nil {
			return time.Time{}, err
		}
		ready, err := r.installed(ctx, kr, digest)
		if err != nil {
			return time.Time{}, err
		}
		if !ready {
			return time.Time{}, nil
		}
		active := kr.GetActive()
		if active == nil {
			return time.Time{}, fmt.Errorf("active-dual keyring has no active key")
		}
		next := &TLSKeyring{
			Keys:        []*TLSKey{active.CloneKey()},
			ActiveKeyID: active.ID,
			Term:        kr.Term + 1,
		}
		index, err := r.cfg.Applier.ApplyKeyring(ctx, next)
		if err != nil {
			return time.Time{}, fmt.Errorf("prune old key: %w", err)
		}
		r.cfg.Metrics.IncKeyringRotations("pruned")
		committed, err := r.committedKeyring(next.Term, index)
		if err != nil {
			return time.Time{}, fmt.Errorf("verify committed settled keyring: %w", err)
		}
		// A settled publication failure does not roll back the committed
		// prune. It blocks another rotation until a later tick reconciles the
		// committed STABLE bundle.
		if err := r.publishSettled(ctx, committed); err != nil {
			return time.Time{}, err
		}
		r.snapshot()
		return now, nil
	default:
		return time.Time{}, fmt.Errorf("unsupported rotation phase %q", phase)
	}
}

// CheckCommitted advances one commit gate. It returns true when the keyring
// transitioned.
func (r *PhasedRotator) CheckCommitted(ctx context.Context) (bool, error) {
	if r.draining() {
		return false, nil
	}
	if r.cfg.Applier == nil || !r.cfg.Applier.IsLeader() {
		r.observeLeadership(false)
		return false, nil
	}
	before, err := r.cfg.Applier.ReadKeyring()
	if err != nil {
		return false, fmt.Errorf("read keyring: %w", err)
	}
	if before == nil || len(before.Keys) != 2 {
		return false, nil
	}
	if _, err := r.RotateOnce(ctx); err != nil {
		return false, err
	}
	after, err := r.cfg.Applier.ReadKeyring()
	if err != nil {
		return false, fmt.Errorf("read keyring: %w", err)
	}
	return after != nil && after.CompareVersion(before) > 0, nil
}

func (r *PhasedRotator) seed(ctx context.Context, now time.Time) error {
	var kr *TLSKeyring
	if r.cfg.Seed != nil {
		seeded, err := r.cfg.Seed(ctx)
		if err != nil {
			return fmt.Errorf("seed keyring: %w", err)
		}
		if seeded == nil {
			return nil
		}
		kr = seeded
	} else {
		key, err := GenerateTLSKeyWithGoca(r.cfg.PKIMode, r.cfg.CommonName, r.cfg.Organization, r.cfg.DNSNames, r.cfg.IPAddrs, r.cfg.Validity, r.cfg.Sealer, now)
		if err != nil {
			return err
		}
		kr = &TLSKeyring{Keys: []*TLSKey{key}, ActiveKeyID: key.ID, Term: 1}
	}
	if _, err := r.cfg.Applier.ApplyKeyring(ctx, kr); err != nil {
		return fmt.Errorf("apply initial keyring: %w", err)
	}
	r.cfg.Metrics.IncKeyringRotations("initialized")
	return nil
}

func (r *PhasedRotator) installed(ctx context.Context, kr *TLSKeyring, digest string) (bool, error) {
	if r.cfg.Gate != nil {
		return r.cfg.Gate.KeyringInstalled(ctx, kr, digest)
	}
	// Legacy compatibility for external fake appliers that do not implement
	// the installed-state gate.
	return r.cfg.Applier.MinFollowerAppliedIndex() >= kr.AppliedIndex, nil
}

// publishStaged publishes the STAGED recovery bundle exactly once per staged
// (Term, AppliedIndex, Digest). Repeated ticks while the gate waits on
// laggards must not hammer the backing store.
func (r *PhasedRotator) publishStaged(ctx context.Context, kr *TLSKeyring, digest string) error {
	if r.cfg.BeforeActivate == nil {
		return nil
	}
	r.publishMu.Lock()
	alreadyPublished := r.stagedPublishedTerm == kr.Term &&
		r.stagedPublishedIdx == kr.AppliedIndex &&
		r.stagedPublishedDig == digest
	r.publishMu.Unlock()
	if alreadyPublished {
		return nil
	}
	publishCtx, cancel := r.publicationContext(ctx)
	defer cancel()
	if err := r.cfg.BeforeActivate(publishCtx, kr.Clone()); err != nil {
		return fmt.Errorf("publish staged recovery bundle: %w", err)
	}
	r.publishMu.Lock()
	r.stagedPublishedTerm = kr.Term
	r.stagedPublishedIdx = kr.AppliedIndex
	r.stagedPublishedDig = digest
	r.publishMu.Unlock()
	return nil
}

// publishSettled publishes the committed STABLE bundle exactly once per
// digest. Repeated ticks and equal-digest store writes are no-ops.
func (r *PhasedRotator) publishSettled(ctx context.Context, kr *TLSKeyring) error {
	if r.cfg.AfterPrune == nil || kr == nil {
		return nil
	}
	digest, err := kr.CanonicalDigest(r.clusterID())
	if err != nil {
		return err
	}
	r.publishMu.Lock()
	alreadyPublished := r.settledPublishedDig == digest
	r.publishMu.Unlock()
	if alreadyPublished {
		return nil
	}
	publishCtx, cancel := r.publicationContext(ctx)
	defer cancel()
	if err := r.cfg.AfterPrune(publishCtx, kr.Clone()); err != nil {
		return fmt.Errorf("publish settled recovery bundle: %w", err)
	}
	r.publishMu.Lock()
	r.settledPublishedDig = digest
	r.publishMu.Unlock()
	return nil
}

// publicationContext bounds a recovery-bundle publication. Rotation holds the
// cluster transition lock, so a slow or conflicting store write must not block
// membership reconciliation or drain indefinitely.
func (r *PhasedRotator) publicationContext(ctx context.Context) (context.Context, context.CancelFunc) {
	timeout := r.cfg.CheckInterval
	if timeout <= 0 {
		timeout = 30 * time.Second
	}
	return context.WithTimeout(ctx, timeout)
}

// committedKeyring re-reads the exact index-normalized committed keyring after
// an apply. A mismatch means the caller must retry from committed state rather
// than publishing a prospective keyring.
func (r *PhasedRotator) committedKeyring(wantTerm, wantIndex uint64) (*TLSKeyring, error) {
	committed, err := r.cfg.Applier.ReadKeyring()
	if err != nil {
		return nil, err
	}
	if committed == nil {
		return nil, fmt.Errorf("committed keyring is missing")
	}
	if committed.Term != wantTerm || committed.AppliedIndex != wantIndex {
		return nil, fmt.Errorf("committed keyring is term=%d index=%d, want term=%d index=%d", committed.Term, committed.AppliedIndex, wantTerm, wantIndex)
	}
	return committed, nil
}

// observeLeadership resets publication tracking when leadership is newly
// acquired so a new leader reconciles the committed bundles even if an earlier
// leader already published an older view.
func (r *PhasedRotator) observeLeadership(leader bool) {
	r.publishMu.Lock()
	defer r.publishMu.Unlock()
	if !leader {
		r.leaderObserved = false
		return
	}
	if r.leaderObserved {
		return
	}
	r.leaderObserved = true
	r.settledPublishedDig = ""
	r.stagedPublishedTerm = 0
	r.stagedPublishedIdx = 0
	r.stagedPublishedDig = ""
}

func (r *PhasedRotator) draining() bool {
	return r.cfg.IsDraining != nil && r.cfg.IsDraining()
}

func (r *PhasedRotator) clusterID() string {
	if r.cfg.Manager == nil {
		return ""
	}
	return r.cfg.Manager.cfg.ClusterID
}

func (r *PhasedRotator) snapshot() {
	if r.cfg.SnapshotNow == nil {
		return
	}
	if err := r.cfg.SnapshotNow(); err != nil {
		r.cfg.Logger.Warn("keyring snapshot failed", map[string]any{"error": err.Error()})
		r.cfg.Metrics.IncKeyringRotations("snapshot-error")
	}
}

func (r *PhasedRotator) lock() {
	if r.cfg.TransitionMu != nil {
		r.cfg.TransitionMu.Lock()
	}
}

func (r *PhasedRotator) unlock() {
	if r.cfg.TransitionMu != nil {
		r.cfg.TransitionMu.Unlock()
	}
}
