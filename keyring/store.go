package keyring

import (
	"context"

	"github.com/disaster37/go-raft/pki"
)

// Store publishes and loads the durable recovery bundle. Implementations must
// reject non-regressing older writes and must never mint a replacement cluster
// identity when the backing Secret is missing.
type Store interface {
	LoadKeyring(ctx context.Context) (*TLSKeyring, pki.ClusterIdentity, error)
	PublishKeyring(ctx context.Context, kr *TLSKeyring, identity pki.ClusterIdentity) error
}

// RotationPublisher optionally publishes recovery bundles around rotation
// transitions. The root package wires it through type assertions so it never
// imports Kubernetes types.
type RotationPublisher interface {
	BeforeActivate(ctx context.Context, staged *TLSKeyring) error
	AfterPrune(ctx context.Context, settled *TLSKeyring) error
}
