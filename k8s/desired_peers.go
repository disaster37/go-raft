package k8s

import (
	"context"
	"fmt"

	"k8s.io/client-go/kubernetes"

	"github.com/disaster37/go-raft/discovery"
)

// DesiredPeerResolver derives the live desired peer set from each successful
// StatefulSet read. API failures return an error, never an empty set.
type DesiredPeerResolver struct {
	reader          *StatefulSetReplicaReader
	statefulSetName string
	headlessService string
	namespace       string
	clusterDomain   string
	raftPort        int
}

// NewDesiredPeerResolver returns a StatefulSet-backed desired peer source.
func NewDesiredPeerResolver(client kubernetes.Interface, namespace, statefulSetName, headlessService, clusterDomain string, raftPort int) *DesiredPeerResolver {
	return &DesiredPeerResolver{
		reader:          NewStatefulSetReplicaReader(client, namespace, statefulSetName),
		statefulSetName: statefulSetName,
		headlessService: headlessService,
		namespace:       namespace,
		clusterDomain:   clusterDomain,
		raftPort:        raftPort,
	}
}

// ResolveDesiredPeers implements discovery.DesiredPeerSource.
func (r *DesiredPeerResolver) ResolveDesiredPeers(ctx context.Context) ([]discovery.Peer, int64, error) {
	if r == nil || r.reader == nil {
		return nil, 0, fmt.Errorf("desired peers: resolver unavailable")
	}
	if r.statefulSetName == "" || r.headlessService == "" || r.namespace == "" {
		return nil, 0, fmt.Errorf("desired peers: statefulset name, headless service, and namespace are required")
	}
	replicas, generation, err := r.reader.DesiredState(ctx)
	if err != nil {
		return nil, 0, fmt.Errorf("desired peers: %w", err)
	}
	if replicas < 1 {
		return nil, 0, fmt.Errorf("desired peers: replicas must be >= 1, got %d", replicas)
	}
	peers := make([]discovery.Peer, 0, replicas)
	for i := int32(0); i < replicas; i++ {
		id := fmt.Sprintf("%s-%d", r.statefulSetName, i)
		host := fmt.Sprintf("%s.%s.%s.svc", id, r.headlessService, r.namespace)
		if r.clusterDomain != "" {
			host = fmt.Sprintf("%s.%s", host, r.clusterDomain)
		}
		peers = append(peers, discovery.Peer{
			ID:      id,
			Address: fmt.Sprintf("%s:%d", host, r.raftPort),
		})
	}
	canonical, err := discovery.CanonicalPeers(peers)
	if err != nil {
		return nil, 0, err
	}
	return canonical, generation, nil
}
