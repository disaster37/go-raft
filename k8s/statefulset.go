package k8s

import (
	"context"
	"fmt"

	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/client-go/kubernetes"
)

// StatefulSetReplicaReader reads the desired replica count from a
// StatefulSet.
type StatefulSetReplicaReader struct {
	client    kubernetes.Interface
	namespace string
	name      string
}

// NewStatefulSetReplicaReader returns a replica reader.
func NewStatefulSetReplicaReader(client kubernetes.Interface, namespace, statefulSetName string) *StatefulSetReplicaReader {
	return &StatefulSetReplicaReader{client: client, namespace: namespace, name: statefulSetName}
}

// DesiredReplicas returns the desired replica count, distinguishing API and
// missing-field errors. A read failure must never be interpreted as zero.
func (r *StatefulSetReplicaReader) DesiredReplicas(ctx context.Context) (int32, error) {
	replicas, _, err := r.DesiredState(ctx)
	return replicas, err
}

// DesiredState returns the desired replica count and the StatefulSet
// metadata generation from the same successful read.
func (r *StatefulSetReplicaReader) DesiredState(ctx context.Context) (int32, int64, error) {
	if r == nil || r.client == nil {
		return 0, 0, fmt.Errorf("statefulset reader unavailable")
	}
	sts, err := r.client.AppsV1().StatefulSets(r.namespace).Get(ctx, r.name, metav1.GetOptions{})
	if err != nil {
		return 0, 0, fmt.Errorf("read statefulset %s/%s: %w", r.namespace, r.name, err)
	}
	if sts.Spec.Replicas == nil {
		return 0, 0, fmt.Errorf("statefulset %s/%s has no spec.replicas", r.namespace, r.name)
	}
	if *sts.Spec.Replicas < 0 {
		return 0, 0, fmt.Errorf("statefulset %s/%s has negative replicas", r.namespace, r.name)
	}
	return *sts.Spec.Replicas, sts.Generation, nil
}

// Replicas returns the desired replica count. The second result is false when
// the StatefulSet cannot be read. It is retained for source compatibility.
func (r *StatefulSetReplicaReader) Replicas(ctx context.Context) (int32, bool) {
	replicas, err := r.DesiredReplicas(ctx)
	if err != nil {
		return 0, false
	}
	return replicas, true
}
