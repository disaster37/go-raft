# Kubernetes deployment

## StatefulSet

```yaml
apiVersion: apps/v1
kind: StatefulSet
metadata:
  name: raft
spec:
  serviceName: raft-headless
  replicas: 3
  podManagementPolicy: Parallel
  selector:
    matchLabels: {app: raft}
  template:
    metadata:
      labels: {app: raft}
    spec:
      dnsPolicy: None
      dnsConfig:
        nameservers: ["169.254.20.10"]
        searches: ["raft.svc.cluster.local", "svc.cluster.local", "cluster.local"]
        options:
          - name: ndots
            value: "1"
      containers:
        - name: raft
          image: ghcr.io/disaster37/go-raft:latest
          ports:
            - {name: raft, containerPort: 8081}
            - {name: http, containerPort: 8080}
          env:
            - {name: POD_NAME, valueFrom: {fieldRef: {fieldPath: metadata.name}}}
            - {name: POD_NAMESPACE, valueFrom: {fieldRef: {fieldPath: metadata.namespace}}}
          readinessProbe:
            httpGet: {path: /readyz, port: http}
            periodSeconds: 5
          startupProbe:
            httpGet: {path: /startup, port: http}
            failureThreshold: 60
            periodSeconds: 2
          livenessProbe:
            httpGet: {path: /livez, port: http}
            periodSeconds: 10
          volumeMounts:
            - {name: data, mountPath: /var/lib/raft}
  volumeClaimTemplates:
    - metadata: {name: data}
      spec:
        accessModes: [ReadWriteOnce]
        resources: {requests: {storage: 10Gi}}
```

## Headless Service

```yaml
apiVersion: v1
kind: Service
metadata:
  name: raft-headless
spec:
  clusterIP: None
  publishNotReadyAddresses: true
  selector: {app: raft}
  ports:
    - {name: raft, port: 8081, targetPort: raft}
```

`publishNotReadyAddresses: true` lets peers resolve each other before
readiness, which is required for bootstrap.

## DNS cache mitigation

Use fully-qualified names (`<pod>.<headless>.<ns>.svc.cluster.local`) and
`ndots: 1` to avoid CoreDNS/NodeLocal DNSCache negative-cache poisoning. The
transport re-resolves DNS on every dial and retries `ECONNREFUSED`.

## RBAC

```yaml
apiVersion: rbac.authorization.k8s.io/v1
kind: Role
metadata: {name: raft}
rules:
  - apiGroups: [""]
    resources: ["secrets"]
    verbs: ["get", "create", "update"]
  - apiGroups: ["apps"]
    resources: ["statefulsets"]
    verbs: ["get"]
```

Bind the Role to the StatefulSet's ServiceAccount. The Secret holds the CA
private key, so restrict access to this ServiceAccount only.

## Probes and termination

- `/startup`: 200 once the node is a voter/leader.
- `/readyz`: 200 when `IsCleanState` is true (settled Leader/Follower, no
  pending FSM work, follower has recent leader contact, keyring installed and
  not diverged/recovery-blocked, not draining).
- `/livez`: always 200 while the process is alive.

Call `Node.DrainForShutdown` from the SIGTERM/preStop path with a budget inside
the real `terminationGracePeriodSeconds`, then `Close`. Drain publishes readiness
false immediately and is terminal until `Close`; a timeout does not resume
membership or rotation and never falls back to self-removal. A desired ordinal
performs only a bounded leadership transfer. An undesired ordinal polls for
committed absence every 100ms, transfers to a healthy desired voter at most once
per second if it is or becomes leader, and returns `ShutdownScaleDown` only
after the survivor commits the removal and the node persists its tombstone with
that exact configuration index. Do not run signal-time `LeaveCluster`: ordinary
`Close` is membership-neutral. Autopilot dead-server cleanup is desired-aware:
with `DesiredPeers`, a server is reaped only after `desired_peer_reap_after`
(zero derives `2 * terminationGracePeriod`) and only when it is not desired,
is present in the committed configuration, and retained quorum is safe. The
chart in `dagger-kubernetes` owns the actual preStop wiring; this library only
exposes the bounded drain API.
