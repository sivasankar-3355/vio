# Istio Ambient on local Kind

Module 4.6.1 installs only the Ambient infrastructure. See [workload identity and strict mTLS](STRICT-MTLS.md) for the Module 4.6.2 tests and staged Vio policies. See [waypoint authorization](WAYPOINT-AUTHORIZATION.md) for the Gateway API prerequisite and Module 4.6.3 fixture. The [secure OPA overlay](opa-mesh/README.md) documents the active local decision path added in Module 4.6.4. The target is the existing `kind-security-lab` context backed by the `security-lab` Kind cluster in Docker Desktop. The install uses the official Istio 1.32.2 distroless images. Istio 1.32 supports Kubernetes 1.33–1.37. The proposed 1.32.1 is affected by the December 17 advisory covering, among other issues, Istiod availability and Ambient policy enforcement. [Supported versions](https://istio.io/latest/docs/releases/supported-releases/) · [Security advisory](https://istio.io/latest/news/security/istio-security-2026-011/) · [Official release](https://github.com/istio/istio/releases/tag/1.32.2)

## Cluster and compatibility

The verified node is `security-lab-control-plane`, Linux ARM64, Debian 13, Kubernetes 1.37.0, with kubectl 1.37.1 and containerd 2.3.4. Docker Desktop reported eight CPUs and about 7.65 GiB RAM. The node exposed eight allocatable CPUs and 8,025,700 KiB (~7.65 GiB) of allocatable memory. Recheck capacity when the native Ollama/Qwen process is running on the 16 GB host.

Calico 3.33.1 uses Calico IPAM for IPv4, a VXLAN pool `192.168.0.0/16` with outgoing NAT, and the iptables dataplane. Felix has `bpfEnabled: false` and nftables disabled. The installer warns about `bpfConnectTimeLoadBalancing: TCP`. Calico only applies that setting in eBPF mode. Istio's chain appended `istio-cni` to `/etc/cni/net.d/10-calico.conflist` after the unchanged `calico` and `portmap` entries. Binaries use `/opt/cni/bin`. No Felix change was needed. Re-evaluate compatibility before switching dataplanes. [Calico Felix reference](https://docs.tigera.io/calico/latest/reference/resources/felixconfig) · [Istio CNI requirements](https://istio.io/latest/docs/setup/additional-setup/cni/)

The cluster had no Istio mesh installation or Kubernetes Gateway API CRDs. The Tigera operator's `istios.operator.tigera.io` CRD belongs to Calico. Leave it intact. The original installation needed no Gateway API CRDs. Module 4.6.3 installed the compatible Gateway API v1.6.1 Standard release for the isolated waypoint. [Gateway API version matrix](https://istio.io/latest/docs/releases/supported-releases/)

## Installation

Confirm the context and Kind node match, including the Docker node's Kind cluster label. Stop if the cluster identity differs or the target already has a mesh installation that this configuration might modify. Inspect cluster health, current NetworkPolicies and Pod Security and admission settings before installing.

```sh
kubectl config current-context
kind get nodes --name security-lab
kubectl --context kind-security-lab version
kubectl --context kind-security-lab get nodes -o wide
kubectl --context kind-security-lab get tigerastatus
kubectl --context kind-security-lab get networkpolicy -A
kubectl --context kind-security-lab get ns -L pod-security.kubernetes.io/enforce,istio.io/dataplane-mode
kubectl --context kind-security-lab get validatingadmissionpolicy,validatingadmissionpolicybinding
kubectl --context kind-security-lab get crd -o name
```

On macOS ARM64, download and check the official CLI asset in a fresh working directory. The expected SHA-256 is from the official release asset metadata.

```sh
asset=istioctl-1.32.2-osx-arm64.tar.gz
curl -fSL "https://github.com/istio/istio/releases/download/1.32.2/$asset" -o "$asset"
printf '%s  %s\n' 018e79f7fa9292a3e1e7b35e9234106e852ea1f7b461a41e0b584dad41c4cd3a "$asset" | shasum -a 256 -c - &&
  tar -xzf "$asset"
```

From the repository root with the verified CLI on PATH, generate and inspect the manifest before applying the namespace controls and installing. Keep a copy of the pre-install Calico conflist for comparison.

```sh
istioctl version --context kind-security-lab
istioctl x precheck --context kind-security-lab
istioctl manifest generate -f infrastructure/istio/ambient.yaml > /tmp/vio-istio-rendered.yaml
kubectl --context kind-security-lab apply -f infrastructure/istio/namespace.yaml
istioctl install --context kind-security-lab -f infrastructure/istio/ambient.yaml --dry-run --skip-confirmation
istioctl install --context kind-security-lab -f infrastructure/istio/ambient.yaml --skip-confirmation --readiness-timeout 4m
```

The version-pinned image tags resolved to the following official Docker Hub manifests. The node ran the ARM64 images. The table records the verified resolution for future comparison.

| Image suffix under `docker.io/istio` | OCI index SHA-256 | Linux ARM64 manifest SHA-256 |
| --- | --- | --- |
| `pilot:1.32.2-distroless` | `7cb5829019fb2deca57842492375d535e8b1167a2885e9de56c63b061f7d1e5c` | `57254ea31e294c96fcb5a930c3bebed75f721036dfa5f97f49ffe278bc2d8254` |
| `install-cni:1.32.2-distroless` | `b0bd3cd19a21eddb8c776d7a7f79d00eec00c71a78e4b996d7f6147f4e01e419` | `8ec01021015e1b0edb30d09b076d94cdfd690fbe29037dd761a671ea172ce28e` |
| `ztunnel:1.32.2-distroless` | `11bcd50b992c7ef3b446d356b8b0b39259cd7e3c046e21eb3a63f204e2d6c538` | `eaf806f6453f3e6b44c627755c1e9f43fe2bebf3fe3e64c1bb4d93ded3cf22d7` |

## Security boundary

- The official Istio base installs 15 Istio CRDs. Istiod runs one replica and exposes only a ClusterIP Service. The profile has no ingress or egress gateways, waypoints or dashboards. The sidecar mutating webhook has an empty webhook list. Discovery selects `istio-system` and namespaces explicitly labeled `istio.io/dataplane-mode=ambient`.
- All three Pods use dedicated upstream ServiceAccounts. None uses host networking, host PID, or privileged container mode. Istiod runs non-root with a read-only filesystem, dropped capabilities, no privilege escalation and no host paths. Its official RBAC covers discovery, mesh resources, certificate and root trust distribution, webhooks, Gateway API controllers and Kubernetes authentication and authorization reviews. It has sensitive permissions including Secret access. Its TokenReview role serves mesh authentication and is separate from Vio's two application reviewers.
- Istio CNI runs as UID/GID 0 with `NET_ADMIN`, `NET_RAW`, `SYS_PTRACE`, `SYS_ADMIN` and `DAC_OVERRIDE` and upstream unconfined AppArmor. It mounts host `/opt/cni/bin`, `/etc/cni/net.d`, read-only `/proc`, `/var/run/netns`, `/var/run/istio-cni` and `/var/run/ztunnel`. The official RBAC reads Pods, nodes and namespaces, updates Pod status and publishes repair events.
- ztunnel uses UID 0, GID 1337, `NET_ADMIN`, `SYS_ADMIN` and `NET_RAW`, upstream privilege escalation and a read-only root. The host `/var/run/ztunnel` socket accepts workload network namespace descriptors from Istio CNI. Its projected `istio-ca` credential authenticates to Istiod, which delegates node-local certificate issuance for enrolled workloads. Istiod signing authority and the ability to intercept and impersonate node-local traffic make these components privileged trust boundaries.
- Only `istio-system` receives the Pod Security enforce exception. Audit and warnings remain restricted there. The installed NetworkPolicies allow only ztunnel Pods in `istio-system` to reach Istiod TCP 15012 from workload networks and block ingress to the CNI and ztunnel agent Pods. Kubernetes node traffic such as kubelet probes and the local API server's Istio validation webhook is a separate boundary. No changes were made to Calico configuration, unrelated admission policies, Vio Pod Security or existing workload NetworkPolicies.
- HBONE terminates at mesh proxies, using SPIFFE identities derived from workload ServiceAccounts. It does not attest forwarded headers to applications or replace TokenReview, audience checks, assignment verification, operation JWTs or OPA. Module 4.6.4 activates strict mesh mTLS and waypoint authorization for the protected OPA Service on Kind. Credential issuance and receiver enforcement remain pending.

## Controlled verification

Use the isolated `vio-ambient-test` fixture only when that namespace name is unused. The fixture uses a pinned ARM64 BusyBox image, three dedicated ServiceAccounts, restricted Pod Security, one container per Pod, and no Kubernetes API credentials. Two clients share egress to the destination and DNS. Only the allowed client has destination ingress. Test clients also have specific egress to OPA TCP 8181 so the negative probe exercises OPA's existing ingress policy.

```sh
kubectl --context kind-security-lab apply -f infrastructure/istio/tests/workloads.yaml
kubectl --context kind-security-lab apply -f infrastructure/istio/tests/network.yaml
kubectl --context kind-security-lab -n vio-ambient-test wait --for=condition=Ready pod --all --timeout=120s
bash infrastructure/istio/tests/check-connectivity.sh
kubectl --context kind-security-lab apply -f infrastructure/istio/tests/hbone.yaml
kubectl --context kind-security-lab label namespace vio-ambient-test istio.io/dataplane-mode=ambient
istioctl ztunnel-config workloads --context kind-security-lab
bash infrastructure/istio/tests/check-connectivity.sh
istioctl ztunnel-config certificates --context kind-security-lab
kubectl --context kind-security-lab -n istio-system logs ds/ztunnel --since=2m
```

Wait for all three fixture Pods to show HBONE before the second connectivity check. The test-only TCP 15008 policy permits both test clients' egress and the allowed client's ingress to the destination. TCP 8080 remains scoped to the test application. Use the workload table and ztunnel access log to confirm successful HBONE connection completion and the expected SPIFFE identities, plus the certificate summary for identity availability. Inspect Pod container lists and projected volumes for sidecar and token absence. The live test covered both enrollment of running Pods and a replacement Pod created through the chained CNI. No cross-node check is possible on the current single node. Permissive mesh defaults in this module are insufficient to establish strict mTLS enforcement.

| Live check | Baseline | Ambient | After unenrollment |
| --- | --- | --- | --- |
| Allowed DNS and HTTP by DNS name, Service IP and Pod IP | Passed | Passed with HBONE | Passed |
| Denied client by Service IP and Pod IP | Timed out | Timed out | Timed out |
| OPA access by Service IP and Pod IP | Timed out | Timed out | Timed out |

A fresh allowed Pod also timed out after removal of the destination HBONE ingress rule. The same request succeeded when the rule returned. Using a new Pod avoids reusing an established tunnel or connection-tracking entry. Calico remained ready throughout. The Vio namespace labels, existing NetworkPolicies and OPA Deployment spec matched the pre-install snapshots.

`vio-app` and `vio-platform` are candidates for the same namespace enrollment label after reviewing live workloads, credentials, and the Layer 4 and Layer 7 policies. Enrollment commands are deliberately outside the install configuration. OPA is the only Pod currently running in those namespaces. Record a rollback plan for every selected workload before labeling its namespace. `vio-workers` and `vio-data` need a separate isolation and transport review. No Vio namespace is enrolled.

## Resource sample

| Component | Ready | CPU request/limit | Memory request/limit | Kubelet sample CPU / memory working set |
| --- | --- | --- | --- | --- |
| Istiod | 1/1 | 500m / 1000m | 2048 / 3072 MiB | 1.41m / 44.6 MiB |
| Istio CNI | 1/1 | 100m / 500m | 100 / 256 MiB | 0.29m / 21.6 MiB |
| ztunnel | 1/1 | 200m / 1000m | 512 / 768 MiB | 0.37m / 4.7 MiB |
| **Total** | **3 Pods** | **800m / 2500m** | **2660 / 4096 MiB** | **2.06m / 70.9 MiB** |

The Metrics API was unavailable. This is one sample from the Kubernetes kubelet summary API after startup with an otherwise lightly loaded mesh. It excludes image disk usage and kernel networking overhead and does not describe scanner workload capacity. The Pods scheduled on the first node with zero restarts or observed OOMs. Startup reported a transient CA ConfigMap mount wait and readiness failures that cleared.

```sh
kubectl --context kind-security-lab -n istio-system get pods,deploy,ds,svc
kubectl --context kind-security-lab -n istio-system get events --sort-by=.lastTimestamp
kubectl --context kind-security-lab get --raw /api/v1/nodes/security-lab-control-plane/proxy/stats/summary |
  jq '.pods[] | select(.podRef.namespace=="istio-system") | {pod:.podRef.name,cpu:.cpu.usageNanoCores,memory:.memory.workingSetBytes}'
istioctl analyze --context kind-security-lab --all-namespaces --output-threshold Warning
```

## Cleanup and rollback

For the fixture, remove the ambient namespace label while CNI and ztunnel still run. Wait for the fixture to leave ztunnel's workload view and verify its redirection annotations are clear. Remove the two test HBONE policies and repeat the baseline connectivity check before deleting the disposable namespace. Keep the fixture manifests for reuse.

```sh
kubectl --context kind-security-lab label namespace vio-ambient-test istio.io/dataplane-mode-
istioctl ztunnel-config workloads --context kind-security-lab
kubectl --context kind-security-lab delete -f infrastructure/istio/tests/hbone.yaml
bash infrastructure/istio/tests/check-connectivity.sh
kubectl --context kind-security-lab delete namespace vio-ambient-test
```

For a full mesh rollback, first inventory all namespace and Pod enrollment labels and any waypoint bindings. Remove enrollment from affected workloads and verify redirection cleanup and direct connectivity before removing the mesh. Run the versioned uninstall dry run and inspect every object in its removal plan. This plan removes Istio Deployments, DaemonSets, Service and install-owned RBAC and webhooks while leaving CRDs in place. Run the same command without `--dry-run` only after confirming that scope. Then confirm Calico is healthy, the conflist is back to the pre-install plugin chain, and ordinary connectivity and isolation work. If cleanup leaves stale CNI config, inspect the node agent logs and plan a targeted recovery before altering Calico. Leave Istio and shared Gateway API CRDs, other namespaces, storage and application data intact. [Istio Ambient uninstall guidance](https://istio.io/latest/docs/ambient/install/istioctl/)

```sh
istioctl uninstall --context kind-security-lab -f infrastructure/istio/ambient.yaml --dry-run
kubectl --context kind-security-lab get tigerastatus
```
