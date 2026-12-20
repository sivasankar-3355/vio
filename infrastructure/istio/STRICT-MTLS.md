# Workload identity and strict mTLS on Kind

Module 4.6.2 verified Istio Ambient 1.32.2 on the existing single-node ARM64
`kind-security-lab` cluster (Kubernetes 1.37.0). After Docker Desktop startup,
Istiod, Istio CNI, ztunnel, Calico 3.33.1 and OPA returned to readiness.
There were no existing PeerAuthentication or AuthorizationPolicy resources
and no enrolled namespaces. Vio Pod Security enforcement was restricted.
The existing Istio infrastructure exception and Calico policies were retained.

## Identity and certificates

The installed mesh config declares trust domain `cluster.local`. Read
`istio-system/istio` before assuming a trust domain. A workload identity has
the form `spiffe://<trust-domain>/ns/<namespace>/sa/<service-account>`.
Kubernetes DNS and the Istio trust domain are separate configuration choices.

Istio CNI enrolls the Pod network. Istiod supplies ztunnel with workload
configuration. ztunnel uses its own projected `istio-ca` token to authenticate
to Istiod and requests certificates for workloads scheduled on its node.
Istiod authorizes the node-local identity and signs the request. ztunnel
generates and holds the workload private keys and renews certificates before
expiry. Application Pods retain token automount disabled. The built-in
local Istiod CA uses a self-signed root, distributed as public trust material
through the `istio-ca-root-cert` ConfigMap. [ztunnel certificate design](https://github.com/istio/istio/blob/1.32.2/architecture/ambient/ztunnel.md) · [Istio CA documentation](https://istio.io/latest/docs/tasks/security/cert-management/plugin-ca-cert/)

Observed URI SANs under `spiffe://cluster.local/ns/vio-ambient-test/sa/`:

| Suffix        | Pods observed                                                                                |
| ------------- | -------------------------------------------------------------------------------------------- |
| `allowed`     | `allowed` and `allowed-replica`, two pods with one identity and one cached leaf on this node |
| `denied`      | `alternate` and `denied`, separate from `allowed`; their Calico reachability differs         |
| `destination` | Test HTTP server                                                                             |

The opted-out `plaintext` Pod had the Kubernetes ServiceAccount `denied`,
but used TCP without presenting a mesh identity. All three public leaves were
Available and valid in ztunnel. OpenSSL validated their client and server
purposes against the namespace root, whose SHA-256 fingerprint matched the
root in ztunnel. The leaves showed issuer `O=cluster.local` and validity from
2026-12-20 17:07:08 UTC to 2026-12-21 17:09:08 UTC (24-hour lifetime plus
two minutes of backdating). The public root is valid from 2026-12-17 16:15:33
UTC to 2036-12-14 16:15:33 UTC.

Automatic renewal is configured through the installed defaults. The test
did not run long enough to observe a new leaf; no lifetime was shortened.
No per-leaf revocation mechanism or emergency root rotation was exercised.
Deleting a Pod or disabling application assignment does not guarantee
immediate invalidation of issued mesh certificates or established
connections. ztunnel or node compromise can expose node-local keys and traffic.
The CA signing key is a mesh-wide trust boundary. Issuance depends on Istiod
availability, and the distributed trust anchor must stay coherent during rotation.

## Transport boundary

```text
Client app -- HTTP request --> source ztunnel
  -- HBONE over mutual TLS, TCP 15008, both workload identities -->
destination ztunnel -- HTTP request --> server :8080
```

The test uses `GET /` with no body. PERMISSIVE accepts both HBONE and direct
plaintext. STRICT rejects plaintext at the enrolled destination. A valid
certificate authenticates a workload; service-specific allow rules are a
separate authorization step. Calico still controls network reachability.
Application-facing HTTP and forwarded headers do not convey verified peer
identity to the app. Projected application tokens, TokenReview, workload
issuer, assignment checks, JWT verification and centralized OPA retain
their separate roles. [PeerAuthentication reference](https://istio.io/latest/docs/reference/config/security/peer_authentication/)

## Reproduce the isolated test

Use the pinned, checksum-verified `istioctl` from the [installation guide](README.md).
Confirm the context, inspect existing mesh policies and stop if the test
namespace is occupied or mesh health is degraded. The fixture reuses the
restricted BusyBox server and Calico isolation checks from 4.6.1. The
additional clients use the same pinned ARM64-compatible image and hardened
settings. Only the test server TCP 8080, enrolled peers' HBONE TCP 15008,
and fixture DNS are allowed by the added policies. No app credentials are used.

```sh
kube() { kubectl --context kind-security-lab "$@"; }
kube get ns vio-ambient-test --ignore-not-found
kube get peerauthentication,authorizationpolicy -A
kube -n istio-system get pods,deploy,ds
kube get tigerastatus

# Proceed only if the fixture namespace is absent.
kube create -f infrastructure/istio/tests/workloads.yaml
kube create -f infrastructure/istio/tests/mtls-clients.yaml \
  -f infrastructure/istio/tests/network.yaml -f infrastructure/istio/tests/hbone.yaml \
  -f infrastructure/istio/tests/mtls-network.yaml
kube apply -f infrastructure/istio/tests/mtls-permissive.yaml
kube -n vio-ambient-test wait --for=condition=Ready pod --all --timeout=90s
kube label namespace vio-ambient-test istio.io/dataplane-mode=ambient
istioctl ztunnel-config workloads --context kind-security-lab
istioctl ztunnel-config certificates --context kind-security-lab
# Wait for expected HBONE workloads, plaintext TCP and Available leaves.
bash infrastructure/istio/tests/check-mtls.sh permissive

kube apply -f infrastructure/istio/tests/mtls-strict.yaml
istioctl ztunnel-config policies --context kind-security-lab
istioctl ztunnel-config workloads --context kind-security-lab -o json |
  jq '.[] | select(.name=="destination" and .namespace=="vio-ambient-test") |
    {name,serviceAccount,protocol,authorizationPolicies}'
# Wait for the destination to reference istio_converted_static_strict.
bash infrastructure/istio/tests/check-mtls.sh strict
kube -n istio-system logs ds/ztunnel --since=3m | grep vio-ambient-test
```

| Live HTTP probe                                                                | PERMISSIVE | STRICT              |
| ------------------------------------------------------------------------------ | ---------- | ------------------- |
| Enrolled client and same-account replica via Service DNS, ClusterIP and Pod IP | Passed     | Passed              |
| Enrolled client with different ServiceAccount via all three addresses          | Passed     | Passed              |
| Non-mesh client via all three addresses                                        | Passed     | Rejected by ztunnel |
| Calico-denied client via ClusterIP and Pod IP                                  | Timed out  | Timed out           |
| Test client to isolated OPA via ClusterIP and Pod IP                           | Timed out  | Timed out           |

Calico rules were held constant between phases. ztunnel access logs showed
completed inbound and outbound HBONE flows on TCP 15008 with both SPIFFE
identities, and identified `istio_converted_static_strict` as the reason for
all three plaintext denials on TCP 8080. This is live proxy evidence of
encrypted transport and enforcement. No wire capture or privileged
diagnostic access was used. All six Pods had one container, no sidecars and
no projected token volumes. The topology allowed same-node testing only.

## Resource and cleanup observations

The mesh retained its 800m CPU and 2,660 MiB memory requests and
2,500m CPU and 4,096 MiB limits. One post-test kubelet sample measured Istiod
at 4.89m CPU and 133.1 MiB working set, Istio CNI at 2.48m and 81.7 MiB, and
ztunnel at 2.46m and 21.1 MiB. These are point-in-time samples, with no
additional monitoring deployed. The mesh Pods were ready following the
Docker startup. The temporary namespace's deletion took longer than the
first 30-second wait, and a follow-up confirmed it was gone. Calico was
healthy and the Vio labels, NetworkPolicies and Deployment specs matched
their pre-test snapshots. Istio analysis reported no validation issues.

## Vio rollout and rollback

`kubectl kustomize infrastructure/istio/strict` renders two namespace-wide
STRICT objects, for `vio-app` and `vio-platform`. Server-side dry-run passed.
The standalone Kustomization is intentionally outside the active Kind base.
The live workload inventory showed no Pods in `vio-app` and only isolated
OPA in `vio-platform`. This does not establish that future clients or probes
will be compatible. Keep both namespaces unenrolled while reviewing each
caller, transport dependency, and required policy. Workers and data need
their own review. Application and OPA credential-bearing routes stay inactive.

To remove the fixture, restore PERMISSIVE and confirm that plaintext works
with the same network rules. Unenroll while Istio CNI and ztunnel are
running. Check that the ztunnel workload list and Pod redirection annotations
are clear before removing the test HBONE policies and checking baseline again.

```sh
kube apply -f infrastructure/istio/tests/mtls-permissive.yaml
bash infrastructure/istio/tests/check-mtls.sh permissive
kube label namespace vio-ambient-test istio.io/dataplane-mode-
istioctl ztunnel-config workloads --context kind-security-lab
kube -n vio-ambient-test get pods -o json |
  jq -e 'all(.items[]; (.metadata.annotations["ambient.istio.io/redirection"] // "") != "enabled")'
kube delete -f infrastructure/istio/tests/hbone.yaml
bash infrastructure/istio/tests/check-mtls.sh permissive
kube delete namespace vio-ambient-test
```

A later Vio rollout should reverse only that rollout's STRICT policy and
enrollment, subject to the approved protection requirements for active
routes. Restore reachability and verify CNI redirection cleanup before any
mesh uninstall. The installation guide covers full infrastructure rollback.
