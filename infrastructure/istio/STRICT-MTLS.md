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

## Historical isolated verification

See [project progress](../../PROGRESS.md) for the fixture results.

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

A later Vio rollout should reverse only that rollout's STRICT policy and
enrollment, subject to the approved protection requirements for active
routes. Restore reachability and verify CNI redirection cleanup before any
mesh uninstall. The installation guide covers full infrastructure rollback.
