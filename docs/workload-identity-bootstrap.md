# Kubernetes workload identity bootstrap

Module 4.1 uses the approved projected ServiceAccount tokens and Kubernetes TokenReview. Kubernetes authenticates the Pod's ServiceAccount and checks the requested audience. Vio maps the verified identity to a registered workload and applies a receiver-specific bootstrap allowlist. Module 4.3 prepares [scan assignment](scan-assignment.md) as a separate verification step. Module 4.6.6 verifies the private review and current scope paths and independent receiver authorization with Kind fixtures. Live Vio credential issuance remains gated on authenticated audit delivery. See the [issuer foundation](../apps/workload-identity-issuer/README.md) for offline RS256 signing. The private bootstrap listeners have independent opt-in Pod IP settings.

## Accounts and permissions

| Namespace      | Dedicated ServiceAccounts                                                                                                                                  |
| -------------- | ---------------------------------------------------------------------------------------------------------------------------------------------------------- |
| `vio-app`      | `dashboard`, `api-gateway`, `orchestrator-agent`, `repository-intelligence-agent`, `remediation-agent`                                                     |
| `vio-platform` | `tool-gateway`, `opa`, `workload-identity-issuer`, `worker-dispatcher`, `finding-processing`, `memory-service`, `audit-service`                            |
| `vio-workers`  | `repository-checkout-worker`, `sast-worker`, `sca-worker`, `secrets-worker`, `api-security-worker`, `container-worker`, `iac-worker`, `ai-security-worker` |

All 20 accounts disable automatic mounting. Future Pod templates must set `automountServiceAccountToken: false` as well. The three namespaces enforce the restricted Pod Security Standard. The approved data namespace is outside this identity inventory.

The `vio-token-reviewer` ClusterRole grants only `create` on `authentication.k8s.io/tokenreviews`. The binding names exactly `vio-app/api-gateway` and `vio-platform/workload-identity-issuer`. Neither receives Vio RBAC for Secrets, Pods, Pod exec, Jobs, RBAC administration or the ServiceAccount token subresource. Worker identities have no Vio role bindings. Kubernetes may supply baseline permissions to authenticated subjects separately.

## Audiences and projections

| Target audience                | Credential holder                                                   | Receiving boundary                                                                                                                             |
| ------------------------------ | ------------------------------------------------------------------- | ---------------------------------------------------------------------------------------------------------------------------------------------- |
| `vio-api-gateway`              | Workload Identity Issuer and Tool Gateway                           | Separate exact-account listeners for proof and live scope checks.                                                                              |
| `vio-workload-identity-issuer` | API Gateway and Orchestrator are in the initial bootstrap allowlist | Issuer bootstrap authentication. Confirm each issuance path and its assignments before activation.                                             |
| `vio-orchestrator`             | API Gateway                                                         | Issuer reviews the Gateway token on the Orchestrator’s behalf. An initiation permit requires independent current assignment and policy checks. |
| Actual Kubernetes API audience | Gateway and Issuer reviewers                                        | Kubernetes API. The Pod authenticates the review request with its own credential.                                                              |

The probe reads the local API server's configured `--api-audiences`, with the service-account issuer as Kubernetes's default when the flag is absent. This Kind cluster uses `https://kubernetes.default.svc.cluster.local`. Verify the actual value independently for each environment. The API uses a different audience from the three application receivers. [Kubernetes ServiceAccount configuration](https://kubernetes.io/docs/tasks/configure-pod-container/configure-service-account/)

Use whole read-only projected volumes so kubelet can replace the token files. Mount application credentials at `/var/run/vio/bootstrap/<audience>.token`. Give only the two reviewers a separate volume under `/var/run/vio/kubernetes-api` containing `token` and the namespace's trusted `kube-root-ca.crt` ConfigMap key mounted as `ca.crt`. Each ServiceAccount projection requests 600 seconds. The verification runner defines executable examples for both volume types and includes Pod-level automount, restricted security contexts and resource limits. Its worker API projection exists only to demonstrate actual Kubernetes denial. Application workloads should mount only the credentials they need. Use neither Secret-based legacy tokens, environment token values nor subPath mounts. [Kubernetes projected volumes](https://kubernetes.io/docs/concepts/storage/projected-volumes/)

## Verification and denied behavior

The backend verifier accepts a bounded raw bearer token from trusted receiver code. It does no JWT decoding to establish identity. Review each request over TLS against the fixed in-cluster API endpoint with CA verification, a three-second deadline and a bounded response. The client reads the projected reviewer token on each request to pick up kubelet rotation. It submits the caller credential in TokenReview's body and authenticates the HTTP request with the reviewer's API credential. Application logs, errors and caches must omit both credentials and raw TokenReview responses. Kubernetes audit policy should omit request and response bodies for TokenReview to avoid retaining reviewed tokens. [TokenReview v1 contract](https://kubernetes.io/docs/reference/kubernetes-api/definitions/token-review-v1-authentication/)

Require an authenticated response for the exact requested audience, the registered Kubernetes username, ServiceAccount and namespace groups, UID and a bound Pod UID. For example, `system:serviceaccount:vio-app:orchestrator-agent` maps to `orchestrator` and is accepted only by the Issuer's current bootstrap allowlist. ServiceAccounts must match the namespace and name together. The client exposes fixed authenticated, rejected or unavailable outcomes. All failure outcomes deny access. Shared ServiceAccount names across Pods establish workload identity. Per-scan permission and integrity of any individual workload instance still require separate controls.

Module 4.2 moved the verifier and transport into `apps/workload-identity-issuer/src/bootstrap`. The Issuer foundation composes these with the issuer bootstrap audience fixed at construction. The Kind probe uses the same built verifier under both authorized reviewers. Module 4.6.5 adds the Gateway-local verification adapter and [private assignment listener](../infrastructure/istio/assignment-mesh/README.md). The applications preserve Nx boundaries. The issuer HTTP token route remains unmounted.

## Local results

Kind Kubernetes v1.37.0 accepted the identity resources. The probe verified RBAC for all 20 accounts and confirmed that only the two Vio application reviewers can create TokenReviews. It exercised successful authentication using the Gateway and Issuer, rejected wrong audiences, invalid signatures and an unapproved worker, and confirmed actual API responses of 401 for an application credential used as an API credential and 403 for a worker attempting a TokenReview. The kubelet mounted no default token in any probe Pod. The three application audiences and the reviewing API audience each issued a 600-second token in the sampled projections. A deleted Pod's still-unexpired token was rejected. The client rereads projected API credentials per review. This run did not wait for a complete kubelet rotation interval.

## Local verification

Use the existing `kind-security-lab` context with the digest-pinned Node image from `verify-bootstrap.mjs` cached on its node. The fixture uses `imagePullPolicy: Never`. The overlay contains only Vio identity resources. On a cluster without the Vio namespaces, create them before server dry runs of namespaced resources.

```sh
kubectl --context kind-security-lab apply -f infrastructure/kubernetes/base/namespaces.yaml
kubectl --context kind-security-lab apply --dry-run=server -k infrastructure/kubernetes/overlays/kind
kubectl --context kind-security-lab apply -k infrastructure/kubernetes/overlays/kind
NX_DAEMON=false NX_ISOLATE_PLUGINS=false npm exec nx -- build workload-identity-issuer
kind load docker-image node:22.20.0-alpine3.21 --name security-lab
node infrastructure/kubernetes/overlays/kind/verify-bootstrap.mjs
```

If Kind cannot import the local multi-platform image because another platform's content is missing, load a single-platform archive. For the existing Apple Silicon node, use `docker image save --platform linux/arm64 -o /tmp/vio-bootstrap-node-arm64.tar node:22.20.0-alpine3.21` followed by `kind load image-archive /tmp/vio-bootstrap-node-arm64.tar --name security-lab`. Remove the temporary archive once loaded.

The probe refuses a different current context. It checks effective permissions across Vio namespaces, including the OPA waypoint account when present, then uses four restricted, uniquely named, disposable Pods. Reviewer probes call the live Kubernetes API using actual mounted credentials. The runner confines tokens to projected files and process memory and reports outcomes and selected non-secret projection metadata. It removes only the Pods it successfully creates. See the [Module 4.7 regression report](workload-security-testing.md) for the expanded results.

Existing legacy lab policies and workloads are outside these Vio namespaces. That lab's sandbox admission policy does not validate Vio worker templates. Vio worker admission, default-deny network policies, production API egress and audit handling need verification before workloads are deployed. Bootstrap identity alone grants no access to scans, artifacts, worker Jobs or other Vio data.

The [Kind Ambient mesh](../infrastructure/istio/README.md) adds a transport identity boundary. SPIFFE identity and HBONE terminate at mesh proxies. Istiod uses its own infrastructure TokenReview permissions for mesh authentication. Application TokenReview, audience and assignment verification remain independent. STRICT mTLS now protects the enrolled Kind namespaces. Disposable Kind workloads verified private assignment bootstrap, Gateway sender review and current scope retrieval. [Receiver trust boundaries](../infrastructure/istio/receiving-mesh/README.md)
