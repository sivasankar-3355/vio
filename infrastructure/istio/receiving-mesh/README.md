# Module 4.6.6 private receiver boundaries

| Private listener                                                  | Exact mesh caller            | Method, path and credential                                                                                                                                                                                         |
| ----------------------------------------------------------------- | ---------------------------- | ------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------- |
| `vio-issuer-bootstrap-review.vio-platform.svc.cluster.local:3004` | `vio-app/orchestrator-agent` | `POST /internal/v1/bootstrap/gateway/review`. The Orchestrator uses its projected `vio-workload-identity-issuer` bearer. The JSON body contains only `gatewayToken`.                                                |
| `vio-api-operation-scope.vio-app.svc.cluster.local:3003`          | `vio-platform/tool-gateway`  | `POST /internal/v1/scans/:scanId/assignment/scope`. The Tool Gateway uses its projected `vio-api-gateway` bearer. The JSON body contains `assignmentId`, `workloadId` and `action` from verified operation context. |

These are ClusterIP Services. STRICT Ambient protects HTTP between mesh endpoints.
Calico restricts HBONE ingress using the exact source namespace, Pod label and
ServiceAccount. Istio allows the intended principal on the destination port and
explicitly denies every other principal there. The existing issuer-only
assignment proof endpoint stays on port 3002. Public loopback routers do not
serve the private paths.

## Credential handling and authorization

Configure `VIO_BOOTSTRAP_REVIEW_POD_IP` on the Issuer and
`VIO_OPERATION_SCOPE_POD_IP` on the API Gateway from the Pod Downward API
`status.podIP`. Apply the matching labels and mesh protections before enabling
either listener. With the variables absent, the listeners are disabled. Use
read-only projected volumes with 600-second requested expiration and
automount disabled. Gateway and Issuer keep their existing separate Kubernetes
API token and cluster CA for reviews. Orchestrator and Tool Gateway receive
only their application audience projections. [Projection details](../../../docs/workload-identity-bootstrap.md)

The bootstrap reviewer first authenticates the requesting Orchestrator.
It then checks the supplied Gateway token using `vio-orchestrator` as the
TokenReview audience and requires the exact Pod-bound `vio-app/api-gateway`
identity. A verified review returns an empty 204. The Orchestrator must obtain
independent current assignment facts and a separate OPA `api` allow before
accepting an initiation request. The review handler receives neither the
handoff assignment proof nor the scan body.

The Gateway scope route verifies the Tool Gateway's exact account and audience,
requires an OPA `api` allow and reads the API-owned record. It checks association,
assignment ID, assigned role, expiry, lifecycle and action membership. The
response contains only the canonical repository, action scope, current state,
snapshot when applicable, and safe assignment metadata. The response omits the
assignment proof and its hash.

The operation receiver verifies the RS256 token, binds it to the request and
fetches scope on every attempt. It checks the authoritative assignment,
repository, action, lifecycle and applicable snapshot before asking OPA for an
independent `operation` decision. IaC remains denied without its required trusted
inventory. Allow decisions reach a 501 authorization-only stub. The fixture
acknowledges sanitized audit events in process. Authenticated audit delivery
is still required for live issuance and protected actions. The receiver
uses staged public keys in tests. A deployed JWKS trust source and rotation
mechanism remain open. The Orchestrator initiation route remains unmounted
while its current-handoff resolver and authenticated audit delivery are pending.

## Reproduce and roll back

Run `bash infrastructure/istio/receiving-mesh/verify-kind.sh` from the repo on
the existing `kind-security-lab`. The script performs server-side dry runs,
applies the receiving and OPA mesh overlays, and checks sidecar-free workloads
with restricted security settings. It uses projected tokens, live TokenReview,
live OPA and synthetic assignment data. The script removes its disposable Pods.
The private Services have no application endpoints after cleanup.

To roll back, turn off both Pod-IP listener settings, roll out the affected
workloads and confirm the listeners are closed. Remove the receiving overlay
with `kubectl --context kind-security-lab delete -k infrastructure/istio/receiving-mesh`.
Reapply the last approved OPA mesh configuration if its receiver permissions
must be rolled back. Retain the existing assignment overlay, OPA waypoint,
TokenReview bindings, shared mesh resources and scan data.
