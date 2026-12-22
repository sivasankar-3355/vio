# Private scan assignment verification on Kind

The Gateway has a separate HTTP listener at the IPv4 Pod address on port 3002. The public API stays on loopback. The `vio-api-assignment` ClusterIP Service selects only API Gateway Pods that opt in with `vio.dev/private-assignment: enabled`. The listener serves one protected POST route. Istio STRICT protects the transport between mesh proxies. The destination's Layer 4 policy allows the issuer and explicitly denies every other principal on TCP 3002. Istio evaluates DENY before ALLOW, so an overlapping public-listener policy cannot open the private port. Calico permits HBONE TCP 15008 from Pods in `vio-platform` with the exact `workload-identity-issuer` ServiceAccount and issuer label. Calico sees the outer HBONE port and Istio enforces the inner application port. Requests by Service DNS and direct Pod IP face both controls and the same application authentication. [Istio authorization policy](https://istio.io/latest/docs/reference/config/security/authorization-policy/), [Calico ServiceAccount rules](https://docs.tigera.io/calico/latest/network-policy/policy-rules/service-accounts)

| Caller → receiver | Connection and authorization |
| --- | --- |
| Orchestrator → issuer | Synthetic test invokes the issuance function with a real Pod-bound `vio-workload-identity-issuer` token. The network issuance route remains unmounted. |
| Issuer → API Gateway | Fixed Service DNS, HTTP POST over STRICT Ambient, exact route `/internal/v1/scans/:scanId/assignment/verify`. Authenticated issuer presents the separate `vio-api-gateway` token. JSON body contains only the independently verified `workloadId` and `assignmentCredential`. |
| API Gateway or issuer → Kubernetes API | HTTPS with cluster CA and the reviewer's own Kubernetes API bearer. Only the existing two TokenReview subjects can submit a review. |
| API Gateway → OPA | Existing OPA waypoint and `POST /v1/data/vio/api/decision` for the exact validated path. The API rule gates entry to assignment verification. |
| Issuer → OPA | Existing OPA waypoint and `POST /v1/data/vio/credential_issuance/decision` with verified assignment and scope. No bearer, proof or hash. |

The Gateway validates the application bearer and Pod-bound issuer identity, requires explicit OPA allow and verifies the active assignment against the authoritative scan record. The issuer matches the returned scan and workload to the request, requires an independent OPA issuance allow and signs for one scan, action, audience and target. It releases the credential only after its audit adapter acknowledges persistence. The current production application supplies no authenticated audit adapter and exposes no issuance route. The tests use an explicitly local audit callback.

## Local verification and deployment prerequisites

Run from the repository root with the existing local Kind and [secure OPA overlay](../opa-mesh/README.md) active.

```sh
bash infrastructure/istio/assignment-mesh/verify-kind.sh
```

The runner applies the four assignment overlay objects and starts five disposable restricted Pods. It uses real TokenReview and OPA, an in-memory synthetic assignment repository, an ephemeral issuer-only RSA key, and a local audit sink. The known synthetic proof represents no persisted scan. The issuer verifies the JWT with its public JWKS and prints only outcomes. The runner also adds temporary, fixture-scoped Calico and Istio rules to exercise overlapping ALLOW behavior. It requires ztunnel logs naming the private port's DENY rule. Cleanup removes the probe Pods and the temporary rules. The overlay stays installed. Its Service has no endpoints after the fixture Gateway is removed. The regular MongoDB integration suites verify durable assignment races and revocation separately.

If upgrading an earlier 4.6.5 rollout, apply this overlay first, then remove its superseded label-only Kubernetes NetworkPolicy with `kubectl --context kind-security-lab -n vio-app delete networkpolicy.networking.k8s.io vio-api-assignment-issuer --ignore-not-found`. The replacement uses Calico's `projectcalico.org/v3` API. Neither policy grants access to the public listener.

Before deploying a database-connected API Gateway, apply the overlay, preserve STRICT Ambient and existing ServiceAccounts and set `VIO_ASSIGNMENT_POD_IP` from the Pod Downward API field `status.podIP`. Use the selector labels from the Service. Mount the Gateway's read-only Kubernetes API review projection and cluster CA. Mount the issuer's separate read-only `vio-api-gateway` audience projection at `/var/run/vio/bootstrap/vio-api-gateway.token` as well as its own API review projection. Use 600-second requests and disable automount on the Pods. See [projection examples and reviewer RBAC](../../../docs/workload-identity-bootstrap.md). The Gateway and issuer require DNS and their existing scoped OPA and Kubernetes API connections. A database-connected Gateway still needs the existing restricted database credentials and network path.

To roll back, remove the private listener configuration and selector label from any matching Gateway Pods and roll them out. Verify the Service has no endpoints, then delete this overlay with `kubectl --context kind-security-lab delete -k infrastructure/istio/assignment-mesh`. Preserve STRICT, the existing OPA overlay and the shared reviewer RBAC. No database changes are required.

The Gateway's protocol adapter is local to the application to preserve Nx boundaries. Its expected peer is only the issuer. The applications do not share implementation imports or a new authentication library.
