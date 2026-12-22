# Ambient workload and waypoint authorization on Kind

Module 4.6.3 uses Istio 1.32.2, Kubernetes 1.37.0 and Calico 3.33.1 on
the existing single-node ARM64 `kind-security-lab`. The live mesh and
Calico started healthy, with no Ambient namespaces, active PeerAuthentication
or AuthorizationPolicy resources. The Module 4.6.2 STRICT fixture and SPIFFE
leaf identities were re-established. The configured trust domain is
`cluster.local`. Recheck it before using the exact principal strings in these files.

## Communication inventory

A destination port marked TBD is a deployment or protocol contract that
does not yet justify a Kubernetes allow rule. Rows marked planned describe
approved responsibilities. They grant no runtime permission.

| Source namespace / ServiceAccount                                                                                                      | Destination namespace / workload                                     | Port and protocol                               | HTTP operation and purpose                                                                                                                                                             | Status                                                                                                      |
| -------------------------------------------------------------------------------------------------------------------------------------- | -------------------------------------------------------------------- | ----------------------------------------------- | -------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------- | ----------------------------------------------------------------------------------------------------------- |
| `istio-system/ztunnel`                                                                                                                 | `istio-system/istiod`                                                | TCP 15012, TLS                                  | xDS and mesh certificate requests                                                                                                                                                      | Live, existing narrow ingress                                                                               |
| `istio-system/istiod` and `istio-system/istio-cni`                                                                                     | `default/kubernetes`                                                 | TCP 443, HTTPS                                  | Kubernetes discovery and controller operations under upstream RBAC                                                                                                                     | Live mesh infrastructure                                                                                    |
| Kubelet on the node                                                                                                                    | `vio-platform/vio-opa`                                               | TCP 8181, HTTP                                  | `GET /health/live`, `GET /health/ready`                                                                                                                                                | Live node probes. OPA remains isolated from workload callers                                                |
| Local browser and development clients                                                                                                  | Loopback API Gateway                                                 | TCP 3000, HTTP                                  | Scan creation, reads, cancellation, findings, health                                                                                                                                   | Implemented local process, no Kind mesh grant                                                               |
| Local public-key consumer                                                                                                              | Loopback Workload Identity Issuer                                    | TCP 3001, HTTP                                  | `GET /.well-known/jwks.json` and local health checks                                                                                                                                   | Issuer foundation, no remote client                                                                         |
| Local API Gateway                                                                                                                      | Local MongoDB                                                        | TCP 27017, MongoDB wire protocol                | Authenticated scan read/write and findings/remediation read                                                                                                                            | Implemented local DB configuration                                                                          |
| `vio-app/api-gateway`, `vio-platform/workload-identity-issuer`                                                                         | `default/kubernetes`                                                 | TCP 443, HTTPS                                  | `POST /apis/authentication.k8s.io/v1/tokenreviews`                                                                                                                                     | RBAC and bootstrap tests implemented. Protected routes remain dormant                                       |
| `vio-app/orchestrator-agent`                                                                                                           | `vio-platform/workload-identity-issuer`                              | TBD internal port, authenticated HTTP transport | `POST /internal/v1/tokens`, request scoped credential                                                                                                                                  | Contract only                                                                                               |
| `vio-platform/workload-identity-issuer`                                                                                                | `vio-app/api-gateway`                                                | TBD internal port, authenticated HTTP transport | `POST /internal/v1/scans/:scanId/assignment/verify`, lookup trusted scope and assignment                                                                                               | Contract only                                                                                               |
| `vio-app/api-gateway`                                                                                                                  | `vio-app/orchestrator-agent`                                         | TBD                                             | Candidate `POST /internal/v1/scans/initiate`, hand off trusted task                                                                                                                    | Contract only                                                                                               |
| `vio-app/orchestrator-agent`                                                                                                           | `vio-platform/tool-gateway`                                          | TBD                                             | Worker operation and A2A requests. Final routes pending                                                                                                                                | Planned                                                                                                     |
| `vio-platform/tool-gateway`                                                                                                            | `vio-app/repository-intelligence-agent`, `vio-app/remediation-agent` | TBD                                             | Validated agent task requests. A2A action and delegation contracts pending                                                                                                             | Planned                                                                                                     |
| `vio-platform/tool-gateway`, `vio-platform/worker-dispatcher`, `vio-app/orchestrator-agent`, `vio-platform/finding-processing`         | `vio-app/api-gateway`                                                | TBD                                             | Scoped read, lifecycle and snapshot contracts as individually authorized in the internal API inventory                                                                                 | Contracts only, operation-specific permissions pending                                                      |
| `vio-platform/tool-gateway`                                                                                                            | Trusted Workload Identity Issuer endpoint                            | TCP 443, HTTPS                                  | `GET /.well-known/jwks.json`, fixed trusted DNS endpoint                                                                                                                               | Resolver implemented offline. Service DNS, front-end port mapping and authenticated TLS integration pending |
| `vio-platform/workload-identity-issuer`, `vio-platform/tool-gateway`, future approved receiving-service PEPs                           | `vio-platform/vio-opa` via `opa-waypoint`                            | Backend TCP 8181, HTTP over HBONE TCP 15008     | `POST /v1/data/vio/<category>/decision` for each PEP's approved category. Issuer uses `credential_issuance`, Tool Gateway uses `operation` and `a2a`, receiving-service PEP uses `api` | Verified in 4.6.4 for issuer, Tool Gateway and API Gateway. See the [exact caller matrix](opa-mesh/README.md)              |
| `vio-platform/tool-gateway`, `vio-platform/worker-dispatcher`, `vio-platform/finding-processing` where assigned queue responsibilities | Redis/BullMQ                                                         | TBD deployed endpoint, Redis protocol           | Approved execution references or validated result references                                                                                                                           | Planned                                                                                                     |
| `vio-platform/worker-dispatcher`                                                                                                       | `default/kubernetes`                                                 | TCP 443, HTTPS                                  | Lifecycle management for registered Job templates                                                                                                                                      | Planned. No new RBAC here                                                                                   |
| Registered `vio-workers` ServiceAccounts                                                                                               | `vio-platform/finding-processing`                                    | TBD                                             | Authorized snapshot retrieval and result submission. Exact worker grants pending                                                                                                       | Planned                                                                                                     |
| Checkout worker / eligible scanner workers                                                                                             | Public GitHub / approved scanner sources                             | HTTPS, normally TCP 443                         | Pinned checkout or explicitly approved worker-specific dependencies                                                                                                                    | Planned, reviewed per worker                                                                                |
| `vio-app/api-gateway`, `vio-platform/tool-gateway`, `worker-dispatcher`, `finding-processing`, `audit-service`, `memory-service`       | Approved MongoDB deployment                                          | TBD deployed endpoint, MongoDB wire protocol    | Existing per-service collection roles. Runtime DB identity remains independent                                                                                                         | Role definitions implemented. Kind DB networking pending                                                    |
| Future registered memory consumers / audit producers                                                                                   | `vio-platform/memory-service` / `audit-service`                      | TBD                                             | Authenticated, scoped memory requests or append-only event submissions                                                                                                                 | Planned. Exact caller and route contracts pending                                                           |
| Memory Service                                                                                                                         | Future Qdrant                                                        | TBD                                             | Scoped semantic retrieval when approved                                                                                                                                                | Planned                                                                                                     |
| Approved Vio LLM callers                                                                                                               | Host Ollama                                                          | TCP 11434, HTTP                                 | Local deterministic client integration around Qwen                                                                                                                                     | Host-only service, no Kind route approved or activated                                                      |
| Workloads with an approved DNS-dependent path                                                                                          | `kube-system` CoreDNS                                                | UDP and TCP 53                                  | Resolve approved service destinations                                                                                                                                                  | Existing cluster dependency. Per-workload egress rules remain deployment-specific                           |
| Disposable fixture `allowed`, `denied` ServiceAccounts                                                                                 | `vio-ambient-test/destination`, `test-waypoint`                      | Backend TCP 8080, HBONE TCP 15008               | Synthetic tests only. Exact POST at waypoint                                                                                                                                           | Verified and removed                                                                                        |
| Disposable `vio-ambient-test/test-waypoint`                                                                                            | `istio-system/istiod`                                                | TCP 15012, TLS                                  | Discovery and CA requests. Token audience `istio-ca`                                                                                                                                   | Verified narrow temporary rule, removed after test                                                          |

See [internal API contracts](../../docs/internal-api-contracts.md),
[database ownership](../../docs/database-security.md), and
[OPA decisions](../opa/README.md) for the authoritative contracts. The
matrix preserves the existing ownership and authorization boundaries.
Other routes, service port bindings, final A2A and worker authentication,
health dependencies, exact caller paths and per-service NetworkPolicies
must be reviewed before production namespace default-deny or enrollment.

## Policy evaluation and bypass boundary

A selector attaches Layer 4 policy to ztunnel for selected workload Pods.
The isolated namespace's empty ALLOW policy has no matching rules, so
traffic needs an applicable ALLOW rule. Applicable ALLOW policies are
additive. A matching DENY takes precedence. The ServiceAccount grant
matches the authenticated principal and backend port. Methods and paths
belong at the waypoint, where a Service `targetRefs` attaches HTTP policy.

```text
Enrolled caller -> Calico and source ztunnel -> Service waypoint (HBONE)
  -> HTTP method/path and original authenticated principal check
  -> destination ztunnel (HBONE; authenticates waypoint)
  -> backend HTTP

Direct/headless/unenrolled Service route -> destination ztunnel -> DENY
```

Label only the intended Service with `istio.io/use-waypoint`. A Service
waypoint does not intercept all Pod-addressed traffic, and the same backend
can have multiple Service addresses. The backend has an explicit DENY for
every non-waypoint principal and an ALLOW scoped to the waypoint principal
and backend port. This retains the deny even if an unrelated ALLOW is added.
The waypoint itself sees the original authenticated caller. The backend's
ztunnel sees the waypoint. Application code obtains no trustworthy caller
identity from an arbitrary forwarded header. Keep TokenReview, assignment,
JWT and OPA checks at their existing boundaries. Kubernetes node probes
are a separate trusted infrastructure path and require no application allow
rule. [Istio Layer 4 policy](https://istio.io/latest/docs/ambient/usage/l4-policy/) ·
[Waypoint Layer 7 policy](https://istio.io/latest/docs/ambient/usage/l7-features/)

## Reproduce the fixture

Only use the existing Kind context after verifying mesh readiness and
ensuring the fixture namespace and temporary policy names are unused.
The only new cluster-wide prerequisite was the official Gateway API
v1.6.1 Standard release. There were no pre-existing Gateway API CRDs.
Istio accepted the `istio-waypoint` GatewayClass with controller
`istio.io/mesh-controller`. Shared resources must be checked for version
and compatibility before any future upgrade. [Istio supported Gateway API versions](https://istio.io/latest/docs/releases/supported-releases/) ·
[Gateway API release](https://github.com/kubernetes-sigs/gateway-api/releases/tag/v1.6.1)

```sh
kube() { kubectl --context kind-security-lab "$@"; }
kube get crd -o name
# Only if the prerequisite is absent and the intended context is verified.
curl -fsSL https://github.com/kubernetes-sigs/gateway-api/releases/download/v1.6.1/standard-install.yaml -o gateway-api-v1.6.1.yaml
printf '%s  %s\n' 24d931f22abd8e40c973264319ead7cfa09d0fb7716b7ab1ee2ff174cb063a73 gateway-api-v1.6.1.yaml | shasum -a 256 -c
kube apply --server-side --dry-run=server -f gateway-api-v1.6.1.yaml
kube apply --server-side -f gateway-api-v1.6.1.yaml
kube get gatewayclass istio-waypoint

fixture=infrastructure/istio/tests
phase=$fixture/waypoint
kube create -f "$fixture/workloads.yaml" -f "$fixture/mtls-clients.yaml"
kube create -f "$fixture/network.yaml" -f "$fixture/hbone.yaml" -f "$fixture/mtls-network.yaml"
kube apply -f "$fixture/mtls-strict.yaml"
kube -n vio-ambient-test wait --for=condition=Ready pod --all --timeout=90s
kube label ns vio-ambient-test istio.io/dataplane-mode=ambient
istioctl ztunnel-config workloads --context kind-security-lab
istioctl ztunnel-config certificates --context kind-security-lab
# Wait for HBONE enrollment and the effective STRICT policy.
bash "$phase/check.sh" setup-endpoints
bash "$phase/check.sh" baseline
kube apply -f "$phase/default-deny.yaml"
# Inspect policy propagation before each next request group.
istioctl ztunnel-config policies --context kind-security-lab
bash "$phase/check.sh" default-deny
kube apply -f "$phase/allow-client.yaml"
bash "$phase/check.sh" l4
bash "$fixture/check-connectivity.sh"

kube apply -f "$phase/network.yaml" -f "$phase/gateway.yaml"
kube -n vio-ambient-test wait --for=condition=Programmed gateway/test-waypoint --timeout=90s
kube -n vio-ambient-test rollout status deploy/test-waypoint --timeout=90s
kube apply -f "$phase/http-policy.yaml" -f "$phase/waypoint-only.yaml"
kube -n vio-ambient-test delete authorizationpolicy allow-client
kube apply -f "$phase/addresses.yaml"
istioctl ztunnel-config services --context kind-security-lab
bash "$phase/check.sh" waypoint
kube -n istio-system logs ds/ztunnel --since=5m | grep vio-ambient-test
```

The temporary CRD prerequisite is retained for the approved later waypoint
work. Only the test namespace and one test-specific Istiod ingress
NetworkPolicy are removed after verification.

## Results and limits

Both enrolled ServiceAccounts reached the strict destination before
workload authorization. With namespace default-deny neither could connect.
The exact L4 grant restored the permitted account over DNS, ClusterIP and
Pod IP. The other enrolled account remained denied even with a forged
identity header. The plaintext client failed in all STRICT phases. The
existing Calico-denied Pod and isolated OPA failed the original network
regression checks. The fixture had one application listener on port 8080,
so the alternate destination-port restriction is declarative only.

The waypoint was Programmed and Ready on the single node. Its ServiceAccount
was `test-waypoint`, with SPIFFE identity
`spiffe://cluster.local/ns/vio-ambient-test/sa/test-waypoint`. It ran one
Istio 1.32.2 distroless proxy (UID and GID 1337), under restricted Pod
Security with dropped capabilities, no privilege escalation, read-only
root filesystem, token automount disabled and only its projected
`istio-ca` credential. No application Pods received private keys,
sidecars or tokens. The waypoint account could not read Secrets or create
Jobs or TokenReviews. The OPA-specific staged resources passed server-side
dry-run, including the Service enrollment patch.

| Live probe                                                                                                                         | Result                                                                               |
| ---------------------------------------------------------------------------------------------------------------------------------- | ------------------------------------------------------------------------------------ |
| Authorized POST with synthetic JSON to exact evaluation path via Service DNS and ClusterIP                                         | HTTP 200. Backend ztunnel logged the waypoint principal                              |
| Other authenticated account with forged caller identity header                                                                     | HTTP 403                                                                             |
| GET on the permitted endpoint, POST to other evaluation, policy modification, data access or unmatched root                        | HTTP 403                                                                             |
| Duplicate slash or encoded separator                                                                                               | HTTP 403                                                                             |
| Encoded unreserved letter, dot segment and query on permitted route                                                                | HTTP 200. These forms are normalized to the allowed path or ignored by path matching |
| Authorized, unauthorized enrolled and non-mesh clients via direct Pod IP, alternate ClusterIP and headless DNS resolving to Pod IP | All denied. Backend logs identified the waypoint-only DENY                           |
| Kubelet probe against backend HTTP                                                                                                 | Readiness remained available inside the separate node health-check boundary          |

An exact path means a normalized path, so production OPA still needs
independent checking of its method, path, query and body contract. The
static fixture does not verify OPA-specific parsing or prove coverage of
untested path variants, node-originated traffic, cross-node traffic or
future Service types. Requests came only from synthetic test Pods.

Waypoint requests were 100m CPU / 128 MiB and limits 500m CPU / 256 MiB.
One kubelet sample measured 2.09m CPU and 34.3 MiB working set. The proxy
started without a restart after its image pull. Do not extrapolate this
single-node sample to concurrent scans.

## Staged OPA configuration and rollback

The [OPA waypoint Kustomization](opa-waypoint/kustomization.yaml) is
standalone. No live `opa-waypoint` or application ALLOW is installed.
The [Service enrollment patch](opa-waypoint/service-enrollment.yaml)
labels only the existing `vio-platform/vio-opa` Service. It remains outside
the active Kind overlay. The selector for `app.kubernetes.io/name: vio-opa`
permits only `vio-platform/opa-waypoint` on backend 8181, with explicit
non-waypoint DENY. The attached HTTP policy initially allows no operations.
The existing Calico isolation and OPA health-only HTTP authorization stay in
place. Activation requires explicit per-caller network and HTTP permissions,
live probe review, and independent OPA management API protections in 4.6.4.

For the disposable test, drop the Service enrollment and remove the waypoint
while the backend deny is still active. Then remove fixture authorization
and unenroll while CNI and ztunnel are running. Check redirection cleanup
before deleting the fixture. Always remove the separate Istiod ingress
rule. Retain the shared Gateway API CRDs and Istio infrastructure.

```sh
kube -n vio-ambient-test label service destination istio.io/use-waypoint-
kube -n vio-ambient-test delete gateway test-waypoint
kube delete -f "$phase/network.yaml"
kube -n vio-ambient-test delete authorizationpolicy --all
kube -n vio-ambient-test delete peerauthentication default
kube label ns vio-ambient-test istio.io/dataplane-mode-
istioctl ztunnel-config workloads --context kind-security-lab
kube -n vio-ambient-test get pods -o json |
  jq -e 'all(.items[]; (.metadata.annotations["ambient.istio.io/redirection"] // "") != "enabled")'
bash "$fixture/check-connectivity.sh"
kube delete ns vio-ambient-test
kube get tigerastatus
```
