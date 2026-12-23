# Secure OPA decision traffic on Kind

Module 4.6.4 activates the existing OPA waypoint for the OPA Service on
`kind-security-lab` only. The verified single-node ARM64 cluster runs
Kubernetes 1.37.0, Istio 1.32.2, Gateway API v1.6.1 Standard, Calico 3.33.1
and OPA 1.23.3. Istio's configured trust domain is `cluster.local`.

## Caller and route inventory

The Service is ClusterIP only on TCP 8181. The waypoint accepts the fixed
authority `vio-opa.vio-platform.svc.cluster.local` with or without its
explicit port. It authorizes each exact POST route separately.

| Caller namespace | Caller ServiceAccount      | Method and decision path                         | Use                                                                          |
| ---------------- | -------------------------- | ------------------------------------------------ | ---------------------------------------------------------------------------- |
| `vio-platform`   | `workload-identity-issuer` | `POST /v1/data/vio/credential_issuance/decision` | Decides whether a verified request may receive a scoped credential           |
| `vio-platform`   | `tool-gateway`             | `POST /v1/data/vio/operation/decision`           | Evaluates a verified operation and its current authority                     |
| `vio-platform`   | `tool-gateway`             | `POST /v1/data/vio/a2a/decision`                 | Evaluates A2A requests. Rego denies these pending exact delegation contracts |
| `vio-app`        | `api-gateway`              | `POST /v1/data/vio/api/decision`                 | Evaluates bootstrap proof verification and the read-only scope route         |
| `vio-app`        | `orchestrator-agent`       | `POST /v1/data/vio/api/decision`                 | Independent initiation policy, with trusted context in fixtures              |
| Node kubelet     | Node probe                 | `GET /health/live`, `GET /health/ready`          | Separate probe path only                                                     |

No other receiving workload has an approved API decision contract to
activate here. The rules grant transport to ask for a decision. Rego
independently checks workload, requested action, resource and authority.
The input is a closed `{"input":{"category":"…","context":{…}}}` envelope.
The enforcement point constructs it from deterministic request validation,
TokenReview or verified JWT claims, and the independently verified scan,
assignment and snapshot facts relevant to that category. The [OPA policy
contracts](../../opa/README.md#decision-interface) define each shape.

```text
PEP sends an HTTP POST with JSON on the canonical Service address
  -> source ztunnel sends authenticated HBONE to opa-waypoint, TCP 15008
  -> waypoint checks original SPIFFE principal, authority, method and path
  -> OPA backend ztunnel accepts the waypoint SPIFFE identity alone
  -> OPA HTTP guard checks method, decision path and empty query parameters
  -> Rego returns a bounded policy decision to the PEP
```

HBONE is encrypted between proxies. The process-facing hop is HTTP.
Applications receive no authenticated caller identity in forwarded headers.
OPA trusts the deployed waypoint for transport access. Node and Kubernetes
control-plane administrators retain privileged access. Keep node access,
pod creation, Pod label changes and ServiceAccount use under trusted
deployment administration. Neither an OPA HTTP response nor any mesh
identity grants scan permissions by itself.

The targetRef HTTP policies use an empty ALLOW baseline and four scoped
rules. Destination selector policies deny non-waypoint principals and allow
the waypoint only on backend TCP 8181. Calico retains the OPA ingress and
egress deny-all baseline, with an additive waypoint ingress exception on
TCP 15008. The waypoint has precise ingress from named caller Pod labels,
and egress for OPA HBONE, Istiod TCP 15012 and CoreDNS TCP/UDP 53. The
Istiod ingress exception selects only this waypoint. Calico labels are
network selectors. Istio authenticates the actual ServiceAccount.
`vio-app` and `vio-platform` have namespace STRICT for enrollment. This
overlay creates no blanket namespace network grant or default-deny for
unrelated future workloads. `vio-workers` and data remain unenrolled.

OPA's separate HTTP policy allows the exact decision routes and node probes
only. Query parameters, including `explain` and `metrics`, are denied at
OPA because Istio path rules disregard the query string. The tested
percent-encoded unreserved character normalized to the same authorized
route. Encoded separators and double slashes were rejected. Policy and
data writes, arbitrary queries, metrics, configuration and diagnostics
remain unavailable to workload callers. Kustomize creates immutable,
content-hashed ConfigMaps and rolls the deployment on policy changes.
Mounts stay read-only. Deployment administrators update policy via reviewed
files and the same rollout, with no in-app policy writes.

The prepared issuer client uses that fixed Service and path, a 3-second
deadline covering the response body, a 4 KiB response cap, no redirects,
and a closed JSON result contract. Only a valid `allow: true` can be bound
to an evaluated request. It generates a safe correlation UUID and
validates OPA's decision ID when supplied. Decision logging, audit binding
and runtime use by PEPs are separate. Credentials and hashes stay out of
policy input. No previous allow is cached as a fallback. Endpoint
unavailability and invalid responses deny. The module adds no issuance
route or operation handler.

## Rollout and verification

Verify the context, that Istio and Calico are healthy, that the current OPA
Service is isolated and that the two Vio namespaces have no other workload
dependencies that could be disrupted by STRICT. Apply the destination guards
before opening the OPA HTTP decision routes.

```sh
kube() { kubectl --context kind-security-lab "$@"; }
kube apply --server-side --dry-run=server -k infrastructure/istio/opa-mesh
kube apply -k infrastructure/istio/opa-waypoint
kube apply -k infrastructure/istio/strict
kube apply -f infrastructure/istio/opa-mesh/http-decisions.yaml
kube label ns vio-app vio-platform istio.io/dataplane-mode=ambient
kube apply -f infrastructure/istio/opa-mesh/network.yaml
kube -n vio-platform wait --for=condition=Programmed gateway/opa-waypoint --timeout=90s
kube -n vio-platform rollout status deploy/opa-waypoint --timeout=90s
kube apply -k infrastructure/istio/opa-mesh
kube -n vio-platform rollout status deploy/vio-opa --timeout=90s
bash infrastructure/opa/tests/verify-mesh.sh
```

The probe script temporarily uses the named Vio ServiceAccounts with
automatic token mounts disabled and synthetic policy inputs. It removes its
labelled Pods, Services and NetworkPolicies. Use it only in the intended
local Kind context. Checks cover allows and denials on the real routes,
wrong ServiceAccount with a network-allowed label and untrusted identity
header, wrong method and authority, management and diagnostic routes,
unenrolled caller, Calico isolation, direct Pod IP, alternate ClusterIP
and alternate port, and headless DNS. A temporary Calico rule restricted to one disposable probe
allowed its HBONE leg to the backend. The backend ztunnel still denied that
request and logged the waypoint-only rule. The rule was removed with the
fixtures. Native Rego tests passed 113/113, with 100% reported line coverage.
The isolated loopback TLS regression passed independently. See [native tests](../../opa/tests)
and [issuer tests](../../../apps/workload-identity-issuer/test/opa-decision.spec.ts)
for policy shape and fail-closed response cases. Same-node testing is the
limit of this one-node cluster. Both deployments were ready without restart.
A kubelet sample during the probes showed about 3m CPU and 111 MiB working
set for the waypoint and 1.2m CPU and 16 MiB for OPA. This sample is not a
load test.

## Rollback

Close the backend waypoint ingress exception first, then restore the
health-only OPA deployment and wait for readiness. Remove the Service's
waypoint label and the overlay's dedicated resources. Remove namespace
enrollment only if it was added for this rollout and no later module
depends on it. Keep the Istio data plane running during unenrollment.

```sh
kube -n vio-platform delete networkpolicy opa-waypoint-to-backend
kube apply -k infrastructure/opa
kube -n vio-platform rollout status deploy/vio-opa --timeout=90s
kube -n vio-platform label svc vio-opa istio.io/use-waypoint-
kube delete -f infrastructure/istio/opa-mesh/http-decisions.yaml
kube delete -f infrastructure/istio/opa-mesh/network.yaml --ignore-not-found
kube delete -k infrastructure/istio/opa-waypoint
# If this rollout is still the sole reason for enrollment and STRICT:
kube label ns vio-app vio-platform istio.io/dataplane-mode-
kube delete -k infrastructure/istio/strict
```

Recheck the OPA health-only guard, the blocked workload paths, and the
absence of the waypoint. Preserve Calico, Istio infrastructure and shared
Gateway API resources.
