# Centralized OPA authorization

Module 4.5 deploys the official OPA runtime in isolated Kind mode and implements the four policy decisions in [Architecture v1.0](../../ARCHITECTURE.md). OPA is the policy decision point (PDP). The Workload Identity Issuer enforces credential issuance decisions, the Tool Gateway enforces operation and A2A decisions, and receiving services enforce API decisions. OPA does not authenticate original workload credentials, retrieve authority records, sign JWTs, forward requests, or execute operations. Kubernetes admission is a separate boundary.

## Policies and permission data

The Rego v1 packages live in `policies/`. `common.rego` defines closed shapes, exact permission matching, ID and repository consistency, authoritative scope, verified snapshot shape, assignment expiry using OPA time, and eligible scan states. Separate `credential_issuance.rego`, `operation.rego`, `api.rego` and `a2a.rego` documents expose the decisions. `http_authz.rego` controls OPA's own HTTP API. `health.rego` checks that the expected decision documents and permission data are loaded. Native tests and REST test fixtures stay in `tests/` and outside the Kubernetes ConfigMap.

| Category                           | Authenticated workload     | Destination and audience           | Action grants                                                                                      |
| ---------------------------------- | -------------------------- | ---------------------------------- | -------------------------------------------------------------------------------------------------- |
| `credential_issuance`, `operation` | `orchestrator`             | `tool-gateway`, `vio-tool-gateway` | `repository-checkout`, `sast`, `sca`, `secrets`, `api-security`, `container`, `iac`, `ai-security` |
| `api`                              | `workload-identity-issuer` | `api`, `vio-api-gateway`           | `POST /internal/v1/scans/:scanId/assignment/verify`                                                |
| `a2a`                              | No grants                  | No grants                          | No grants                                                                                          |

`permissions.json` contains separate exact category, identity, action, destination and audience tuples for these grants. Arrays of interchangeable audiences and actions are not used. The file contains static rules only. Current scan, assignment and resource state always come from the enforcing service's authoritative sources. The issuer and Tool Gateway retain structural validation and authentication but have no duplicate OPA workload grant table.

## Decision interface

Each authorized OPA client will POST to the fixed `/v1/data/vio/<category>/decision` path using `{"input":{"category":"<category>","context":{...}}}`. Both the envelope and the applicable context shapes are closed. A missing or mismatched category on a known entrypoint produces a deny. An unknown path is never an authorization grant. Decisions contain exactly `{"allow":true,"reasonCode":"ALLOWED"}` or `{"allow":false,"reasonCode":"DENIED"}`. They never echo context. HTTP 200 only indicates the request reached OPA and returned an evaluation response. The PEP must validate the `result` object before using it.

The input is built by the PEP from verified identity and independently acquired state. Workload requests must never be forwarded wholesale. Rego can verify structure and equality. It cannot tell whether a service checked a credential or owns the facts it supplied. Exclude raw JWTs, assignment credentials and hashes, Kubernetes bearer tokens, signing keys, repository contents, raw operation arguments, and caller claims about identity or policy decisions.

### Credential issuance

The issuer starts with TokenReview and a successful authenticated API Gateway verification of the exact request's scan and assignment credential. The PEP uses the established prepared issuance DTO and adds the requested `scanId` for OPA's independent association check.

| Context field                  | Trusted source                                                                                                                                                                 |
| ------------------------------ | ------------------------------------------------------------------------------------------------------------------------------------------------------------------------------ |
| `workloadId`                   | Issuer's TokenReview-derived workload identity                                                                                                                                 |
| `scanId`, `action`, `audience` | Strict token request, treated as operation selectors                                                                                                                           |
| `assignmentStatus`             | `ACTIVE` only after the Gateway's verification succeeds                                                                                                                        |
| `assignment`                   | Validated `VerifiedScanAssignment`, containing `scanId`, `assignmentId`, `workloadId`, `assignmentExpiresAt`, `status`, `repository`, `allowedActions` and optional `snapshot` |

The policy checks the exact grant and binds the requested scan, verified assignment, workload, active expiry and current scope. It uses the same checkout and scanner eligibility rules as operation policy. It does not issue a broader scope or any credential. The issuer must bind an explicit allow to the exact in-flight validated input using its existing decision receipt contract. The signer uses only the single authorized request, the verified assignment and authoritative repository or snapshot. An allow here does not authorize operation execution.

### Operation

| Context field        | Trusted source                                                                                                                                                                                                                                |
| -------------------- | --------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------- |
| `credential`         | Module 4.4 `AuthenticatedWorkload` after verified signature, issuer, audience, lifetime and custom claims. Includes `workloadId`, `actor`, `audience`, `tokenId`, `issuedAt`, `expiresAt`, `scanId`, `assignmentId`, `targets` and `actions`. |
| `request`            | Strict `{scanId, action, target}` operation request accepted by the Tool Gateway's request-to-credential scope check                                                                                                                          |
| `scan`               | Current API Gateway `AuthoritativeScanScopeResponse` with `scanId`, `repository`, `status`, `allowedActions` and optional `snapshot`                                                                                                          |
| `assignment`         | Fresh API Gateway context projected to `{scanId, assignmentId, workloadId, status, expiresAt}`. The original proof is excluded.                                                                                                               |
| `terraformInventory` | For `iac` only. Verified deterministic discovery evidence projected to `{scanId, snapshot, terraformPresent}`, with a literal true only when trusted inventory for that exact snapshot establishes Terraform files.                           |

IDs are lowercase UUID v4. Assignment timestamps use UTC RFC 3339 with milliseconds. The JWT times are integer Unix seconds. OPA evaluates whether the assignment and JWT remain current using its own clock. It denies at expiry, including an expiry earlier than the JWT, without extending expiration for clock tolerance. It permits at most five seconds of future issuance skew and limits credentials to 300 seconds. `repository` has exactly `canonicalUrl`, `owner` and `repository`. The Gateway and receiver continue to apply the repository validator. OPA checks that the canonical URL is consistent with that closed identity. The target is `{repositoryUrl}` for checkout and `{repositoryUrl, snapshot}` for scanners. A `snapshot` contains a lowercase 40-hex `commitSha` and a bounded printable `artifactId`.

Checkout requires `INITIALIZING` without a bound snapshot. Scanners require `RUNNING` and the exact authoritative snapshot. The action must appear in the current scope, the signed single-action credential, and a registered permission tuple. The scan, repository, snapshot and assignment associations must match, even when the signature is valid. IaC remains denied without current scan- and snapshot-bound Terraform evidence. Later modules supply that evidence and gate execution registration, applicable scanner planning, validated artifact retrieval, execution idempotency, queueing and Dispatcher checks. Policy accepts no worker-type override, command, container image or Job spec.

### Internal API and A2A

The API Gateway uses independently authenticated TokenReview identity `{kind, workloadId, audience}` and a validated request `{destination, method, path, scanId}`. The Issuer can enter the assignment proof handler. The Tool Gateway can enter the separate read-only assignment scope handler. Each POST has an exact path and scan ID. The Gateway checks live assignment and scope after the permit. The Tool Gateway separately enforces the operation decision.

The Orchestrator's initiation decision uses independently verified Gateway identity for `vio-orchestrator`, the exact initiation POST, an `INITIALIZING` scan and a current, active, unexpired Orchestrator assignment for that scan. The Issuer bootstrap review authenticates the Gateway only. Operation and initiation clients reject unavailable or malformed decisions. [Receiver paths and deployment gates](../istio/receiving-mesh/README.md)

API-to-Orchestrator initiation, current-scope retrieval for other callers, lifecycle changes, snapshot binding, artifact and worker APIs, memory and audit endpoints remain denied. Their PEP contracts still need final delegation, identity and authority evidence. See the [internal API inventory](../../docs/internal-api-contracts.md) and [assignment design](../../docs/scan-assignment.md). The Orchestrator's approved future relationships with Repository Intelligence and Remediation remain in the architecture. A2A gives neither relationship a grant until exact action IDs, action-specific workflow prerequisites and authenticated downstream delegation are defined. Reverse invocations and arbitrary destinations have no grant. Receiving agents will enforce their own API decisions.

## Runtime and policy management

OPA **1.23.3** uses `docker.io/openpolicyagent/opa:1.23.3-static`, pinned to OCI index digest `sha256:897ef5d4b6620fdefbf24cc2bcb82d1fddc66d0f89235f4ca723710b722323a2`. The published index includes Linux ARM64 and AMD64. The selected image reports `linux/arm64`, Rego v1, entrypoint `/opa` and UID/GID `1000:1000`. Upstream commit is `709b0ad609bf523d997db014361069a2e2ba56c2`. Local native testing used the matching checksummed Darwin ARM64 binary. [OPA release](https://github.com/open-policy-agent/opa/releases/tag/v1.23.3) · [Official image](https://hub.docker.com/r/openpolicyagent/opa/tags).

The isolated Kind deployment runs one replica with read-only root and policy files, no capabilities or privilege escalation, RuntimeDefault seccomp, and both automatic ServiceAccount token mounting and service links disabled. It uses the existing `vio-platform/opa` account without application or Kubernetes grants. Resource requests are 50m CPU and 48 MiB memory. Limits are 500m and 128 MiB. The internal Service is ClusterIP only.

The OPA server runs with `--authorization=basic`. The base deployment uses a health-only HTTP guard for query-free GET requests to `/health/live` and `/health/ready`, and denies Pod ingress and egress. The Kind mesh overlay loads a supplemental guard for exact, query-free POST decision routes after deploying the waypoint and backend controls. Read-only mounts and the default-deny HTTP rules restrict policy and data management to the trusted Kubernetes deployment workflow. OPA receives no application credentials. Kubelet health probes use the Kubernetes node-to-Pod exception. Kubernetes administrators retain privileged control-plane access, including port-forward and deployment mutation. [OPA API security](https://www.openpolicyagent.org/docs/security) · [Kubernetes NetworkPolicy behavior](https://kubernetes.io/docs/concepts/services-networking/network-policies/).

The [secure OPA overlay](../istio/opa-mesh/README.md) records exact caller identities, decision routes, authenticated transport, Calico edges and rollout order. Module 4.6.4 verified the Service waypoint and the OPA HTTP guard on Kind. The separate loopback test uses disposable TLS trust to exercise the isolated base.

### Apply or update on Kind

Use the existing bootstrap base to provision the namespace and OPA account first. From the repository root, run the strict checks below before applying:

```sh
kubectl kustomize infrastructure/opa
kubectl --context kind-security-lab apply --dry-run=server -k infrastructure/opa
kubectl --context kind-security-lab apply -f infrastructure/opa/isolate.yaml
kubectl --context kind-security-lab apply -k infrastructure/opa
kubectl --context kind-security-lab -n vio-platform rollout status deployment/vio-opa
```

Trusted deployment administrators review the policy diff and increment `vio_permissions.revision` for policy or grant changes. Kustomize generates a content-hashed immutable ConfigMap. The Deployment loads explicit filenames once from the read-only mount. Changing the hash replaces the Pod. There is no runtime policy upload, watch/reload flag or remote bundle. Retain the previous immutable ConfigMap while rollback may be needed, then remove it only after checking references. Keep the source revision and ConfigMap name with deployment records for future audit correlation. With one replica, a restart or failed rollout can interrupt evaluation. The authorized clients must fail closed throughout.

## Validation

Use the matching OPA 1.23.3 CLI, curl, jq, Bash and OpenSSL. Run from the repository root:

```sh
opa fmt --fail infrastructure/opa
opa check --strict infrastructure/opa/policies infrastructure/opa/tests
opa test -v infrastructure/opa/policies infrastructure/opa/tests
opa test --coverage --format=json infrastructure/opa/policies infrastructure/opa/tests
opa eval -f raw -d infrastructure/opa/policies -d infrastructure/opa/tests/fixtures.rego \
  'data.vio.api.decision with input as {"category":"api","context":data.vio.tests.api}'
bash infrastructure/opa/tests/verify-runtime.sh
```

The REST test binds only to loopback and provisions and removes disposable certificates. It uses an additional test-only HTTP allowlist for exactly four decisions. It tests real allow/deny bodies, rejects test certificates with the wrong identity, rejects connections without a client certificate, and verifies denial of policy and data edits, unrestricted evaluation and diagnostics. The Kind deployment does not load the test rule or certificates.

Module 4.5 recorded 108 of 108 native cases passing, with 100% line coverage across 389 loaded policy and test lines. The final Kind rollout used `vio-opa-policies-g7t2b84kth`. Kubelet health checks and runtime mount inspection passed. An administrative port-forward verified HTTP 401 for decision, mutation and diagnostic paths. Separate disposable Pods under issuer, Tool Gateway and scanner identities could reach neither the Service nor Pod IP. Workspace formatting, lint, type checks, tests and builds passed. These results do not exercise production TLS or application policy enforcement.

## Fail-closed integration

Clients must use fixed destinations on authenticated mesh transport, bounded connection and evaluation time, strict response size and schema validation, and no redirect following. The issuer has a prepared client with these limits and a receipt bound to the evaluated context. Deny when OPA is unreachable, times out, returns a non-success HTTP status, evaluates unsuccessfully, yields an undefined or malformed result, sends an unknown reason code, or omits an explicit boolean `allow: true`. Never use a prior allow as a fallback. Report safe reason codes and deployment revisions without evaluating or logging raw credentials. Recheck current authority at the enforcement boundary and preserve conditional writes and dispatch checks. Policy evaluation and subsequent distributed effects are separate operations.

The Kind mesh grants decision transport to four documented ServiceAccounts. The operation receiver and Orchestrator initiation PEP were verified with Kind fixtures. Deployed key trust, a current-handoff resolver, A2A delegation, worker credentials, Dispatcher enforcement and authenticated audit delivery remain pending. Database roles and data ownership are unchanged.
