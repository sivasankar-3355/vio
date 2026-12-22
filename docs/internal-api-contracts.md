# Internal scan API contracts

Module 3.5 prepares the request and response shapes for the API Gateway's existing ownership of scan scope and lifecycle. The paths below are proposals under [Architecture v1.0](../ARCHITECTURE.md). The public Gateway mounts only its public scan and findings routes and makes no Orchestrator calls. Module 4.6.5 adds one opt-in private listener for assignment verification. All other protected routes remain unmounted.

## Contract inventory

| Operation | Receiver and proposed path | Request | Successful response |
| --- | --- | --- | --- |
| Read authoritative scan scope | API Gateway · `GET /internal/v1/scans/:scanId/scope` | Validated path UUID. No body or query. | `AuthoritativeScanScopeResponse` with `scanId`, canonical `repository`, maximum `allowedActions`, current `status` and optional `snapshot`. |
| Request lifecycle transition | API Gateway · `POST /internal/v1/scans/:scanId/transitions` | Path UUID and `ScanTransitionRequest` containing only `expected` and `next` status. | `ScanTransitionResponse` containing `scanId` and resulting `status`. |
| Request verified snapshot binding | API Gateway · `POST /internal/v1/scans/:scanId/snapshot` | Path UUID and `SnapshotBindingRequest` with `checkoutExecutionId`, `commitSha` and `artifactId`. | `SnapshotBindingResponse` containing `scanId` and the authoritative `snapshot`. |
| Verify assignment for issuance | API Gateway · `POST /internal/v1/scans/:scanId/assignment/verify` | Path UUID. Strict body with `workloadId` from the issuer’s TokenReview and `assignmentCredential` from the same token request. | `VerifiedScanAssignment` with `assignmentId`, `workloadId`, `assignmentExpiresAt`, current scan status, scan ID, canonical repository, allowed actions and optional snapshot. |
| Check current assignment at operation and dispatch | Existing authoritative scan access, enforcement contract deferred | Authenticated workload, scan and assignment IDs with the relevant operation or execution authorization. | Current eligible assignment and scope. The original assignment credential is excluded. |
| Initiate assessment | Orchestrator · API Gateway initiates directly. Candidate path `POST /internal/v1/scans/initiate`. | `ScanAssignmentHandoff` extends the proposed scan-ID-only initiation shape with `assignmentCredential` and `assignmentExpiresAt`. The existing scan-ID DTO remains a separate contract. | Acknowledgement and retry semantics will be defined before activation. An acknowledgement will establish task acceptance only. |

All proposed JSON bodies and responses have closed shapes. IDs use lowercase UUID v4. New bindings use the UUID issued by artifact metadata and a full lowercase 40-hex Git commit. The scope projection preserves the existing bounded, printable opaque artifact reference format for stored scan records. The artifact reference never acts as proof of access. Requests reject additional fields, including MongoDB operators, timestamps, scope overrides, unexpected credential fields and caller assertions about artifact validation. The DTOs and Zod validators prepare wire handling. The protected receiver must still validate endpoint context and independently enforce authorization.

The internal error contract uses `{ error: { code, message, requestId } }`. The server chooses the code and its fixed safe message from `INTERNAL_API_ERRORS` and generates the correlation ID. Future handlers must map authentication, authorization, validation, stale state and dependency failures without forwarding exception text or revealing resource existence before authorization permits it. Unknown protected paths continue to receive the public routing error. See the [Gateway implementation guide](../apps/api/README.md#internal-api-preparation).

## Enforcement and workload permissions

The current `/api/v1` routes retain trusted-local access behavior. They provide public projections such as repository URL, status and verified commit, and omit scope and artifact identifiers. A scan UUID, source IP, cluster membership, CORS behavior, path prefix or identity header confers no workload permissions.

Protected receivers must authenticate the actual workload, verify credential validity and receiver audience, bind any delegation to a verified actor and scan assignment, check service-specific operation permission, enforce applicable OPA authorization, and independently verify operation-specific prerequisites. This is the `api` authorization category. Existing agent-to-agent invocations and tool or worker operations keep their Tool Gateway enforcement paths.

| Caller | Scope or association read | Lifecycle request | Snapshot binding | Initiation |
| --- | --- | --- | --- | --- |
| Workload Identity Issuer | Eligible issuance only, with independently verified requester and assignment | — | — | — |
| Tool Gateway | Current scope required for operation authorization | — | — | — |
| Worker Dispatcher | Scope and snapshot required to independently verify a particular approved execution | — | — | — |
| Orchestrator | Its assigned scan context | Specific permitted transitions under current-state policy | — | — |
| Finding Processing | Scan and repository association required for an authorized checkout result | — | Request a binding after independent validation | — |
| API Gateway | Owns authoritative scope locally | Owns validation and writes | Owns validation and writes | Initiate its authorized scan on the Orchestrator |
| Other agents and workers | — | — | — | — |

A dash indicates no grant under these contracts. Scope reads must expose only the portion necessary for the caller’s verified operation. The full projection is the upper bound. The final per-workload response views and policy actions belong to authorization implementation. Workers use the separately approved Finding Processing artifact and results boundary.

### Prevent confused deputy and stale authority

Derive the effective subject from verified credentials, and obtain scan assignment and delegation evidence from trusted state. Bind the audience, resource, repository, snapshot when required, and requested operation to that same verified context. A request body, agent-supplied scan ID or cached scope response cannot broaden the receiver's authority. Emit attributable audit events through the established audit boundary when available, using safe correlation and excluding credentials.

Recheck current lifecycle, applicable assignment, and execution or artifact references at the authorization boundary. Preserve expected-state predicates at writes. A stale proposal or previous allow decision cannot authorize a new state change. If a prerequisite or its authoritative source becomes unavailable, deny access and make no protected change.

## Lifecycle and snapshot prerequisites

- **Lifecycle.** Reuse the Gateway's current lifecycle table and atomic conditional repository update by scan ID and expected status. The request prepares a specific transition. The permit must also cover that transition under current state, assignment and operation policy. Rechecking a target already recorded may support idempotent replies to an authorized retry. It cannot establish which caller caused the transition. Timestamps remain server-owned.
- **Completion.** Require independently verified execution state, mandatory initialization and applicable baseline and planned scanner coverage, and applicable Finding Processing result state. Completed scans require all required steps to succeed. Partial completion requires usable processed results and recorded coverage gaps. Failed, timed-out and skipped checks are not successful coverage. An agent assertion alone cannot establish completion or partial completion. The execution and result evidence process is deferred.
- **Snapshot.** Verify that the authorized caller and current scan are eligible for binding, and that the independently verified checkout execution is the approved repository checkout for the same scan and canonical repository. Resolve the artifact through trusted Finding Processing metadata. Require an available, still-eligible repository snapshot associated with that checkout and scan, validated integrity and a verified commit matching the requested pair. A request's IDs and commit are references to verify. Reuse the existing structural checkout association check as part of the future evidence path.
- **Write semantics.** Once verification is available, the Gateway will atomically bind the commit and artifact with a scan and eligible-state predicate that also requires the snapshot to be absent. An identical authorized retry may return the existing binding without writing. A different commit or artifact conflicts and cannot replace it. Module 7 implements checkout-backed verification and the conditional binding write. No additional database grants are introduced by these contracts.

## Bootstrap and assignment

The Workload Identity Issuer uses developer-approved Kubernetes projected ServiceAccount credentials and Kubernetes TokenReview for bootstrap. The API Gateway can verify the Issuer before the Issuer issues scan-scoped JWTs. Module 4.1 prepares the reviewer permissions and validates the trust mechanism. Module 4.3 prepares trusted assignment verification. Network activation still requires authorized authenticated TLS transport. See [Kubernetes workload identity bootstrap](workload-identity-bootstrap.md).

Before issuing a token, independently verify the authenticated requester and any delegated actor, trusted assignment for the scan, current lifecycle, permitted workload operations, requested audience, and API-owned canonical repository scope and any required snapshot. OPA evaluates the `credential_issuance` decision using shared workload permissions and current authoritative scan context. The effective grant is the intersection of those permissions and verified scan scope. The [issuer foundation](../apps/workload-identity-issuer/README.md) describes the request contract and token shape. Deterministic code derives the grant. A shared workload identity alone cannot isolate active scans from compromise of that workload process. The [scan assignment guide](scan-assignment.md) documents the prepared proof, lifecycle and deferred controls.

## Initiation and client requirements

The API Gateway creates authoritative scope and will send the server-generated scan ID and its matching assignment credential and expiry in the authenticated initiation handoff. The Orchestrator verifies the API identity, request audience, assignment and current state before accepting work. It retrieves trusted task context through authorized scope access. Initial task handling and credential acquisition are deterministic. Scope and permitted operations cannot be expanded by the Orchestrator. Raw credentials stay outside model prompts, outputs and logs.

Future clients use fixed trusted destinations, bounded connect and response timeouts, bounded retries, disabled or explicitly constrained redirects, validated response schemas and associations, and credentials intended for the receiver's audience. There are no user-selected service base URLs or unrestricted forwarding. Retries of mutations require defined idempotency and conflict behavior. Record only safe error codes and correlation data. The [OPA decision contract](../infrastructure/opa/README.md#internal-api-and-a2a) now covers entry to the bootstrap-authenticated assignment verification handler. Module 4.6.5 wires the [private assignment verifier and issuer client](../infrastructure/istio/assignment-mesh/README.md) and verifies them on Kind fixtures. Delegation, downstream assignment checks and initiation acknowledgement remain deferred.
