# Vio progress

See [ROADMAP.md](ROADMAP.md) for implementation order and [ARCHITECTURE.md](ARCHITECTURE.md) for the intended design.

| Module | Status | Deliverable |
| --- | --- | --- |
| 1.1 | Complete | Integrated Nx workspace with npm, strict TypeScript, and Nx Cloud disabled |
| 1.2 | Complete | Component placeholders and planned source dependency boundaries |
| 1.3 | Complete | Architecture v1.0 freeze, updated development instructions and roadmap, and workload identity issuer and finding processing placeholders |
| 1.4 | Complete | Standalone Angular dashboard with a violet and white theme |
| 1.5 | Complete | Express API Gateway foundation with health probes and local HTTP security controls |
| 1.6 | Complete | Nine Nx libraries, shared contracts, and enforced dependency boundaries |
| 1.7 | Complete | Workspace quality checks, environment conventions, and local CI workflow |
| 2.1 | Complete | Authenticated local MongoDB, reusable database library, and API Gateway lifecycle integration |
| 2.2 | Complete | Internal scan records, authoritative scope, lifecycle validation, and collection permissions |
| 2.3 | Complete | Separate execution authorization and state models, lifecycle validation, atomic claiming and collection permissions |
| 2.4 | Complete | Security finding and remediation recommendation contracts, storage and collection permissions |
| 2.5 | Complete | Repository snapshot association, artifact metadata lifecycle, and collection permissions |
| 2.6 | Complete | Append-only audit events, scan-scoped memory metadata and collection permissions |
| 2.7 | Complete | Consolidated database provisioning, strict BSON validators, index and role verification |
| 3.1 | Complete | Local scan creation endpoint and authoritative scope persistence |
| 3.2 | Complete | Local scan history and details endpoints |
| 3.3 | Complete | Authoritative lifecycle and pending scan cancellation |
| 3.4 | Complete | Scan-specific and global findings with bounded remediation retrieval |
| 3.5 | Complete | Internal scan API DTOs, runtime validation and disabled transport boundaries |
| 3.6 | Complete | API security regression suite, strict scan creation query validation and OWASP coverage inventory |
| 4.1 | Complete | Kubernetes ServiceAccount bootstrap, TokenReview client and verified local RBAC |
| 4.2 | Complete | Workload Identity Issuer foundation, operation-scoped RS256 signing, public JWKS and verified local key provisioning |
| 4.3 | Complete | Trusted scan assignment persistence, revocation and assignment-aware operation credentials |
| 4.4 | Complete | Tool Gateway RS256 verification, trusted JWKS cache, strict request scope checks and unmounted middleware |
| 4.5 | Complete | Centralized Rego policies, verified isolated ARM64 Kind OPA deployment, and HTTP management restrictions |
| 4.6.1 | Complete | Istio Ambient installed on local Kind with verified Calico coexistence and disposable traffic tests |
| 4.6.2 | Complete | Verified workload certificate identity and STRICT mTLS on isolated Kind workloads. Vio namespace policies staged |
| 4.6.3 | Complete | Verified isolated Layer 4 and waypoint HTTP policy, including direct and alternate address denial. OPA waypoint staged |
| 4.6.4 | Complete | Verified the OPA decision-only waypoint and backend transport restrictions on Kind, with a fail-closed issuer client ready for integration |
| Remaining 4–17 | Pending | Scan-scoped workload authorization through end-to-end security testing and threat model validation |

Modules 1–3 and Modules 4.1–4.6.4 are complete. Module 4.6.5 is next.

## Secure OPA integration

- Reverified the existing single-node ARM64 `kind-security-lab`, Kubernetes 1.37.0, Istio 1.32.2, Gateway API 1.6.1 Standard, Calico 3.33.1 and OPA 1.23.3. Applied STRICT in the enrolled Vio application and platform namespaces, and programmed one selective waypoint for the OPA ClusterIP Service. The workers and data paths remain unenrolled. Existing Pod Security settings and workload ServiceAccount privileges remain unchanged.
- Verified three named ServiceAccounts can reach only their approved POST routes. The live OPA returned allows for valid issuance, operation and API fixtures, and explicit Rego denies for A2A, mismatched scan and malformed input. Wrong identities, methods and authority, management and mutation requests were rejected at the waypoint. OPA independently rejected diagnostic query parameters. The permitted encoded unreserved character normalized to the same route. The encoded separator and double slash were rejected.
- Verified that plaintext, Calico-isolated clients, direct Pod IP, alternate ClusterIP and port, and headless DNS could not reach OPA. With a temporary HBONE exception scoped to one disposable probe, ztunnel independently logged the backend waypoint-only denial. All fixtures and their exceptions were removed. Both OPA and the waypoint remained ready. The waypoint requests 100m CPU and 128 MiB, with limits of 500m and 256 MiB.
- Added the issuer's unmounted fixed-path client. It validates the result and optional decision UUID, caps the body at 4 KiB, uses a three-second deadline, and denies missing context, transport failure, timeout and malformed results. The issuer sends only projected trusted policy facts. No credentials were issued or Jobs launched. Live assignment and PEP wiring, additional service client composition, audit binding and A2A delegation remain pending.
- Server dry-run, native Rego validation and tests (113/113, 100% reported line coverage), isolated TLS REST tests, and actual Kind requests passed. Workspace lint, types, build and tests passed, including 13 new issuer tests and 228 standalone tests. The npm high/critical gate passed with eight low and five moderate advisories. [Caller matrix, checks and rollback](infrastructure/istio/opa-mesh/README.md)

## Istio Ambient authorization and waypoint enforcement

- Reverified Istio 1.32.2 and Calico 3.33.1 on the existing single-node ARM64 Kind cluster. Re-established STRICT and verified the current fixture's workload certificate identities in trust domain `cluster.local`. Installed the official checksum-verified Gateway API v1.6.1 Standard bundle after confirming that no prior Gateway API CRDs existed. Istio accepted the waypoint GatewayClass.
- Both enrolled fixture identities passed the STRICT baseline, failed namespace default-deny, and only the named ServiceAccount passed the subsequent Layer 4 allow. Forged identity headers had no effect. Plaintext, the Calico-denied client, and access to isolated OPA remained blocked in their respective tests.
- The test waypoint reached Programmed and Ready under restricted Pod Security. Authorized POST evaluation passed, whereas the wrong identity, method, forbidden paths and unmatched paths returned HTTP 403. Duplicate and encoded separators were denied. A normalized unreserved character and dot segment, plus the allowed path with a query, reached the test backend. Destination ztunnel explicitly rejected Pod IP, alternate ClusterIP and headless DNS paths for mesh and non-mesh probes, while the kubelet HTTP readiness check still passed.
- Waypoint requests and limits were 100m/500m CPU and 128/256 MiB memory. The kubelet sample was 2.09m CPU and 34.3 MiB working set. Removed the fixture and its temporary Istiod ingress policy after verifying redirection cleanup and baseline reachability. The Gateway API prerequisite remains installed. Calico remained healthy, production Vio configuration snapshots matched, and Istio analysis found no issues.
- Server-side dry-run passed for the standalone OPA waypoint, Service-only enrollment patch and destination policies. No production namespaces were enrolled or authorized. The live OPA isolation remains intact. The [communication matrix, fixture and rollback guide](infrastructure/istio/WAYPOINT-AUTHORIZATION.md) records the tests and unresolved contracts. Production management protections and OPA communication remain deferred to Module 4.6.4.
- Workspace verification passed with cached Nx targets and 228 standalone tests rerun. The audit reported eight low and five moderate advisories, with zero high or critical.

## Istio Ambient workload identity and STRICT mTLS

- Restored local Kind availability by starting Docker Desktop. Verified Kubernetes 1.37.0, Istio 1.32.2, Calico 3.33.1, and readiness of Istiod, Istio CNI and ztunnel on the existing ARM64 node. The configured trust domain is `cluster.local`.
- Verified three SPIFFE leaf identities for the test ServiceAccounts, including two Pods sharing one identity. Public certificate chains validated against the distributed Istio root for both client and server use. The observed lifetime was 24 hours plus two minutes of backdating. Automatic renewal follows installed defaults and was not observed.
- The same HTTP probes over Service DNS, ClusterIP and Pod IP passed for mesh clients in both modes and for the plaintext client in PERMISSIVE only. ztunnel logged successful HBONE sessions with authenticated identities and explicit STRICT rejections for plaintext. Calico-denied clients and isolated OPA remained unreachable. Verified absence of sidecars and token mounts, restored the baseline after unenrollment, and confirmed deletion of the fixture.
- Server-side dry-run passed for standalone STRICT policies in `vio-app` and `vio-platform`. Both namespaces remain unenrolled and the policies are inactive. Vio namespace, NetworkPolicy and Deployment settings matched their pre-test snapshots. Istio analysis found no validation issues. A post-test kubelet sample totaled 9.83m CPU and 235.8 MiB working set for the three Istio Pods.
- Workspace verification passed formatting, lint, type checking, seven Nx test targets, 228 standalone tests and 12 builds. The dependency audit reported eight low and five moderate advisories, with zero high or critical.
- The [strict mTLS guide](infrastructure/istio/STRICT-MTLS.md) contains the reproduction and rollback procedure. Same-node verification used proxy telemetry without packet capture. Waypoints, workload authorization and production OPA or credential flows remain pending.

## Istio Ambient on Kind

- Amended Architecture v1.0 for Istiod, Istio CNI, ztunnel, Gateway API and future selective waypoints. Installed Istio 1.32.2 on the existing ARM64 `kind-security-lab` Kubernetes 1.37.0 cluster after checking the official advisory affecting the proposed 1.32.1. Verified the official ARM64 CLI checksum and ARM64 image manifests. Each infrastructure component is ready at 1/1. No Gateway API CRDs were required or installed. Istio 1.32 is tested against Gateway API v1.6.1 for future waypoints.
- Calico 3.33.1 stayed healthy in iptables mode. The node conflist matched the pre-install version after removing the appended `istio-cni` entry from the comparison. The installer warning about connect-time load balancing applies to the inactive eBPF dataplane. The `istio-system` Pod Security exception and ingress policies are scoped to the mesh infrastructure. Existing admission policies, application reviewers, workload security settings and Vio NetworkPolicies were preserved.
- The restricted three-Pod test verified DNS, Service IP and Pod IP connectivity before enrollment, over HBONE after enrollment, and after unenrollment. The denied client and both OPA address paths timed out throughout. A fresh allowed client timed out without the test HBONE ingress rule and connected when it was restored. Verified SPIFFE certificate availability, successful inbound and outbound HBONE logs and absence of sidecars or mounted tokens. Baseline connectivity returned after redirection cleanup, and the test namespace was deleted. The single-node cluster permits same-node checks only.
- Mesh requests total 800m CPU and 2,660 MiB memory, with limits of 2,500m CPU and 4,096 MiB. A kubelet sample measured about 2.06m CPU and 70.9 MiB working set. Metrics API and concurrent Ollama capacity were unverified. No ongoing scheduling errors, restarts or OOMs were observed.
- Istio precheck, rendering, install and uninstall dry runs, rollout checks and cluster analysis passed. Workspace verification and all 108 native OPA tests passed. The dependency audit reported eight low and five moderate entries, with zero high or critical. The rollback dry run preserved CRDs. See the [Ambient guide](infrastructure/istio/README.md).
- Vio namespaces remain unenrolled. Strict mTLS, mesh authorization and waypoints, OPA transport and management API integration, and credential issuance and receiver enforcement are pending. The local Git-ignored handbook was updated through Module 4.6.1.

## Centralized OPA policies

- Added OPA 1.23.3 with Rego v1 and pinned the official static multi-architecture image by OCI digest. Verified the native Darwin ARM64 CLI and the Linux ARM64 image. Reviewed the committed Module 4.1–4.4 implementation, reran workspace tests, and verified the live TokenReview role and its two existing subjects.
- Centralized exact workload, category, action, audience and destination grants. Issuance and operation checks share authoritative scope, assignment expiry and operation eligibility. API policy permits entry to the issuer's bootstrap assignment verification handler only. A2A stays denied until action and delegation contracts are established. Decisions return only an explicit allow flag and a safe reason code.
- Server-side Kustomize validation passed. The final rollout on `kind-security-lab` passed startup and readiness with immutable ConfigMap `vio-opa-policies-g7t2b84kth`. Runtime inspection verified UID/GID 1000, read-only root and policy mount, no-new-privileges and no ServiceAccount token mount. Kubernetes authorization denied its account creation of TokenReviews, Jobs and Secrets, and reads of Secrets. Resource requests and limits matched the manifest.
- The Kind Service is ClusterIP only, with an OPA-specific deny-all ingress and egress policy. Disposable issuer, Tool Gateway and scanner Pods could reach neither the Service IP nor the Pod IP. Through administrative loopback port-forward, health endpoints passed and decision, policy write, data write, query, metrics and detailed diagnostic requests returned HTTP 401. The first rollout exposed duplicate loads through ConfigMap symlinks and was corrected by loading explicit file paths.
- Strict Rego validation and all 108 native cases passed, with 100% line coverage in the loaded policy and test files. Representative CLI decisions returned the expected allow and deny results. The loopback REST harness verified real decisions over test-only mutual TLS, client identity restrictions and denial of management and diagnostic APIs. Its certificates and HTTP rules were excluded from Kind.
- Uncached workspace verification passed formatting, 12 lint and type-check targets, seven Nx test tasks, 228 standalone tests and 12 builds. npm audit reported eight low and five moderate development entries, zero high or critical, and zero production entries. No database changes or live MongoDB verification were needed. Component inventory, communication paths and architecture ownership are unchanged. Application TLS, production OPA clients, current assignment enforcement, A2A and worker credential contracts and audit integration remain pending. See the [OPA policy and deployment guide](infrastructure/opa/README.md).

## Operation JWT verification

- Added Tool Gateway middleware for single-header Bearer extraction, RS256 verification against trusted public JWKS, exact issuer and audience, bounded NumericDates, strict assignment-aware claims and immutable verified request context. Request scope matching compares the exact scan, action, canonical repository and applicable snapshot. No protected routes or remote key retrieval are active. The Gateway remains covered by standalone checks outside the Nx app graph.
- Rechecked the live local Kind TokenReview role and both binding subjects. The issuer and bootstrap suites passed in workspace tests. All 67 new JWT tests passed, including key rotation and cache failure with controlled fetch responses and credential denial in a loopback Express fixture. Four execution and 28 consolidated database integration tests passed, including assignment persistence and concurrency. The local MongoDB container returned to its stopped state.
- Uncached workspace verification passed formatting, 12 lint targets, 12 type-check targets, seven Nx test tasks, 228 standalone tests and 12 builds. npm audit reported eight low and five moderate development entries, zero high or critical and zero production entries. Architecture v1.0 and dependencies are unchanged.
- Production application TLS, live JWKS trust, current assignment checks, OPA enforcement, key cache invalidation and replay protection remain pending. See the [Tool Gateway verification guide](apps/tool-gateway/README.md#operation-jwt-verification).

## Trusted scan assignment

- Implemented the approved Architecture v1.0 assignment amendment. The Gateway owns a single Orchestrator assignment inside the existing scan record. It stores only the SHA-256 hash of a 32-byte random Base64URL credential. Assignment establishment requires `INITIALIZING`. Verification requires `INITIALIZING` or `RUNNING` and an active, unexpired assignment for the TokenReview-derived workload. The lifetime defaults to 1,800 seconds and accepts 60–3,600. Entering `CANCELLING` or a terminal state revokes the active assignment in the same write.
- Prepared the Gateway verification contract and deterministic Orchestrator handoff. RS256 issuance now requires verified assignment scope and an explicit allow bound to the exact prepared policy input. The JWT carries `reg.assignmentId` and expires no later than the assignment. Both credential-bearing HTTP routes remain unmounted. Public DTOs exclude assignment data.
- Confirmed the local Kind TokenReview role still grants only token review creation and is bound only to the Gateway and issuer. Offline bootstrap, signing and route tests passed. Uncached workspace verification passed formatting, 12 lint and type-check targets, seven Nx test tasks, 161 standalone tests and 12 builds. All 56 opt-in MongoDB tests passed, including the validator upgrade, assignment race, expiry, cross-scan denial and preserved public projections. Provisioning verified the local validator and existing roles and indexes. MongoDB was returned to its stopped state with the volume preserved. Audit found eight low and five moderate development dependency entries, zero high or critical and zero production entries.
- Authenticated application TLS, live assignment verification and OPA clients, receiver JWT validation, downstream assignment enforcement, recovery and process-level isolation remain pending. See the [assignment design and verification contracts](docs/scan-assignment.md).

## Workload Identity Issuer foundation

- Updated Architecture v1.0 only for the approved authorization amendments. OPA centrally manages workload permissions and adds `credential_issuance` to `api`, `a2a` and `operation`. The issuer enforces issuance decisions and the Tool Gateway independently enforces A2A and operation decisions. No policies or OPA client were implemented.
- Registered the existing issuer in Nx. The loopback Express service loads explicit PKCS#8 RSA key material, publishes public verification keys, and provides bounded HTTP health and readiness endpoints with sanitized logs. The proposed `POST /internal/v1/tokens` route remains unmounted. No issuance credential can be obtained over HTTP.
- The strict operation credential binds one scan, the Tool Gateway audience, one action, and an authoritative repository with a verified snapshot where applicable. RS256 uses `jose@6.3.1` and RSA keys of at least 2048 bits. Lifetimes default to 60 seconds and cap at 300 seconds. Rotation supports one active key and up to four verification-only keys. See the [issuer guide](apps/workload-identity-issuer/README.md).
- Moved the Module 4.1 TokenReview verifier, client and offline tests into the issuer. The updated live Kind probe passed all reviewer and audience checks under both approved identities. The separate issuer mount probe verified non-root access to the read-only key at mode `0440`. Removed the disposable Pod, Secret and ephemeral key files.
- All 57 issuer tests passed, including 19 relocated bootstrap tests. The built service passed a local Nx serve smoke test. Uncached workspace verification passed formatting, lint, type checks, tests and all 12 builds. The npm audit found eight low and five moderate entries, zero high or critical, and zero entries in the production dependency tree. Live MongoDB integration tests were outside this module’s verification.
- Trusted scan assignment, authenticated application TLS, centralized policy composition and enforcement, receiver verification, delegation, replay controls, and verifier cache invalidation remain pending. No credential-bearing communication or runtime deployment was enabled.

## Kubernetes workload identity bootstrap

- Added 20 dedicated ServiceAccounts with automount disabled across `vio-app`, `vio-platform` and `vio-workers`. Applied the Vio-only Kustomize overlay to the existing `kind-security-lab` Kubernetes v1.37.0 cluster. Only the API Gateway and Workload Identity Issuer receive TokenReview creation permissions. Existing lab namespaces and policies were left in place.
- Prepared a fail-closed TokenReview client and workload verifier. The client uses verified TLS with the cluster CA, rereads its own projected API credential per review, and checks exact audience and authenticated Pod-bound ServiceAccount metadata before applying the receiver allowlist. Protected HTTP routes remain unmounted. See the [bootstrap guide](docs/workload-identity-bootstrap.md).
- Live verification checked RBAC for all 20 accounts, successful reviews under both authorized reviewer accounts, 600-second issued lifetimes for the three application audiences and the sampled Kubernetes API audience, and disabled implicit token mounts. Wrong audiences, invalid signatures and unapproved workloads were rejected. Kubernetes returned 401 for a misplaced application credential and 403 for a worker attempting TokenReview. Deleting a probe Pod invalidated its still-unexpired token. All probe Pods were removed.
- Uncached workspace verification passed formatting, 11 lint and type-check targets, five Nx test targets, 160 standalone tests and all 11 builds. The API suite passed 319 tests, including 19 bootstrap checks. The npm audit reported eight low and five moderate entries, zero high or critical. Dependencies and Architecture v1.0 are unchanged.
- Full kubelet rotation timing, production Pod and network policy wiring, runtime Issuer composition, Vio-issued JWTs, trusted scan assignment and OPA authorization remain outside this verification.

## API security regression testing

- Documented all eight registered endpoints, implicit HTTP methods, test commands and all ten OWASP API Security Top 10 2023 categories. Verified the local access limitations and unmounted internal routes, including the absence of workload credential endpoints. See the [API security regression guide](docs/api-security-testing.md).
- Fixed scan creation accepting a non-empty query that Express parsed as empty. The route now requires an empty raw query through the existing request validator. Offline and live tests verified rejection with no persistence side effect. Expanded tests for database query and response bounds, finding log minimization and restricted database access.
- All 300 offline API tests and 53 live MongoDB tests passed. Live tests included nine scan, 25 database, four execution, nine finding and artifact, and six audit and memory cases. Concurrent updates preserved the winning state and timestamps. Database assertions distinguished authorization, authentication, schema validation and uniqueness error codes. Uncached workspace verification passed formatting, lint, type checking, all five Nx test targets, 160 standalone tests and all 11 builds.
- The npm audit gate passed with eight low and five moderate development dependency entries and no high or critical findings. The audit omitting development dependencies reported zero entries. Advisory IDs and remediation options are documented. Workload identity, trusted scan assignment, OPA and audit delivery remain deferred. Architecture v1.0 is unchanged.

## Internal scan API contracts

- Added shared DTOs and strict API Gateway validators for authoritative scope, lifecycle transitions, snapshot binding, scan initiation and safe errors. The internal scope projection reuses the existing repository and discloses only authorization context. The public HTTP surface is unchanged. Protected paths are unmounted and scan creation still performs no Orchestrator call.
- Documented per-workload permissions, current-state checks, confused deputy prevention, trusted assignment, bootstrap alternatives, completion evidence, one-time snapshot binding and client constraints. Workload identity, OPA, assignment proofs and bootstrap selection are deferred to Module 4. Verified checkout and the snapshot binding write remain in Module 7. Architecture v1.0 is unchanged.
- All 289 offline API tests passed, including 34 new contract and boundary tests. The production composition returned 404 for proposed protected paths with and without synthetic identity headers, with no scan reads, writes or outbound fetches. Public DTO and route regressions passed. Nine live scan tests and 22 consolidated database regressions passed. Uncached workspace verification passed formatting, lint, type checks, tests and all 11 builds. The audit gate passed with eight low and five moderate advisories and no high or critical findings.

## Findings and remediation retrieval

- Added `GET /api/v1/scans/:scanId/findings` and `GET /api/v1/findings` in the existing Gateway. Both use strict raw-query validation, exact severity and category filters, bounded offset pagination, and newest-first ordering with a UUID tie-breaker. Scan-specific reads verify the scan exists. Response allowlists preserve public provenance and bounded sanitized evidence, and exclude internal IDs and artifacts.
- One bounded MongoDB join matches scan and finding IDs and provides at most one persisted recommendation per returned non-secret finding. Secret findings return a fixed marker and structured location and rule metadata. Stored secret-finding free text and recommendations are withheld until an approved redaction-safe representation exists. Scanner content and recommendations remain untrusted text. The endpoints remain trusted-local. Ingestion redaction, authenticated access and dashboard integration are deferred.
- Repeatable provisioning added `find` only on the two processed result collections to the existing API role. The local migration ran twice successfully and added the global and scan-specific finding history indexes. Finding Processing keeps write ownership. The API has no artifact or GridFS access.
- All 255 offline API tests passed, including 31 added boundary and DTO tests. All 22 consolidated database integration tests passed, covering live HTTP reads, cross-scan association, query plans and actual MongoDB code 13 denials. Nine scan, nine finding/artifact, four execution and six audit/memory live regressions passed. Uncached workspace verification passed formatting, lint, type checks, tests and all 11 builds. The audit gate passed with eight low and five moderate advisories and no high or critical findings. Architecture v1.0 is unchanged.

## Scan lifecycle and cancellation

- `POST /api/v1/scans/:scanId/cancel` accepts a validated scan UUID with no body or query. It uses the existing scan details DTO and retains the record in history. The approved initial state remains `ACCEPTED`. The repository enforces an atomic `ACCEPTED` to `CANCELLED` transition and sets terminal timestamps using MongoDB time. Replays preserve timestamps, and competing lifecycle changes cannot be overwritten.
- All 224 offline API tests passed, including 23 new HTTP checks and three new invalid-status regressions. All nine live scan tests and 19 database integration tests passed. Live cancellation tests used the restricted API account and isolated fixtures. They covered simultaneous cancellation, competition with initialization, terminal-state protection, and preservation of scope and timestamps. Uncached workspace verification passed formatting, lint, type checks, tests, and all 11 builds. The audit gate passed with eight low and five moderate advisories and no high or critical findings.
- Pending cancellation remains available to anyone who can reach the trusted-local API. Workload authentication and authorization are deferred to Module 4. Distributed cancellation still needs queue and authorization coordination, Job termination, late result handling, and reconciliation. Architecture v1.0 is unchanged.

## Scan creation and authoritative scope

- `POST /api/v1/scans` accepts a JSON object containing only `repositoryUrl`. It reuses the existing GitHub URL validator, scan service and restricted MongoDB repository. Each accepted request creates a distinct UUID-backed record with a canonical repository identity, the eight registered maximum-scope operations and server timestamps. The response is `201 Created` with `scanId`, `repositoryUrl`, `status` and `createdAt`. The initial `ACCEPTED` state follows Architecture v1.0 and the existing schema.
- The endpoint runs behind existing request ID, logging, Helmet, CORS, body limit, rate limit and error middleware. The default process-local limit is 120 requests per IP per minute. Local loopback access remains the deployment boundary. Repository visibility, checkout SSRF protection, scan quotas and public access controls remain deferred. Scan creation ends at persistence. Authorized initiation, checkout, worker execution and snapshot binding remain disabled.
- All 156 offline API tests passed, including 30 new HTTP cases. All six live scan integration tests passed, including the HTTP-to-MongoDB path with the restricted API account. All 18 Module 2.7 live regression tests passed. Uncached workspace verification passed formatting, lint, type checks, tests and all 11 builds. The dependency audit gate passed with eight low and four moderate development advisories. Architecture v1.0 is unchanged.

## Scan history and details

- Added `GET /api/v1/scans` and `GET /api/v1/scans/:scanId`. History validates the raw query and accepts only bounded page, limit, and existing scan status values. It uses a fixed newest-first order, fetches one extra row to detect another page within the allowed window, and makes no total-count query. Both endpoints project and return only the documented public fields, including optional lifecycle timestamps and the commit SHA when present.
- Added the unfiltered and status-filtered history indexes through existing administrative provisioning. Provisioning succeeded twice on the local instance with the existing role grants. Live MongoDB query plans used the intended indexes without a blocking sort. The isolated HTTP-to-MongoDB test used the restricted API identity.
- All 198 offline API tests passed, including 37 new HTTP cases and five repository tests. The six live scan regression tests and 19 live database integration tests passed. Uncached workspace verification passed formatting, lint, type checks, tests, and all 11 builds. The dependency audit gate passed with the existing eight low and four moderate development advisories.
- These reads remain unauthenticated and trusted-local. Anyone who can reach the API can read scan records. Offset pagination can repeat or omit rows across requests if records are inserted or change status. Workload authorization, assessment execution, and retrieval of findings and remediations remain deferred. Architecture v1.0 is unchanged.

## Database indexes, access controls and validation

- A single loopback administrator command verifies or provisions eight collections, strict MongoDB BSON validators, 13 secondary indexes, six collection-specific roles and the dedicated API account. It checks existing data and reports definition conflicts. Running it twice on the existing volume succeeded. No migration, data rewrite, credential rotation, GridFS grants or TTL indexes were required.
- The existing `vio_local_admin` and `vio_api` identities remain separate. `vio_api` holds only the scan role. The other five roles have no permanent users. Runtime startup does not perform database administration.
- Repository review confirmed validated identifiers and cursors, fixed filter and update shapes, and atomic lifecycle changes. Scoped lists retain deterministic pagination with a 50-record limit and now set a server query timeout. The MongoDB pool checkout wait is bounded using the existing server-selection timeout setting.
- All 18 new live tests and 24 existing MongoDB integration tests passed. They verified raw BSON rejection, positive and negative permissions, primary and compound uniqueness, atomic updates and a single successful concurrent execution claim. The isolated database and accounts were removed. Offline NoSQL injection regressions, all five Nx test targets, 160 standalone tests, formatting, lint, type checks and all 11 builds passed. The npm audit gate passed with eight low and four moderate development advisories and no high or critical findings.
- Workload authentication, policy and cross-collection authorization remain application responsibilities. Actual GridFS uploads, semantic storage access, retention execution and distributed reconciliation remain deferred. Architecture v1.0 is unchanged. See the [database security inventory](docs/database-security.md).

## Audit and memory metadata

- Audit owns `vio.audit_events`. Its append-only writer accepts bounded security events with distinct producer and actor identity, optional scan and request or trace correlation, a safe decision and reason vocabulary, and separate occurrence and recording timestamps. The runtime role can only insert. Trusted workload identity, event delivery and failure policy will be implemented separately.
- Memory owns `vio.memory_metadata`. It records untrusted scan-associated provenance, optional SHA-256 and semantic point references, and retention and lifecycle metadata. Scan-scoped eligible queries exclude quarantined and expired records, even before an expiry transition is recorded. Allowed transitions and one-time point attachment use conditional MongoDB updates. Deletion requires confirmation of content cleanup. The runtime role can only find, insert and update within the collection.
- Provisioning ran twice against the same local database. All six live MongoDB tests passed, covering UUID uniqueness, atomic transitions, scan isolation, indexes and permission denials. The nine Module 2.5 regression tests and 48 new offline tests passed. Uncached workspace verification passed formatting, lint, type checks, tests and all 11 builds. The npm audit gate reported eight low and four moderate development advisories and no high or critical findings.
- Both service directories remain outside the Nx project graph. No runnable services, workload authentication, audit delivery, Qdrant operations, embeddings or cleanup were added. Architecture v1.0 is unchanged. See the [Audit model](apps/audit-service/README.md#module-26-audit-persistence), [Memory model](apps/memory-service/README.md#module-26-memory-metadata) and [provisioning guide](infrastructure/docker/mongodb/README.md#audit-and-memory-metadata-provisioning).

## Repository snapshots and artifact metadata

- Finding Processing owns `vio.artifacts`. Checkout snapshots and sanitized scanner reports use server-generated UUIDs, strict scan and execution associations, and allowlisted lifecycle transitions. Atomic conditional writes finalize verified storage metadata and reject conflicting state changes. Availability requires a fixed-bucket GridFS reference, SHA-256 digest, bounded content metadata and actual safe-integer byte counts. Retention expiration and confirmed cleanup preserve metadata and provenance.
- The API Gateway validates the structural checkout association with the canonical repository from the approved execution. It reuses the existing commit and artifact reference and retains sole ownership of authoritative scan binding. Verification of checkout provenance and the atomic one-time binding are deferred to Module 7.
- Repeatable provisioning adds only find, insert and update on artifact metadata to `vio_finding_processing`. It adds scan and execution lookup indexes and uniqueness for validated storage references. It grants no binary GridFS, scan scope or administrative permissions and adds no TTL indexes or persistent users.
- Uncached workspace verification passed formatting, lint, type checks, offline tests and all 11 builds. The API passed 126 tests, including 14 new snapshot tests. Finding Processing passed 92 offline tests, including 30 new artifact tests. All nine live finding and artifact tests passed, including four new tests for metadata persistence, concurrency, lifecycle and permissions. The four live execution regressions passed. The npm audit gate reported eight low and four moderate development advisories and no high or critical findings.
- Finding Processing remains outside the 11-project Nx graph. Runtime authorization, archive processing, hashing, GridFS I/O, artifact routes, and cleanup scheduling remain deferred. Architecture v1.0 is unchanged. See the [artifact model](apps/finding-processing/README.md#module-25-snapshot-and-artifact-metadata) and [local provisioning guide](infrastructure/docker/mongodb/README.md#artifact-metadata-provisioning).

## Security findings and remediation recommendations

- Finding Processing owns separate `findings` and `remediation_recommendations` collections. Strict schemas reuse the seven scanner identifiers and the existing browser-compatible severity vocabulary. Findings preserve scanner provenance, verified snapshot references, category-specific locations, original scanner severity, bounded evidence and optional risk metadata. Secret evidence accepts only the fixed redaction marker.
- Both collections use server-generated UUIDs as their MongoDB primary keys. A unique scan-and-fingerprint index rejects duplicate findings within a scan. Execution and finding association indexes support provenance and recommendation lookups. The repository checks the finding's scan before inserting a recommendation. It exposes no generic writes or finding-resolution operation.
- Repeatable local provisioning grants `vio_finding_processing` find, insert and update on the two owned collections and creates no users. The repository exposes only insertion and reads. No API, agent or worker permissions were added. Collection roles do not enforce field-level integrity.
- Uncached workspace verification passed formatting, lint, type checks, tests and builds. The 62 Module 2.4 offline tests and five opt-in MongoDB tests passed. Repeatable provisioning, same-scan uniqueness, cross-scan isolation and denied scope, approval and administrative writes were verified. All four Module 2.3 live regression tests passed. The audit gate passed with eight low and four moderate development advisories and no high or critical findings.
- Finding Processing remains outside the 11-project Nx graph. Authenticated submission, trusted execution and artifact association, scanner-specific redaction, fingerprint generation, normalization, risk evaluation and recommendation generation remain pending. Architecture v1.0 is unchanged. See the [persistence documentation](apps/finding-processing/README.md#module-24-persistence) and [local provisioning guide](infrastructure/docker/mongodb/README.md#finding-and-remediation-provisioning).

## Execution authorization and state

- The Tool Gateway owns insert-only `execution_authorizations`. The Worker Dispatcher owns mutable `execution_states`. Both use the execution UUID as the unique MongoDB `_id`. A unique `(scanId, idempotencyKey)` index also supports scan association lookups. Identical replays preserve the original approval and expiry. Conflicting replays are rejected.
- The authorization model validates the approved worker mapping, canonical repository identity, snapshot requirements and authorization timestamp ordering. The state repository creates initial state idempotently and uses a single conditional update to claim a queued execution and record attempt and claim metadata. The remaining lifecycle transitions are modeled and validated without writes.
- Local administrative provisioning creates the collections, indexes and collection-level roles without permanent users. Four live MongoDB tests verified duplicate prevention, idempotency, single-winner concurrent claims and the two service roles' distinct permissions. All five Module 2.2 MongoDB integration regressions passed. Uncached workspace verification passed formatting, lint, type checks, tests and builds across the 11 existing Nx projects, plus the standalone checks and 20 new offline tests. The audit gate passed with the existing 8 low and 4 moderate development advisories.
- The GitHub URL parser now lives in Repository Utilities so the API and Tool Gateway validate the same canonical representation. The two service directories remain outside the Nx graph. Workload authentication, actual policy decisions, queue consistency, Job creation and reconciliation, and terminal-state writes remain pending. Architecture v1.0 is unchanged.

## Scan records and authoritative scope

- The API Gateway creates internal scan records with server-generated UUID v4 IDs, a validated canonical GitHub repository, and fixed scope derived from the eight worker identifiers. The strict creation schema rejects caller-supplied scope and lifecycle fields. Repository visibility and scanner applicability are checked in later modules.
- The lifecycle follows Architecture v1.0's eight states, including Accepted, Initializing, and Cancelling. MongoDB conditional writes match the expected status, update only lifecycle fields, and preserve timestamps on retries. No scan HTTP endpoints, execution logic, or snapshot binding were enabled.
- The local administrator provisions `vio.scans`, its built-in unique `_id_` index, and `vio_api_scans` for the existing API identity. That role grants only find, insert, and update on this collection. Field-level scope immutability is enforced by the application and Mongoose, with runtime authorization still deferred.
- Workspace verification passed formatting, lint, strict type checks, 167 ordinary tests, and all builds. Five opt-in tests passed against local MongoDB, including the incompatible-transition race, timestamp preservation, persistence, uniqueness, and collection and administrative access denials. Provisioning ran twice successfully against the same volume. The npm audit gate passed with the existing eight low and four moderate development entries.
- See the [API scan documentation](apps/api/README.md#internal-scan-records) and [MongoDB provisioning guide](infrastructure/docker/mongodb/README.md#scan-collection-provisioning).

## MongoDB foundation

- Docker Desktop 28.4.0 and Compose 2.39.4 ran the official `mongo:8.0.32` image as native Linux ARM64 on Apple Silicon. The container runs MongoDB under the image's database account with authentication and host publication limited to `127.0.0.1:27017`. It uses a named data volume, no auto-restart, a 1 GiB memory limit, one CPU and a 0.25 GiB WiredTiger cache. Live health-test samples were 101.5–121.1 MiB and 0.52–0.88% CPU. These were light-load snapshots.
- The initialization administrator has the `root` role in `admin`. Module 2.1 created a separate API user in `vio` without roles. Module 2.2 adds the collection-limited role above. Credential files are Git-ignored and mode 0600. Live checks rejected unauthenticated protected operations, bad credentials, API collection reads and API administrative requests. Authorized test data survived restart and recreation on the same volume. The temporary collection and user were removed.
- Added Mongoose 9.13.4 to the existing `@vio/database` library. Zod validates credentials and pool and timeout settings. Each connection has an explicit lifecycle, a bounded shared readiness probe and idempotent disposal. Automatic collection creation, indexes and buffering are disabled by default. Lifecycle diagnostics omit raw driver errors and URIs.
- API startup waits for MongoDB and fails safely if the connection is unavailable. Live readiness returned 200, then 503 during an outage, then 200 after recovery. Liveness remained 200 and shutdown drained HTTP before closing MongoDB. Generated passwords were absent from inspected operational logs.
- Uncached workspace formatting, lint, strict type checks, builds and 142 tests passed (87 API, 17 database, 38 dashboard). The npm audit gate passed with 12 existing development advisories and zero production advisories. The Nx graph gained the API-to-database dependency. Nx rejected a temporary frontend database import, and the existing worker restriction was verified in configuration.
- GridFS, TLS and production deployment hardening remain deferred. See the [local MongoDB guide](infrastructure/docker/mongodb/README.md) for commands and the separate live verification.

## Architecture v1.0 amendment

The approved baseline fixes the inventory at twelve long-running application and platform components, three AI agents, eight deterministic worker types, and four Vio application namespaces. Changes to the inventory, infrastructure, or communication paths require explicit developer approval.

Finding Processing owns artifact handling and result processing. The Worker Dispatcher owns Kubernetes execution status and Job lifecycle management. The roadmap keeps its existing module order. Module 7 establishes the authorized GridFS artifact foundation before repository discovery and scanner integration. Module 11 completes scanner result processing.

## Local LLM environment

- Installed native Ollama 0.40.21 and verified `qwen3.5:4b` in Q4_K_M GGUF format (model ID `d8b0f5e9760c`, 3.32 GB on disk).
- Configured manual startup on `http://127.0.0.1:11434` with 4,096 context tokens, one concurrent inference, one loaded model and a two-minute idle timeout. Tested with temperature 0.1 and thinking disabled. The three agents will share this instance and keep separate contexts, system instructions, workload identities and authorization.
- Verified API health, basic reasoning, a JSON Schema scan plan covering six applicable workers, and remediation reasoning with a fictional credential. Ollama reported about 3.2 GB of loaded model memory. macOS reported 57% system-wide memory free before inference and a low of 29% during inference. The sampled pressure level rose from 1 to 2 with zero swap used. Concurrent Docker and Kind workload performance remains unmeasured.
- Verified duplicate-start protection, the default two-minute expiry and shutdown with a loaded model. After shutdown, macOS reported 53% system-wide memory free and pressure level 1. Use the start, check and stop scripts in [the local LLM architecture section](ARCHITECTURE.md#local-llm-development).

## Angular dashboard foundation

- Registered `dashboard` in Nx with the `type:frontend` and `scope:dashboard` tags. Angular 21.2.27 and Nx Angular 24.1.1 use the existing strict TypeScript 5.9.3 configuration with strict Angular templates.
- Added lazy-loaded Overview, New Scan, Scan History, Assessment Details, and Findings pages. The reusable shell includes responsive navigation and breadcrumbs. Shared dashboard components provide panels, metrics, empty states, and textual severity and status indicators. SCSS tokens cover the light theme and responsive layout.
- Verified a clean `npm ci`, the production build, TypeScript and Angular template compilation, ESLint, and 36 Vitest tests. Headless Chrome verified the local dev server, navigation, breadcrumbs, responsive layouts at 1440px, 390px, and 320px, empty data states, repository URL format validation, and absence of API requests.
- All assessment data and scan execution are pending API integration. The dashboard displays empty states and validates only the input format.
- See the [dashboard README](apps/dashboard/README.md) for commands and conventions.

## Express API Gateway foundation

- Registered `api` with build, serve, lint, and test targets. The project uses strict TypeScript. Module 1.6 standardized its tags on `type:service` and `scope:api`.
- Added Express 5.3.0, Zod, dotenv, Helmet, CORS, Pino, pino-http, express-rate-limit, and the Node, Express, and CORS type definitions. The gateway defaults to `http://127.0.0.1:3000` and allows the verified Angular development origin `http://localhost:4200`.
- Implemented liveness and readiness, graceful signal handling, environment validation, server-generated request IDs, structured and sanitized logs, exact-origin CORS, process-local rate limiting, bounded JSON parsing, and consistent error responses. Added reusable Zod request validation and strict GitHub repository URL parsing for future scan routes.
- Verified `npm ci`, Nx builds and lint for both projects, 82 API tests, and 36 dashboard tests. Verified the Nx development server and loopback binding, startup failure for invalid configuration and occupied ports, and graceful draining of a live request during shutdown.
- The versioned API prefix is reserved. Frontend integration, scan initiation, data access, workload authorization, dependency readiness checks, and Orchestrator communication are pending. URL validation checks syntax only, and rate limiting is process-local.
- See the [API Gateway README](apps/api/README.md) for settings, commands, and endpoint conventions.

## Shared library foundation

- Registered `shared-types`, `database`, `queue`, `llm-client`, `scanner-sdk`, `repository-utils`, `finding-normalizer`, `risk-engine`, and `observability`. Each has an `@vio/<library>` public entry point using the existing root TypeScript paths, a strict Nx build, and inferred lint. Private package metadata gives the Nx TypeScript executor the same names when remapping build dependencies to their declarations. No npm dependencies were added.
- Shared Types exports `ScannerId` for the seven vulnerability scanners, `RepositoryCheckoutWorkerId` for checkout, `WorkerId` for all eight, and `VulnerabilitySeverity` for the dashboard's five severity levels. The dashboard indicator imports the severity type. The remaining eight entry points are empty and the API's Pino logger remains local.
- ESLint enforces the documented scope allowlist, public entry points, and acyclic project dependencies. Frontend and worker restrictions include transitive internal dependencies. Finding Normalizer and Risk Engine are reserved for Finding Processing. These are development-time controls. Future applications and workers must use the documented tags when registered. See the [component dependency rules](docs/README.md#planned-dependency-restrictions).
- Verified uncached builds and lint for all 11 projects, all 82 API tests and 36 dashboard tests, and 28 temporary boundary lint checks. Verified alias resolution, compilation of API imports against built declarations, the absence of backend-only dependencies from the dashboard project graph, and side-effect-free imports of all nine built libraries. The API regression tests required a loopback-enabled run. The type-only and empty entry points have no dedicated runtime test targets.

## Workspace quality foundation

- The strict TypeScript base now requires explicit return paths and switch case termination. Nx type-checks both apps, their tests, and all nine libraries. The dashboard uses the Angular compiler and retains strict template checking.
- Root ESLint adds typed checks for unsafe operations and promise handling, unused variables, unreachable code, and dynamic evaluation. It retains Angular template accessibility rules and the Module 1.6 Nx tags and dependency constraints. The current project graph is acyclic and the dashboard's only project dependency is Shared Types. Twelve in-memory import fixtures exercised registered projects. Two synthetic graph edges verified transitive rejection and cycle detection. Worker and Finding Processing rules apply when those projects are registered with their documented tags.
- Added Prettier 3.8.1 and the Vitest V8 coverage provider matching Vitest 4.1.12. Existing dependency versions and test runners were retained. Root npm scripts provide local formatting, lint, type checks, testing, coverage, builds, and audit. EditorConfig and Prettier apply consistent formatting to code and configuration.
- Documented service-owned startup validation, local example files, and safe diagnostics. The API's Zod validation and example values retain their existing behavior. Ignore rules cover local environment overrides, key material, and build and runtime files. A filename and common credential-pattern review found no likely credentials in the tracked working tree. It did not inspect Git history or guarantee detection of all secret formats.
- Prepared a local GitHub Actions workflow for pull requests and pushes to `main`. It uses read-only permissions, SHA-pinned actions, a locked install with lifecycle scripts disabled, and an audit gate for high and critical findings. The workflow passed local actionlint validation. Remote execution is pending.

### Validation and coverage

- A clean `npm ci --ignore-scripts --no-audit` reproduced the lockfile on Node.js 22.20.0 and npm 10.9.3. Formatting passed. Uncached lint, type checks, and builds passed for all 11 Nx projects.
- Vitest passed all 121 tests (83 API and 38 dashboard). New regressions cover redaction of malformed request data, repository form validation, and markup-like assessment identifiers rendered as text. The built API also passed loopback health probes and graceful SIGTERM shutdown.
- Coverage reports are generated under `coverage/api` and `coverage/dashboard` in HTML and LCOV formats. API coverage includes the process entry point, which the Vitest suite does not execute. Dashboard coverage reflects modules and templates loaded by the Angular test builder. No coverage thresholds apply.

| Suite | Statements | Branches | Functions | Lines |
| --- | --- | --- | --- | --- |
| API | 64.23% | 79.12% | 76.92% | 65.62% |
| Dashboard | 98.67% | 98.28% | 95.23% | 99.26% |

### Dependency audit baseline

The full npm audit reported 12 affected development package entries (8 low, 4 moderate, zero high or critical). The production-only audit reported zero findings. The npm audit threshold passed.

| Packages | Severity and dependency status | Remediation and impact |
| --- | --- | --- |
| `css-what`, `css-select`, `beasties` | Moderate, transitive development | Track a patched `css-what` through the build dependency chain. The currently installed parent ranges do not select a fixed version. |
| `@angular/build` | Moderate, direct development | npm proposes downgrading to 18.2.21. That would move the builder off the Angular 21 toolchain and requires compatibility review. |
| `minimatch`, `@nx/devkit`, `@nx/workspace` | Low, transitive development | Track an Nx release that pins a patched `minimatch`. The current Nx and Devkit pins are affected. |
| `nx`, `@nx/angular`, `@nx/eslint`, `@nx/eslint-plugin`, `@nx/js` | Low, direct development | npm proposes downgrading to 24.0.6. The Nx packages would need to move together and be retested with Angular, ESLint, and the project graph. |

The underlying advisories are [GHSA-4x64-245j-54h4](https://github.com/advisories/GHSA-4x64-245j-54h4), [GHSA-2xp8-p559-r942](https://github.com/advisories/GHSA-2xp8-p559-r942), [GHSA-9j36-46c5-8qff](https://github.com/advisories/GHSA-9j36-46c5-8qff), and [GHSA-3924-r96c-gp9w](https://github.com/advisories/GHSA-3924-r96c-gp9w). No forced fixes or dependency downgrades were applied.

## Architectural decisions

- Assess public GitHub repositories in a trusted local deployment. Use deterministic checkout and discovery before model-assisted planning.
- Keep three AI agents: Orchestrator, Repository Intelligence, and Remediation. Remediation is read-only and recommendation-only. Checkout and scanner workers are deterministic Kubernetes Jobs.
- Separate workflow coordination from authorization. Receiving services enforce API decisions. The Tool Gateway enforces A2A and operation decisions with OPA. The Workload Identity Issuer enforces credential issuance decisions for short-lived operation JWTs. The Worker Dispatcher validates queued work independently.
- Use MongoDB for scan data and temporary GridFS snapshots and artifacts. Use Redis and BullMQ for reference-only execution and results queues. Use Qdrant only when vector retrieval is required. Develop on Kind before deploying to EKS. Begin basic auditing in Module 4.

## Outstanding design decisions

- Application TLS provisioning, network-based assignment verification and issuance, downstream assignment enforcement, token exchange and delegation, production verification activation, live JWKS trust and cache invalidation.
- GridFS archive and metadata formats, transfer limits, authorized retrieval contracts, retention, and cleanup.
- Worker result and status contracts, retry and reconciliation behavior, and persistence interfaces.
- Concrete native admission rules and restricted checkout and scanner egress mechanisms.
- Trusted scanner database updates and distribution to offline workers.

## Known issues and limitations

- Nx discovers the Angular dashboard, Express API Gateway, Workload Identity Issuer, and nine shared libraries. Tool Gateway, Worker Dispatcher and Finding Processing have persistence source and tests outside the Nx graph. Tool Gateway also has offline JWT middleware and key-resolution coverage. The remaining application and worker placeholders contain documentation only. The local MongoDB Compose environment is available. Cluster infrastructure and production runtime controls are planned.
- Development advisories remain open. See the [audit baseline](#dependency-audit-baseline).
- A future publicly exposed deployment requires access and abuse controls beyond the trusted-local design.

Architecture v1.0 documents intended controls. Runtime enforcement, identity issuance, GridFS integration, queue consumers, and scanner coverage remain pending.
