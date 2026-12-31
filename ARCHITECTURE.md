# Vio Architecture v1.0

Vio is an AI-assisted automated product security assessment platform. A user submits a public GitHub repository URL. Vio discovers the repository contents, plans applicable scans, executes isolated security workers, normalizes and prioritizes findings, and recommends remediation. The Angular dashboard uses a purple and white theme. The project demonstrates production-oriented product security, AI agent security, container security, and Kubernetes security architecture.

Architecture v1.0 is the approved baseline. Changes to the component inventory or communication paths follow the approval process in [AGENTS.md](AGENTS.md). This document describes the intended design. [PROGRESS.md](PROGRESS.md) tracks implementation status.

## Scope

**In scope.** SAST, SCA, secrets scanning, static API security, container image and configuration security, container runtime security profile recommendations, static Terraform security, Kubernetes configuration security, AI and agentic application security, vulnerability prioritization, remediation recommendations, scan history, and reporting.

**Out of scope.** General-purpose DAST, live cloud account assessments, private repositories, GitHub tokens and OAuth, user registration and login, user-specific data and tenant management, automated code modification or patch application, and arbitrary execution of repository application code.

The first deployment is for a trusted local environment. Public exposure without user authentication requires additional access and abuse controls.

## Technology stack

| Area | Technology |
| --- | --- |
| Workspace | Nx, strict TypeScript, npm |
| Frontend and backend | Angular dashboard, Node.js and Express API Gateway |
| Persistence and execution | MongoDB for scan data and temporary GridFS artifacts, Redis and BullMQ for execution and results queues |
| Inference and retrieval | Qwen through Ollama, Qdrant only when vector retrieval is required |
| Authorization and communication | OPA for deterministic policy decisions, structured and authenticated A2A requests, short-lived workload JWTs |
| Mesh transport | Istio Ambient with Istiod, Istio CNI and ztunnel layered over Calico, plus Gateway API resources for selective future waypoints |
| Packaging and deployment | Docker images, Kubernetes, Kind locally, EKS later, Kustomize base and environment overlays |

Add dependencies and infrastructure as requirements justify them.

## Component inventory

The twelve planned long-running application and platform components are listed below. Data infrastructure and host inference are listed separately in the deployment architecture. Checkout and scanner workloads are ephemeral Jobs.

| Component | Namespace | Deployment source |
| --- | --- | --- |
| Angular Dashboard | `vio-app` | `apps/dashboard` |
| API Gateway | `vio-app` | `apps/api` |
| Orchestrator Agent | `vio-app` | `apps/orchestrator` |
| Repository Intelligence Agent | `vio-app` | `apps/repository-intelligence` |
| Remediation Agent | `vio-app` | `apps/remediation` |
| Tool Gateway | `vio-platform` | `apps/tool-gateway` |
| OPA Policy Service | `vio-platform` | Official runtime with configuration in `infrastructure/opa` |
| Workload Identity Issuer | `vio-platform` | `apps/workload-identity-issuer` |
| Worker Dispatcher | `vio-platform` | `apps/worker-dispatcher` |
| Finding Processing Service | `vio-platform` | `apps/finding-processing` |
| Memory Service | `vio-platform` | `apps/memory-service` |
| Audit Service | `vio-platform` | `apps/audit-service` |

## Overall system

```mermaid
flowchart LR
    User["User"] --> Dashboard["Angular Dashboard"]
    Dashboard --> API["API Gateway"]
    API -->|"Owns scope and validated scan transitions"| Mongo["MongoDB and GridFS"]
    API -->|"Authenticated initiation with receiver enforcement"| Orch["Orchestrator"]
    Orch -->|"Structured plan proposal"| Model["Qwen via Ollama"]
    Orch -->|"Scoped A2A and operation requests"| Tool["Tool Gateway"]
    Orch <-->|"Incoming API decision"| OPA["OPA Policy Service"]
    Tool <-->|"A2A and operation decisions"| OPA
    Tool -->|"Authorized A2A"| Intel["Repository Intelligence"]
    Tool -->|"Authorized A2A"| Rem["Remediation"]
    Tool -->|"Persists approved execution record"| Mongo
    Tool -->|"Approved record reference"| Exec["BullMQ execution queue"]
    Exec --> Dispatch["Worker Dispatcher"]
    Dispatch -->|"Independently verifies and manages Jobs"| Jobs["Checkout and scanner Jobs"]
    Dispatch -->|"Execution status"| Mongo
    Jobs <-->|"Job-scoped artifact and result API"| Find["Finding Processing Service"]
    Intel -->|"Authorized snapshot read"| Find
    Rem -->|"Authorized evidence read"| Find
    Orch -->|"Authorized processed findings and execution summary API"| Find
    Find <-->|"Incoming API decision"| OPA
    Find <-->|"Validated result references"| Results["BullMQ results queue"]
    Find -->|"Snapshots, artifacts and processed findings"| Mongo
    Issuer["Workload Identity Issuer"] -->|"Operation-scoped JWTs"| Callers["Authenticated workloads"]
    Issuer <-->|"Credential issuance decision"| OPA
    Callers -->|"Authorized scan-scoped API"| Memory["Memory Service"]
    Memory -->|"When vector retrieval is needed"| Qdrant["Qdrant"]
    Tool -->|"Authorization and execution events"| Audit["Audit Service"]
    Issuer -->|"Identity events"| Audit
    Dispatch -->|"Worker execution events"| Audit
    Audit -->|"Security audit events"| Mongo
```

## AI agents

Vio has exactly three AI agents. Each operates under a registered workload policy and authoritative scan scope. The Orchestrator owns workflow coordination. Deterministic services enforce authorization.

| Agent | Responsibilities and limits |
| --- | --- |
| **Orchestrator** | Receives authorized initiation from the API Gateway. Coordinates checkout and repository discovery before asking Qwen to propose a structured scan plan. Requests workers through the Tool Gateway, tracks execution and progress, reads processed findings and execution summaries through the authorized Finding Processing API, requests remediation, and handles completion and failures. Direct shell execution, cloning, Kubernetes workload creation, queue publishing, peer-agent invocation outside the Tool Gateway, token issuance, permission escalation, and changes to authoritative scope are prohibited. |
| **Repository Intelligence** | Inspects the authorized checkout snapshot in read-only mode and returns a structured inventory. Deterministic discovery identifies languages, frameworks, manifests, lockfiles, Dockerfiles, container configurations, Kubernetes manifests, Terraform, OpenAPI and API source, AI agents, LLM integrations, RAG pipelines, MCP integrations, and tool definitions. LLM enrichment is optional. Repository content is untrusted, and the agent cannot initiate unrelated scans. |
| **Remediation** | Investigates normalized findings and identifies affected files and locations. Explains vulnerabilities and potential impact and recommends fixes for human review. It may provide explanatory code snippets. The agent is read-only and recommendation-only. Repository edits, patch application, execution of suggested fixes, and pushing changes are prohibited. |

Checkout and repository discovery are mandatory deterministic initialization steps. Qwen proposes plans and actions after discovery. Deterministic validation governs plan acceptance, and authorization governs execution.

## Deterministic platform components

| Component | Responsibilities |
| --- | --- |
| **API Gateway** | Validates public GitHub repository URLs, establishes authoritative scan scope, creates MongoDB scan records, owns scan assignment creation, verification and revocation, owns validated scan state transitions, and serves scan history, progress, findings, and coverage. Initiates the Orchestrator using an authenticated and authorized internal API. Direct invocation of Repository Intelligence or workers is prohibited. |
| **Tool Gateway** | Authenticates workloads, validates request schemas and arguments, verifies tool registration and target resources, and consults OPA. Forwards authorized A2A requests, persists approved execution records, and publishes their references to the BullMQ execution queue. Rejects requests when authorization cannot be established and records authorization and execution audit events. |
| **OPA Policy Service** | Runs independently using the official OPA runtime and configuration. Centrally manages workload authorization policies and evaluates API, A2A, operation, and credential issuance decisions. Receiving services, the Tool Gateway, and the Workload Identity Issuer enforce their respective decisions. Tool execution, request forwarding, and launching Jobs are outside OPA's responsibilities. |
| **Workload Identity Issuer** | Authenticates workloads and enforces OPA credential issuance decisions. It binds operation JWTs to one scan, one audience, and one action using authoritative repository and scan scope, and supports signing key rotation. |
| **Worker Dispatcher** | Consumes approved execution references and independently verifies execution authorization. Resolves registered worker types to predefined templates, creates and monitors Jobs, handles deadlines, cancellation and cleanup, and reconciles execution state after failures or restarts. Only the Dispatcher manages scanner Jobs. It rejects arbitrary agent-supplied Pod specs, images or shell commands. Raw result parsing, normalization and risk scoring stay with Finding Processing. |
| **Finding Processing Service** | Owns worker result collection, validation, snapshot and artifact handling, results queue production and consumption, deterministic finding processing, and persistence. Exposes authorized result status and processed findings to the Orchestrator. It has no Kubernetes workload-management permissions. |
| **Memory Service** | Validates retrieval requests and enforces deterministic scan-scoped access to agent context. Prevents unauthorized cross-scan retrieval and treats retrieved content as untrusted. Adds Qdrant only when vector retrieval is needed. |
| **Audit Service** | Records workload identity events, agent invocations, policy decisions, worker execution, denied actions, and security violations. Supports scan-level correlation and investigation. Excludes credentials, JWTs, raw secrets, and unnecessarily sensitive repository content from logs. Basic audit logging begins with workload identity and authorization. |

## Finding Processing Service

The Result Collector authenticates and authorizes worker submissions, verifies them against authoritative scan and job records, and limits input size. The Result Validator checks schemas and formats and redacts sensitive values. Snapshot and artifact handling stores temporary artifacts in MongoDB GridFS. For scanner submissions, the collector publishes a validated artifact or result reference. The processing module consumes that reference, normalizes and deduplicates findings, assigns deterministic risk priorities, and persists them.

Repository checkout follows a separate snapshot validation and binding path. It bypasses vulnerability normalization and risk scoring. The authorized result API provides processed findings, result status, and execution summaries for the Orchestrator. Kubernetes workload management remains exclusively with the Dispatcher.

The approved Module 11 fixture adds a Finding Processing-only result reconciliation read at the Dispatcher. It reuses private peer authentication and an exact OPA permission and can return the eligible terminal state of the accepted attempt. The existing worker credential lookup remains active-only. Finding Processing records an intake receipt and the durable processed outcome on the existing scanner-report artifact. A separate read-only Orchestrator result contract requires authenticated peer identity, independently verified scan assignment and an OPA decision. Only durable, complete coverage can count toward successful scanner execution. The Orchestrator result listener and production consumers stay disabled.

The service imports the Finding Normalizer, Risk Engine, Shared Types, Scanner SDK, Database, Queue, and Observability shared Nx libraries.

- **Finding Normalizer** maps validated outputs to a common finding schema and deduplicates equivalent findings. It preserves scanner identity, original severity, confidence, and redacted evidence, plus commit, file, and code location where applicable.
- **Risk Engine** calculates deterministic priorities using severity, exploitability, confidence, exposure, and asset importance when supported by evidence. It preserves original severity and CVSS and leaves unsupported exposure and exploitability unknown.

## Security workers

The eight worker types are deterministic execution components with registered capabilities, input and output schemas, and predefined execution templates.

| Worker | Capability and boundaries |
| --- | --- |
| **Repository Checkout** | Clones authorized public GitHub repositories with restricted egress to approved destinations, SSRF and unsafe redirect protections, and repository size, resource and time limits. Pins the commit SHA and produces an immutable snapshot. Repository scripts, hooks, and application code are prohibited from execution. |
| **SAST** | Uses Semgrep with controlled security rules. |
| **SCA** | Uses pinned OSV-Scanner against resolved lockfile coordinates and an operator-approved offline advisory database. Module 12.1 supports npm lockfiles and reuses the existing protected scanner credential, snapshot and result contracts for the exact SCA worker identity. |
| **Secrets** | Uses Gitleaks. Redacts discovered secret values before persistence, logging, or LLM processing. |
| **API Security** | Performs static OpenAPI, contract, and source checks. Arbitrary active API testing is prohibited. |
| **Container Security** | Uses Trivy for supported images and configuration, inspects Dockerfiles and Kubernetes and other container configurations, and recommends runtime hardening where evidence supports it. Building arbitrary untrusted Dockerfiles on the host is prohibited. |
| **IaC Security** | Uses Checkov and/or Trivy for static checks when Terraform files are present. Terraform apply and live cloud access are prohibited. |
| **AI Agent Security** | Performs custom static checks for prompt injection exposure, unsafe LLM output handling, excessive agency, tool authorization weaknesses, agent identity and privilege abuse, RAG and memory poisoning, MCP weaknesses, sensitive disclosure, unsafe code execution, and agent communication security. Behavioral checks use controlled fixtures when needed. Static findings describe evidence and potential impact. Runtime exploitability requires separate evidence. |

## Assessment lifecycle

1. The user submits a public GitHub repository URL through the Angular dashboard.
2. The API Gateway validates the URL, establishes authoritative scan scope, and creates a scan record.
3. The API Gateway initiates the Orchestrator through an authenticated and authorized internal API request.
4. The Orchestrator deterministically requests repository checkout through the Tool Gateway.
5. The Tool Gateway authenticates the caller, validates the request, and consults OPA.
6. The Tool Gateway persists the approved execution record and publishes its reference to BullMQ.
7. The Worker Dispatcher independently verifies authorization and creates the checkout Kubernetes Job.
8. The Checkout Worker pins the commit and uploads a bounded repository snapshot through the Finding Processing Service.
9. Trusted scan state records the validated snapshot reference and commit SHA.
10. The Orchestrator invokes Repository Intelligence through the Tool Gateway and OPA.
11. Repository Intelligence inspects the authorized snapshot and returns a structured inventory.
12. The Orchestrator uses Qwen to propose a structured scan plan based on the inventory and registered worker capabilities.
13. Deterministic application logic validates the plan and ensures applicable mandatory baseline coverage.
14. The Orchestrator requests scanner operations through the Tool Gateway and OPA.
15. The Tool Gateway persists approved execution records and publishes their references.
16. The Worker Dispatcher independently verifies the requests and creates isolated scanner Jobs.
17. Scanner workers retrieve the authorized snapshot and execute their respective checks.
18. Scanner workers submit outputs through the Finding Processing Service.
19. The Result Collector validates and sanitizes outputs with the Result Validator.
20. The results queue receives validated result references.
21. Finding Processing consumes the references and applies the Finding Normalizer and Risk Engine libraries.
22. Finding Processing persists findings and risk assessments in MongoDB.
23. The Orchestrator receives processed findings and execution summaries through authorized internal communication.
24. The Orchestrator invokes Remediation through the Tool Gateway and OPA.
25. Remediation identifies affected code and returns recommendations.
26. Recommendations and scan completion status are persisted. The API Gateway owns validated scan state transitions.
27. The Angular dashboard displays results and coverage through the API Gateway.

Checkout and repository intelligence are mandatory deterministic initialization steps. Qwen proposes worker selection after discovery. Authorization remains deterministic. If Qwen is unavailable or proposes an invalid plan, use the applicable deterministic baseline and report coverage limitations. Restrict model context to validated, redacted findings and summaries. Raw scanner output stays outside the Orchestrator's LLM context.

```mermaid
flowchart TD
    S1["1. Submit public GitHub URL in Angular"] --> S2["2. API validates URL, establishes scope and creates scan"]
    S2 --> S3{"3. Orchestrator authenticates API initiation and enforces OPA"}
    S3 -->|"Allowed"| S4["4. Request mandatory checkout through Tool Gateway"]
    S4 --> S5{"5. Tool Gateway authenticates, validates and consults OPA"}
    S5 -->|"Allowed"| S6["6. Persist approved checkout record and enqueue reference"]
    S6 --> S7["7. Dispatcher independently verifies and creates checkout Job"]
    S7 --> S8["8. Checkout Job uploads pinned snapshot through Finding Processing"]
    S8 --> S9["9. Bind validated snapshot reference and commit to trusted scan"]
    S9 --> S10{"10. Tool Gateway enforces OPA and invokes Repository Intelligence"}
    S10 -->|"Allowed"| S11["11. Inspect authorized snapshot and return inventory"]
    S11 --> S12["12. Qwen proposes structured scan plan"]
    S12 --> S13["13. Deterministic validation, baseline coverage and fallback"]
    S13 --> S14{"14. Request scanner operations through Tool Gateway and OPA"}
    S14 -->|"Allowed"| S15["15. Persist approved execution records and enqueue references"]
    S15 --> S16["16. Dispatcher independently verifies and creates scanner Jobs"]
    S16 --> S17["17. Retrieve authorized snapshot and run checks"]
    S17 --> S18["18. Submit results to Finding Processing over authorized API"]
    S18 --> S19["19. Result Collector validates and sanitizes outputs"]
    S19 --> S20["20. Publish validated references to results queue"]
    S20 --> S21["21. Finding Processing normalizes, deduplicates and scores"]
    S21 --> S22["22. Persist findings and risk assessments in MongoDB"]
    S22 --> S23["23. Orchestrator receives processed findings and execution summaries"]
    S23 --> S24{"24. Tool Gateway enforces OPA and invokes Remediation"}
    S24 -->|"Allowed"| S25["25. Remediation identifies affected code and recommends fixes"]
    S25 --> S26["26. Persist recommendations and validated completion status"]
    S26 --> S27["27. Dashboard displays results and coverage"]
    S3 -->|"Denied"| Deny["Reject, audit and record workflow impact"]
    S5 -->|"Denied"| Deny
    S10 -->|"Denied"| Deny
    S14 -->|"Denied"| Deny
    S24 -->|"Denied"| Deny
```

### Failure handling and coverage

| Scan state | Meaning |
| --- | --- |
| Accepted | Authoritative scan record and requested repository scope are established. |
| Initializing | Mandatory checkout, snapshot binding, and deterministic repository discovery are underway. |
| Running | Plan validation, applicable checks, result processing, or remediation are underway. |
| Cancelling | Stop scheduling new work and ask the execution lifecycle to cancel and reconcile outstanding Jobs. |
| Cancelled | Processing stopped at the user's or operator's request. Preserve the coverage recorded before cancellation. |
| Completed | All applicable planned checks and required assessment steps succeeded. |
| Partially completed | Some usable results were recorded, with failures, timeouts, omissions or other explicit coverage gaps. |
| Failed | A mandatory initialization step failed or the workflow could not produce usable assessment results. |

Track each worker's outcome separately, including success, failure, timeout, cancellation, and skips with reasons. An inapplicable scanner is recorded as such. An unsuccessful, timed-out, or skipped scanner never counts as successful coverage. Record the scanned commit SHA, scanner versions, applicable ruleset and vulnerability database versions, and coverage limitations. Preserve original severity, confidence, and evidence after redaction. Static findings and confirmed runtime vulnerabilities require distinct labels.

## Centralized authorization and workload identity

OPA centrally manages workload authorization policy. Credential issuance and operation policies reuse common authorization rules and workload permission definitions. The issuer enforces the credential issuance decision without maintaining a separate workload permission definition.

| Category | Route and enforcement |
| --- | --- |
| `api` | API Gateway → Orchestrator over a direct internal API. The receiver authenticates the workload, validates the initiation request, consults OPA, and enforces the decision. All protected services authenticate their callers and enforce incoming API authorization, including Finding Processing for job submissions, snapshot reads, and processed result access. |
| `a2a` | Orchestrator → Tool Gateway → Repository Intelligence or Remediation. The gateway authenticates the caller, validates the structured A2A request and scan-scoped workload identity, and enforces OPA's decision before forwarding. Recipients authenticate the gateway and reject unauthorized direct access. |
| `operation` | Orchestrator → Tool Gateway → approved execution record reference in BullMQ → Worker Dispatcher → isolated Kubernetes Job. The gateway authenticates, validates current scan scope and assignment, and enforces OPA's decision before persisting the approved execution record and publishing its reference. The dispatcher independently validates current assignment and execution authorization before launching a registered template. |
| `credential_issuance` | The Workload Identity Issuer authenticates the requester with Kubernetes TokenReview, verifies its scan assignment credential and current authoritative scope with the API Gateway, and enforces OPA’s credential issuance decision before signing. A credential does not replace independent authorization at the operation boundary. |

The [OPA policy and deployment guide](infrastructure/opa/README.md) describes the implemented decision contracts, centralized permission data, and Kind runtime. The OPA decision link uses authenticated Ambient transport and the Service waypoint. Module 4.6.6 verifies the operation receiver with synthetic credentials and live assignment and policy lookups. Live credential issuance remains gated on authenticated audit delivery.

Deny Orchestrator access to the Kubernetes API, direct agent publishing of execution jobs, agent calls that bypass the Tool Gateway, and agent-issued workload JWTs. Fail closed if authentication, request validation, policy decisions, or independent verification cannot establish authorization.

Effective permissions are the intersection of registered workload permissions and authoritative scan-specific permissions. Decisions consider authenticated workload identity, requested action, target resource, authorized repository and commit SHA when available, lifecycle state, audience, and token validity. Verify agent-supplied claims about scope, lifecycle, and permissions against trusted sources. The operation boundary independently prevents permission expansion, repository or snapshot substitution, unregistered tools, arbitrary Jobs, unauthorized scan access and agent invocations outside the authorized workflow. A compromised shared Orchestrator process may access the assignments already held by that process.

The dedicated issuer authenticates the requesting workload and binds each operation JWT to one scan, one audience, and one action before signing. Repository and applicable verified snapshot targets come from authoritative scan scope. Authorization at issuance and operation execution are independent. The issuer prevents callers from inventing identities, modifying scope, or impersonating other workloads. Agents cannot access signing keys. Workers use narrowly scoped job credentials bound to the authorized scan and job for artifact transfers. Scanner workers receive no credentials granting Kubernetes API access. Signature and key rotation, audience validation, and expiry are part of the intended trust boundary.

| JWT claim | Intended meaning |
| --- | --- |
| `sub` | Authenticated subject identity |
| `actor` | Acting workload identity. For direct operation requests, it matches the authenticated subject. Delegation semantics remain deferred. |
| `iss` | Trusted issuer |
| `aud` | Single intended receiver for the operation JWT |
| `iat` | Issuance time |
| `exp` | Expiration time bounded by the operation TTL and authoritative assignment expiry |
| `jti` | Unique token identifier |
| `reg.runId` | Authorized scan identifier |
| `reg.assignmentId` | Identifier of the verified assignment for the scan and requesting workload |
| `reg.targets` | Authorized target resources |
| `reg.actions` | Exactly one authorized operation |

The API Gateway persists optional assignment metadata and a SHA-256 credential hash inside the existing scan record. It creates one Orchestrator assignment per scan when the scan is Initializing. The initial lifetime is 1,800 seconds, configurable from 60 to 3,600 seconds. The assignment can support issuance during Initializing and Running while active and unexpired. Entering Cancelling or a terminal state revokes any active assignment in the same scan write. Renewal, reassignment, reactivation and recovery are deferred.

The Orchestrator receives the scan-specific assignment credential through the future authenticated initiation handoff. It retains the credential in deterministic execution context outside model-visible data. For issuance, the API Gateway verifies the authenticated issuer's request containing the TokenReview-derived workload and the assignment credential, and returns current scope and safe assignment metadata. OPA evaluates verified metadata and scope without the secret. The Tool Gateway and Worker Dispatcher use the assignment ID and authenticated workload to check current assignment validity. The original assignment credential stays out of operation JWTs, queues and worker inputs.

Module 4.6.6 adds two approved private paths. The Orchestrator can ask the Issuer to review the API Gateway's projected token for `vio-orchestrator`. The Issuer first authenticates the Orchestrator, then uses its existing TokenReview permission to check the exact Gateway ServiceAccount and intended audience. The review authenticates the sender only. Initiation requires separate OPA authorization and current assignment and scan state.

Module 4.7 approves private audit ingestion for the Issuer, Tool Gateway and Orchestrator. Audit uses its dedicated create-only TokenReview grant to check the exact caller and the `vio-audit-service` audience, then enforces a producer and event-type API decision through the existing OPA waypoint. It acknowledges only journaled append-only inserts. Protected acceptance fails closed if delivery fails. Audit never sends its ingestion decisions back through the ingestion endpoint. The separate, read-only Orchestrator handoff verifier uses the Gateway's existing reviewer grant, checks the `vio-api-gateway` audience and exact Orchestrator identity, enforces OPA and verifies the current assigned proof. It returns no secret or hash. The [Module 4.7 verification report](docs/workload-security-testing.md#module-47-runtime-acceptance-on-kind) also records the isolated receiver and TLS Redis verification paths. These acceptance paths do not start scans, release live workload credentials or dispatch Jobs.

The Tool Gateway uses its own projected `vio-api-gateway` token to request current operation scope on a separate API Gateway listener. It receives safe assignment and scope metadata. The independent receiver check compares that metadata with the JWT and request, then requires an OPA operation allow. Revocation therefore denies a new request even with a still-valid token. Dedicated port restrictions in Ambient and exact ServiceAccount ingress in Calico protect both paths. [Private receiver configuration](infrastructure/istio/receiving-mesh/README.md)

See the [issuer implementation and activation requirements](apps/workload-identity-issuer/README.md) for the operation JWT wire format and deferred token exchange and verification.

```mermaid
flowchart TD
    Requester["Requesting workload"] -->|"Authenticate to issuer"| Issuer["Workload Identity Issuer"]
    Scope["API-owned authoritative scan state"] -->|"Verify assignment credential and return current scope"| Issuer
    Scope -->|"Recheck current assignment"| Tool
    Issuer -->|"Short-lived signed JWT with audience and scoped permissions"| Caller["Authenticated caller"]
    Issuer -->|"Short-lived credential scoped to scan and job"| Worker["Authorized Job"]
    Worker -->|"Artifact or result API"| Receiver
    Caller -->|"Internal API"| Receiver["Receiving service validates request and identity"]
    Caller -->|"Agent A2A or operation"| Tool["Tool Gateway validates request and identity"]
    Scope -->|"Independently verified context"| OPA["OPA evaluates policy"]
    Policy["Common authorization rules and workload permissions"] --> OPA
    Issuer <-->|"Credential issuance decision"| OPA
    Issuer -->|"Deny or unverifiable"| Deny
    Receiver <-->|"API decision"| OPA
    Tool <-->|"A2A or operation decision"| OPA
    Receiver -->|"Allow"| APICall["Run authorized API handler"]
    Tool -->|"Allow"| Forward["Forward authorized A2A or publish approved operation"]
    Receiver -->|"Deny or unverifiable"| Deny["Reject and audit"]
    Tool -->|"Deny or unverifiable"| Deny
```

### Authorized worker execution

The approved Dispatcher scope boundary is a dedicated private API Gateway route. The Gateway uses TokenReview to authenticate the Dispatcher ServiceAccount for the Gateway audience, then requires an independent OPA API allow. The Dispatcher independently reads the immutable execution grant and checks current scope. The Tool Gateway scope boundary remains separately authorized.

Worker credential eligibility binds the active execution, scan and attempt to the registered worker ServiceAccount, trusted Job UID and owning Pod UID. The Dispatcher records those UIDs from trusted Kubernetes observations. The Issuer checks the projected worker token through TokenReview and compares its authenticated Pod UID with the recorded binding. Receiving services independently check current execution and artifact ownership. Worker bootstrap does not transfer the Orchestrator assignment credential. Module 6 verifies these boundaries in isolated fixtures. Live dispatch and worker credential issuance remain gated.

The execution queue and results queue share Redis and BullMQ infrastructure. The Tool Gateway alone produces execution messages, and the Worker Dispatcher consumes them. Finding Processing alone produces and consumes results messages through its collection and processing modules. Execution messages carry approved execution record references. Results messages carry validated artifact or result references.

Queue membership conveys no authorization. Before launching a Job, the Dispatcher independently verifies the authoritative approval record, job identity, current scan scope, authorization expiry, relevant lifecycle state and arguments. Use unique job identifiers, idempotent processing, bounded retries, timeouts and reconciliation. Keep repository contents, large scanner outputs, signing keys and bearer tokens out of queue messages. Agents and workers receive no direct queue publishing credentials.

```mermaid
flowchart LR
    Orch["Orchestrator"] -->|"Authenticated operation request"| Gate["Tool Gateway validates tool, target and arguments"]
    Gate <-->|"Operation decision"| OPA["OPA"]
    Gate -->|"Allowed"| Record["Persist approved execution record"]
    Record -->|"Reference only"| Exec["BullMQ execution queue"]
    Exec --> Dispatch["Worker Dispatcher independently verifies authorization"]
    Record -->|"Trusted approval and job identity"| Dispatch
    Scope["Authoritative scan scope and lifecycle"] --> Dispatch
    Dispatch -->|"Restricted RBAC and native admission"| Job["Registered isolated Kubernetes Job"]
    Job -->|"Authenticated, job-scoped submission"| Collector["Finding Processing Result Collector and Validator"]
    Collector <-->|"Incoming API decision"| OPA
    Collector -->|"Validated checkout snapshot"| Grid["Temporary GridFS snapshot"]
    Collector -->|"Validated commit and snapshot metadata"| Bind["API-owned scan binding"]
    Collector -->|"Validated scanner result reference"| Results["BullMQ results queue"]
    Results --> Processor["Finding Processing normalize and score"]
    Processor --> Mongo["MongoDB processed findings"]
    Gate -->|"Denied or unverifiable"| Reject["Reject and audit"]
    Dispatch -->|"Invalid or unauthorized"| Reject
    Collector -->|"Invalid or unauthorized"| Reject
```

## Trust boundaries and agent security

Treat user input, repository files and comments, retrieved RAG documents, memory contents, A2A responses, tool responses, scanner output, and model plans as untrusted. The protected boundaries are request entry, workload identity, policy enforcement, queue consumption, worker isolation, artifact transfer, and scan-scoped storage and retrieval.

- Separate trusted instructions from untrusted data. Validate structured model outputs, tool arguments, A2A payloads, and scanner results before use.
- Use registered tool capabilities, least-privilege identities, scan-scoped permissions, and deterministic authorization independent of model reasoning. Models cannot execute tools directly.
- Prevent unauthorized memory access and arbitrary code execution. Redact secrets before sending context to a model.
- Limit agent iterations, execution time, and resource consumption. Handle failures explicitly and contain cascading failures.
- Audit security decisions and workload actions with scan-level correlation. Secure and verify agent, tool, and container supply chains.

These are intended security controls. Implementation and verification are tracked in the relevant roadmap modules.

## Kubernetes and container architecture

```mermaid
flowchart TB
    subgraph APP["vio-app"]
        Dash["Angular dashboard"]
        API["Express API Gateway"]
        Orch["Orchestrator"]
        Intel["Repository Intelligence"]
        Rem["Remediation"]
        Dash --> API
        API -->|"Authenticated API request with receiver enforcement"| Orch
    end
    subgraph PLATFORM["vio-platform"]
        Gate["Tool Gateway"]
        OPA["OPA official runtime"]
        Disp["Worker Dispatcher"]
        Issuer["Workload Identity Issuer"]
        Find["Finding Processing Service"]
        Memory["Memory Service"]
        Audit["Audit Service"]
    end
    subgraph WORKERS["vio-workers"]
        Checkout["Ephemeral checkout Jobs"]
        Scan["Ephemeral scanner Jobs"]
    end
    subgraph DATA["vio-data"]
        Mongo["MongoDB and GridFS"]
        Redis["Redis / BullMQ"]
        Qdrant["Qdrant when required"]
    end
    Host["Local Mac host with restricted Qwen via Ollama endpoint"]
    API --> Mongo
    Orch <-->|"Incoming API decision"| OPA
    Orch -->|"Authenticated A2A and operation requests"| Gate
    Orch -->|"Restricted inference access"| Host
    Gate <-->|"A2A and operation decisions"| OPA
    Gate -->|"Authorized A2A"| Intel
    Gate -->|"Authorized A2A"| Rem
    Gate -->|"Approved execution record references"| Redis
    Redis -->|"Execution queue consumed and revalidated"| Disp
    Find <-->|"Validated references on results queue"| Redis
    Find <-->|"Incoming API decisions"| OPA
    Checkout -->|"Authorized snapshot upload"| Find
    Scan <-->|"Authorized snapshot and result API"| Find
    Intel -->|"Authorized snapshot read"| Find
    Rem -->|"Authorized evidence read"| Find
    Orch -->|"Authorized processed results API"| Find
    Find -->|"Artifacts and findings"| Mongo
    Disp -->|"Restricted Job RBAC"| Checkout
    Disp -->|"Restricted Job RBAC"| Scan
    Memory --> Qdrant
    Audit --> Mongo
```

Use Deployments and Services where appropriate for long-running components. Use StatefulSets and PVCs or approved environment-specific equivalents for stateful components. Checkout and scanner workloads use ephemeral Jobs. Only the Worker Dispatcher receives restricted Kubernetes RBAC to manage worker Jobs. Native validating admission policies independently restrict worker Job templates, service accounts, images, volume types, and workload security settings. Application OPA authorization and Kubernetes admission enforce separate boundaries.

| Area | Intended controls |
| --- | --- |
| Isolation and identity | Namespace isolation, Pod Security Standards and admission enforcement, least-privilege RBAC, dedicated service accounts, and disabled automatic service account token mounting for scanner workers |
| Network | Default-deny NetworkPolicies and restricted ingress and egress. Allow only required internal paths and approved external checkout or scanner destinations. Checkout receives restricted GitHub egress. Scanner workers operate offline wherever practical. Use an egress control capable of destination or hostname enforcement where required. Standard NetworkPolicy alone does not provide hostname filtering. |
| Container runtime | Non-root execution, read-only root filesystems, writable temporary storage only where needed, dropped Linux capabilities, disabled privilege escalation, seccomp, and AppArmor where supported. Privileged containers, Docker socket access, and unnecessary host mounts are prohibited. |
| Workload limits | CPU and memory limits, execution deadlines, and Job cleanup policies |
| Supply chain and sandboxing | Trusted and pinned images, image scanning and supply chain verification, and stronger sandbox runtimes where the threat model requires them |

Use Kind initially and EKS later, with shared Kustomize bases and environment overlays.

### Istio Ambient transport

The approved mesh amendment adds Istiod, Istio CNI, ztunnel, and Kubernetes Gateway API resources for selective future waypoints. Calico remains the primary CNI for interfaces, IP addressing and NetworkPolicy enforcement. Istio CNI chains after Calico and configures traffic interception in enrolled Pod network namespaces. A ztunnel on each node proxies Layer 4 traffic and uses HBONE, an HTTP CONNECT tunnel over mutual TLS, between mesh data-plane endpoints. Istiod distributes discovery and policy configuration and issues short-lived certificates for SPIFFE workload identities derived from Kubernetes ServiceAccounts. No application sidecars are needed.

Istio CNI and ztunnel are trusted node infrastructure. Their host filesystem and network namespace access are confined to the Istio infrastructure namespace. A compromised node proxy could observe or alter traffic handled on that node and misuse identities delegated to it. Compromise of Istiod or its signing material can affect the mesh trust domain. Applications and workers receive no Istio infrastructure credentials or exception to restricted Pod Security.

The selective OPA waypoint enforces Layer 7 restrictions on OPA decision and management APIs. Namespace-scoped STRICT PeerAuthentication rejects plaintext at enrolled destinations. Istiod signs certificates for node-local workload ServiceAccount identities, and ztunnel holds and renews the keys. Replicas using the same namespace and ServiceAccount share an identity. Module 4.6.2 verified certificate trust and STRICT transport on disposable Kind workloads. Module 4.6.4 applies STRICT to the enrolled application and platform namespaces on Kind for the OPA path. Worker and data enrollment and application credential integration are separate rollout steps. See the [workload identity and strict mTLS guide](infrastructure/istio/STRICT-MTLS.md). Mesh mTLS terminates at data-plane endpoints. It does not provide an application with a verified peer identity or make caller-supplied identity headers trustworthy. TokenReview bootstrap, the Workload Identity Issuer, assignment credentials, scoped JWTs and independent centralized OPA checks still apply at their established boundaries. No application communication paths or ownership change. See the [Kind Ambient installation and verification guide](infrastructure/istio/README.md).

The destination waypoint enforces HTTP method, path and verified caller on the selected Service. The destination ztunnel enforces a separate Layer 4 restriction that denies traffic from principals other than that waypoint. That restriction covers routes that reach the Pod without traversing the labeled Service. Module 4.6.3 verified these controls on isolated Kind workloads. Module 4.6.4 activates the OPA-only waypoint on Kind for the Issuer, Tool Gateway and API Gateway decision paths. OPA separately denies management and diagnostic requests. Module 4.6.5 adds a dedicated private Gateway listener on TCP 3002 for assignment verification. Istio explicitly denies every other principal on that port, even when an overlapping public ALLOW applies. Calico matches the issuer's exact ServiceAccount and namespace for HBONE. The Gateway validates a projected token for its own audience and enforces the existing OPA API permission. The same controls apply to Service DNS and direct Pod IP. The public listener stays on loopback and has no assignment verification route. Kind verification uses synthetic assignments. Live credential issuance remains disabled until authenticated audit delivery can be verified. See the [private assignment bootstrap guide](infrastructure/istio/assignment-mesh/README.md), the [OPA mesh policy guide](infrastructure/istio/opa-mesh/README.md) and [workload communication matrix](infrastructure/istio/WAYPOINT-AUTHORIZATION.md).

### Local LLM development

Ollama runs natively on the developer’s Apple Silicon Mac outside Kind. Start it manually with [`scripts/start-ollama.sh`](scripts/start-ollama.sh), inspect API health and model state with [`scripts/check-ollama.sh`](scripts/check-ollama.sh), and unload the model and stop the Vio-managed server with [`scripts/stop-ollama.sh`](scripts/stop-ollama.sh).

| Setting | Local value |
| --- | --- |
| Provider | Ollama |
| Model | `qwen3.5:4b` |
| Quantization | Q4_K_M (GGUF, verified with `ollama show`) |
| Default context | 4,096 tokens |
| Concurrent inferences | 1 |
| Maximum loaded models | 1 |
| Idle model timeout | 2 minutes |
| Inference request settings | Temperature 0.1 and thinking disabled initially where supported |
| Endpoint | `http://127.0.0.1:11434` |

The Orchestrator, Repository Intelligence and Remediation agents will eventually share this instance. Each agent keeps its own context, system instructions, workload identity and authorization. The endpoint is loopback-only, cloud inference is disabled, and startup is manual. Kubernetes access to the host inference endpoint is deferred.

When installing the model on Apple Silicon, use `ollama pull qwen3.5:4b --runner llamacpp` to select the Q4_K_M variant under the requested tag. Confirm the quantization with `ollama show qwen3.5:4b` before running inference.

## Data storage and ownership

- **MongoDB** stores scan records, repository metadata and inventory, execution status, worker job metadata, processed findings, risk priorities, remediation recommendations, and audit events where appropriate. GridFS in the same MongoDB infrastructure stores temporary snapshots and artifacts. User, organization and tenant collections are outside scope.
- **Redis and BullMQ** provide the execution and results queues. **Qdrant** is reserved for vector retrieval when needed. Authorized access to memory is mediated by the Memory Service.

| Owner | Authoritative data and responsibilities |
| --- | --- |
| API Gateway | Scan scope and validated scan state transitions, including accepting validated snapshot binding and completion updates |
| Tool Gateway | Approved execution records |
| Worker Dispatcher | Kubernetes execution status |
| Finding Processing Service | Processed findings and artifact handling, including validated snapshot metadata |
| Memory Service | Controlled memory access |
| Audit Service | Security audit events |

Use restricted service credentials, with collection and operation access limited to the service's role. Shared database libraries provide code reuse. They grant no shared credentials or unrestricted collection access.

### Repository snapshots and artifacts

1. The Checkout Job clones the authorized public GitHub repository.
2. Checkout pins the repository to a commit SHA.
3. Checkout produces a bounded snapshot.
4. Checkout uploads the snapshot to Finding Processing through an authenticated and authorized internal endpoint.
5. Finding Processing verifies metadata, size, checksum, integrity, and association with the authorized Job.
6. The API Gateway's validated scan state transition binds the verified commit SHA and immutable snapshot identity to the trusted scan record.
7. Authorized agents and scanner workers retrieve the same immutable snapshot through the restricted artifact interface. Worker access uses narrowly scoped scan- and job-bound credentials.
8. Workers safely extract the snapshot into isolated temporary workspaces.
9. Finding Processing cleans up temporary artifacts according to the retention policy.

Bound archive sizes and extraction resources. Reject path traversal, unsafe symlinks, and archive bombs. Workers receive no direct MongoDB credentials. Kubernetes `emptyDir` is pod-local. Persist scan metadata, redacted evidence, findings and remediation recommendations for historical dashboard access after the temporary artifacts expire.

## Nx module boundaries

Use `type:frontend`, `type:service`, `type:agent`, `type:worker`, and `type:lib` plus the component's `scope:<directory-name>` tag when projects are registered. Keep placeholders outside the Nx project graph. The [component import allowlist](docs/README.md#planned-dependency-restrictions) describes intended source dependencies.

Frontend imports of backend database and queue implementations are prohibited. Agents cannot import dispatcher internals, and workers cannot import agent implementations. Shared libraries cannot depend on application implementations. Independently deployed components communicate through defined interfaces. Tool execution stays behind the authorized execution boundary. Nx restrictions govern development-time imports. Runtime controls enforce access independently.

## Outstanding implementation decisions

| Area | Details to resolve in the relevant implementation module |
| --- | --- |
| Workload identity | Initial workload authentication, exact JWT claim semantics and exchange, delegation and job credential binding, verification key distribution and signing key rotation |
| Execution records and Jobs | Record validation and publish recovery, cancellation and restart reconciliation, and the concrete native admission and restricted egress mechanisms |
| Snapshots and artifacts | GridFS metadata and API schemas, archive format, integrity and extraction controls, size limits, retention and cleanup schedules |
| Results | Submission and processing contracts, persistence and retry behavior, and the scan and execution summary interfaces |
| Scanner database updates | Trusted sources, verification, cadence and offline distribution to Jobs |

Use the architecture change-control process for choices that alter the approved baseline.
