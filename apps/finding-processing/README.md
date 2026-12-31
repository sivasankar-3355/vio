# Finding Processing Service

Owns worker result intake, temporary repository snapshots and artifacts, and processed findings. The Result Collector authenticates and authorizes submissions and binds them to authoritative scan and job records. The Result Validator enforces output schemas and size limits and redacts sensitive values. The artifact module handles temporary GridFS storage and restricted uploads and reads.

The collector publishes only validated scanner result references to the BullMQ results queue. The processing module consumes those references, normalizes and deduplicates findings, computes deterministic risk priorities, and persists findings. Checkout snapshots follow their own validation and scan-binding path. They bypass vulnerability normalization and risk scoring.

The service exposes result status, processed findings, and execution summaries to the Orchestrator through an authorized internal API. It has no Kubernetes workload-management permissions.

It imports the Finding Normalizer, Risk Engine, Shared Types, Scanner SDK, Database, Queue, and Observability shared libraries. See [Architecture v1.0](../../ARCHITECTURE.md#finding-processing-service).

## Module 2.4 persistence

The service directory contains strict Zod persistence schemas and a repository over the native MongoDB collections on an explicitly connected Mongoose connection. It remains outside the Nx project graph and has standalone type checking, lint and Vitest coverage through the workspace scripts. Collection and index creation is a separate [administrative step](../../infrastructure/docker/mongodb/README.md#finding-and-remediation-provisioning).

### Findings

`findings` stores a server-generated lowercase UUID v4 as MongoDB `_id` (exposed as `findingId`), the associated scan and execution UUIDs, and the verified snapshot reference (40 lowercase hexadecimal commit characters and an opaque artifact ID). It stores category, title, description, normalized severity, original scanner severity when available, optional confidence, provenance, optional structured classification, location, bounded evidence, a fingerprint, optional risk metadata, and server-generated creation and modification timestamps.

Normalized severity uses the existing `critical`, `high`, `medium`, `low` and `informational` labels, with `null` for unavailable severity. Original scanner severity stays separate. Confidence is optional and uses `high`, `medium`, `low` or `unknown`. Missing values are never filled with inferred severity, confidence or scanner metadata. Provenance requires the scanner ID to match the finding category. Scanner version, rule ID, ruleset version, vulnerability database version and detection timestamp are stored when available. The execution and verified snapshot stored at the top level apply to that provenance.

Optional classification supports CVE, CWE, GHSA, OSV database IDs, namespaced OWASP categories such as `OWASP-API-2023:API01` and source-provided CVSS version, score and vector. Validation checks identifier syntax, vector shape and version, and basic score bounds. It does not fetch references, prove an identifier exists, validate every metric value or recompute a score from its vector. Classification stores identifiers only. See the [GHSA identifier format](https://github.com/github/docs/blob/main/content/code-security/concepts/vulnerability-reporting-and-management/github-advisory-database.md), [OSV schema](https://ossf.github.io/osv-schema/), and [FIRST CVSS representations](https://www.first.org/cvss/data-representations).

| Category | Location | Future fingerprint inputs |
| --- | --- | --- |
| `sast` | Source file and starting line, with optional end line and columns | Rule ID, path and stable code location |
| `sca` | Ecosystem, package, installed version, manifest location and optional fixed version | Ecosystem, package, installed version, manifest and advisory identifier |
| `secrets` | Secret type, file and starting line, plus an optional safe scanner-generated fingerprint | Secret type, rule and location using only safe metadata |
| `api-security` | Endpoint path, HTTP method and contract or source file | Rule, method, endpoint and source identity |
| `container` | Dockerfile or Kubernetes configuration with optional image, SHA-256 digest and affected package/version | Rule or advisory, file, immutable image digest and package/version when available |
| `iac` | Terraform file, resource type, resource identifier and policy identifier | Policy, path and resource identity |
| `ai-security` | Component identifier, security rule and affected source or configuration file | Rule, component and affected location |

File locations use canonical repository-relative paths with forward slashes. Absolute, drive, UNC, encoded, traversal, control-character and ambiguous segment forms are rejected. Validation preserves the spelling of accepted paths and never resolves them on disk. Positions are positive integers and ranges must be ordered. Archive, filesystem and symlink safety belong to checkout and artifact handling.

Evidence allows up to eight entries containing redacted source or configuration text (2,048 characters per entry), bounded structured vulnerability metadata, or a validated artifact reference. Secret findings require one fixed `[REDACTED]` evidence marker. A scanner fingerprint, if retained, uses 64 lowercase hexadecimal characters and must come from a safe method that never hashes raw low-entropy credentials as a substitute for redaction. Scanner-specific sanitization must happen before persistence, including for descriptions, location metadata, evidence excerpts and recommendations. Schema limits cannot establish that text is secret-free or that an artifact is authorized. Raw reports, repository snapshots, credentials, workload JWTs and full model prompts do not belong in these documents.

A fingerprint is a 64-character lowercase hexadecimal digest supplied to the repository. MongoDB enforces uniqueness of `(scanId, fingerprint)`, so the same fingerprint can be stored in different scans. A duplicate signals a conflict and leaves the existing finding intact. The Finding Normalizer will define the category-specific digest inputs and versioning. Inputs must remain stable across retries, exclude execution IDs and raw secrets, and use trusted repository context. Cross-scanner correlation and preservation of additional observations are deferred. The repository itself computes no fingerprint.

Risk is optional and has no default. A later deterministic evaluation can supply priority, an optional score on a 0–100 scale, evaluation version and timestamp, and structured factors such as confidence, CVSS, exploitability, exposure or asset importance. Static evidence alone cannot establish runtime exploitability. The Risk Engine owns evaluation.

### Recommendations

`remediation_recommendations` uses a server-generated lowercase UUID v4 as `_id` (exposed as `remediationId`). Each record contains the scan and finding IDs, summary, detailed recommendation, an optional affected file location and bounded code example, source (`remediation-agent`), optional model provenance (provider, name and version), and server-generated creation and modification timestamps. Recommendations are untrusted text for human review. They do not change severity, evidence, provenance or finding resolution and are never executed.

The repository checks the referenced finding with its scan ID before inserting a recommendation. The regular application interface provides no finding deletion or reassignment that could invalidate the relationship. MongoDB does not enforce a foreign key. Future deletion or retention work must coordinate related records. An authenticated submission path must independently authorize the scan and derive or verify the finding association.

### Repository interface and verification

The repository accepts a connected service database and exposes finding creation, scan-scoped finding reads and lists, and recommendation creation and lists scoped by scan and finding. Lists return at most 50 records, ordered by fingerprint for findings and by recommendation ID for recommendations. Supply the last record's key as the optional exclusive cursor. Callers cannot pass MongoDB filters or operators. The repository has no generic update or delete methods. Driver failures are surfaced as sanitized errors.

The future result validator must verify the execution, scan, scanner identity, and snapshot and artifact associations against authoritative records. Structural checks alone do not authorize access or submissions. No service, endpoint, ingestion, normalization, risk calculation or model invocation is started by this module.

## Module 2.5 snapshot and artifact metadata

Finding Processing owns `vio.artifacts`. Its strict schema stores a server-generated UUID `artifactId` as MongoDB `_id`, `scanId`, `executionId`, registered `workerType`, artifact `type`, lifecycle `status`, and creation and modification timestamps. It can also store validated binary metadata, validation and retention timestamps, a bounded failure code, and a deletion timestamp. The records contain metadata only. The trusted caller must independently resolve scan and execution associations before invoking the repository. Only checkout produces a `repository-snapshot`. The seven scanner worker types produce a `scanner-report`.

A repository snapshot reuses `{ commitSha, artifactId }` as its identity. The snapshot description adds scan ID, checkout execution ID, the authorized canonical repository and creation time. The API Gateway derives the repository from the approved checkout and retains sole ownership of the authoritative scan binding. No separate snapshot collection is needed. Module 7 will verify the actual checkout, commit, artifact, and scan state before the API atomically binds the pair. A repeated identical binding is safe. A different pair cannot replace the authoritative snapshot.

| Verified metadata | Requirements |
| --- | --- |
| Storage | Internal GridFS `fileId` as 24 lowercase hex characters representing a BSON ObjectId. Bucket is fixed to `artifacts` by the service. |
| Integrity | `{ algorithm: 'sha256', digest }` with a 64-character lowercase hex digest of the stored bytes. The Git commit SHA is a separate identifier. |
| Size | Nonnegative safe integers for actual stored bytes, and optionally validated expanded bytes and file count on archives. |
| Repository snapshot | Full lowercase 40-hex Git commit, with `application/gzip` and `tar.gz` as the narrow metadata vocabulary supported here. |
| Scanner report | `application/json` for a sanitized scanner report. |

Only the metadata format is implemented. Module 7 confirms the archive format and determines streaming budgets, compressed and expanded limits, and file limits. Derive content type, size and SHA-256 independently after receiving the content. A caller's checksum or HTTP headers are only proposed values. Consumers can recalculate the digest. A matching checksum establishes integrity against the expected bytes. Checkout provenance and archive safety require independent checks.

| Current state | Allowed next states |
| --- | --- |
| `UPLOADING` | `VALIDATING`, `REJECTED` |
| `VALIDATING` | `AVAILABLE` with complete validated metadata, or `REJECTED` |
| `AVAILABLE` | `EXPIRED` when the retention deadline has elapsed |
| `REJECTED` | `DELETED` after confirmed binary cleanup |
| `EXPIRED` | `DELETED` after confirmed binary cleanup |
| `DELETED` | Terminal |

Interrupted uploads first move to `REJECTED` with `UPLOAD_INTERRUPTED`. Other rejection reasons are `INTEGRITY_MISMATCH`, `INVALID_CONTENT`, and `SIZE_LIMIT_EXCEEDED`. The repository accepts fixed scan-scoped identifiers and conditional lifecycle changes. The atomic transition matches scan, artifact and expected state. Validation and storage metadata are written together once. After availability, only lifecycle and deletion timestamps can change through the repository, and only through their defined transitions. Collection-scoped MongoDB credentials with update access can still bypass application-level immutability.

Future retrieval must require workload identity, token validity, audience, scan and approved execution associations, permitted retrieval action, requested snapshot binding, authoritative scan state, artifact availability and retention deadline, and authorization expiry. Finding Processing must reject expired artifacts even if a cleanup transition has yet to run. Metadata lookup itself does not authorize reads. Workers access the artifact interface through narrowly scoped job credentials and receive no direct MongoDB or GridFS access. Keep storage IDs and artifact contents out of dashboard payloads and logs.

Treat snapshots and reports as untrusted and potentially sensitive. A snapshot may contain committed credentials. Sanitize reports before persistent storage, including removal of raw detected credentials. Future archive handling must restrict entries to repository-relative paths, reject path traversal, unsafe symlinks and hard links, restrict special filesystem entries, enforce compressed and expanded size limits and file counts, apply workspace quotas and bounded extraction time, and safely clean up isolated workspaces. Repository content must never execute as part of archive processing.

Artifact retention is independent of authorization expiry. Cleanup must coordinate active uploads and consumers, referenced snapshots, interrupted and rejected uploads, orphaned GridFS files and chunks, and partial cleanup failures. GridFS separates file metadata and chunks linked by `files_id`; deleting an artifact metadata record would leave binary data behind. Snapshots and reports have distinct recovery requirements. Module 11 records the staged file ID for new scanner reports. Confirm that all required binary cleanup succeeded before changing state to `DELETED`; keep the metadata and finding provenance for historical references. Retention deadlines, cleanup scheduling, retry/reconciliation behavior, and active-consumer coordination remain deferred. See the [local provisioning and test guide](../../infrastructure/docker/mongodb/README.md#artifact-metadata-provisioning).

## Module 10 SAST intake

The isolated HTTP composition independently checks the signed worker audience and single action, current execution binding, OPA and audit before serving a snapshot or accepting a scanner report. Report JSON is strictly bounded and schema-validated before it reaches MongoDB. The retention state and report digest live in the existing artifact model. GridFS bytes are persisted before the artifact moves to `AVAILABLE`; a handoff to the results queue carries only the artifact ID. Identical retries reuse that artifact ID and a conflicting result for the same attempt fails. No result consumer or findings normalization is started by this module. [Fixture and current release limits](../../workers/sast/README.md)

## Module 11 SAST result processing

The disposable consumer reads one artifact UUID from the existing BullMQ results queue. It resolves the durable intake receipt and independently calls the Dispatcher’s private result reconciliation operation. The active-worker endpoint stays active-only. The reconciliation endpoint checks the current scan, assignment and exact attempt, including the Job and Pod IDs, and can return terminal execution state after the Job exits. The receipt must fall inside the trusted execution window. Cancelled or replaced work and unavailable authority block processing.

| Step | Enforcement |
| --- | --- |
| Intake | Accept at most 256 KiB of strict Semgrep JSON, up to 250 location records, with a pinned tool version, ruleset and rule identifiers. The DTO has no scanner message, snippet, match text, credential or raw output fields. Publish an artifact UUID only after the journaled receipt and binary metadata are available. |
| Integrity and evidence | Recalculate the report checksum, verify the corresponding snapshot against its independent checksum and commit, and check file coverage and finding line ranges against the bounded archive. Source text is used transiently to validate locations. Unsafe paths or out-of-range lines cause rejection. |
| Normalization and risk | Map registered rules to fixed text, scanner severity and supported CWE. Hash the scan, commit, category policy version, exact rule, repository path and line range. Retain up to eight distinct artifact references per exact finding. Replays do not add evidence or rewrite the first observation. The ordinal policy keeps canonical severity and omits unsupported numeric scores, CVSS and exploitability claims. Unknown severity has no priority. |
| Durable result | Require an authenticated audit acknowledgement before finding writes, then independently recheck authority before writes and summary finalization. A bounded result records the outcome, scanned and omitted file counts and number of normalized findings only after writes succeed. Interrupted processing can leave individual idempotent findings visible while coverage remains unresolved. |
| Coverage and status | `processed` requires a completed Job and a successful full report. `partial`, `unsupported` and `failed` remain distinct from a processed report with zero findings. The private Orchestrator handler is available only as a fixture composition and needs independently authenticated peer and scan-handoff verification plus an OPA allow. The approved public API still returns its existing allowlisted DTOs. |
| Recovery | A bounded single consumer retries failed deliveries. The scoped recovery helper can republish an available receipt using its same job ID. Redis deduplicates retained IDs. A report whose failed job still exists must be reconciled through queue maintenance or wait for deletion under the queue retention policy before a fresh job can be added. MongoDB uniqueness and stored coverage protect logical results across Redis retention. |
| Retention | The fixture retains report bytes for 30 minutes. Explicit cleanup removes both GridFS files and chunks before marking metadata deleted. It preserves findings and receipts and requires trusted authorization to discard incomplete work or release an expired source snapshot. Staged file IDs allow bounded cleanup of abandoned new report uploads. No production cleanup scheduler or broad orphan sweep is installed. |

The connected Kind runner used real TokenReview, OPA and journaled Audit with a synthetic snapshot and scan authority. It verified that the limited BullMQ consumer can process a report from a completed Job and that the restricted API database reader can paginate the normalized findings. See [project progress](../../PROGRESS.md#module-11-finding-processing) for the recorded results.

A trusted worker can still misrepresent how it ran its scanner. Metadata checks and immutable source evidence constrain that risk. They cannot independently prove scanner completeness or safe repository naming. Production Orchestrator transport, subject-to-assignment handoff verification, automatic retention scheduling, additional scanner adapters and any live consumer remain deferred.

## Module 12.1 SCA result processing

The protected scanner pipeline also accepts SCA results from the exact `sca-worker` / `sca` execution pair. It retains the existing worker issuance and submission routes and terminal execution lookup. The collector checks the pinned advisory database metadata and repository lockfile coordinates against the authoritative snapshot. Database availability, expiry and unsupported coverage are recorded in the SCA summary. The API read model exposes processed advisory fields without GridFS IDs, scanner output or dependency install scripts. See the [SCA worker contract](../../workers/sca/README.md) for supported inputs, resource bounds and live release gates.
