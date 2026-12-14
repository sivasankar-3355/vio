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

Run `npm run test:findings` for offline tests and `npm run test:findings:integration` after local provisioning for MongoDB tests.
