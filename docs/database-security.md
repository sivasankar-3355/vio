# Database security

Module 2.7 provisions the eight application collections in `vio` on local MongoDB 8.0.32. The application layer continues to own scan scope, lifecycle transitions, and trusted associations. The [validator definitions](../infrastructure/docker/mongodb/database-validators.mjs) and [provisioning manifest](../infrastructure/docker/mongodb/database-provisioning.mjs) are the executable definitions.

## Ownership and effective access

All grants apply to named collections in the service database and inherit no roles. A dash means no grant. Provisioning and maintenance are administrative operations for all eight collections.

| Collection | Owner and runtime role | Read | Write | Retention |
| --- | --- | --- | --- | --- |
| `scans` | API Gateway · `vio_api_scans` | find | insert, update | Keep authoritative scope, lifecycle and historical scan metadata |
| `execution_authorizations` | Tool Gateway · `vio_tool_gateway_execution` | find | insert | Keep approvals for provenance. Execution expiry does not delete records |
| `execution_states` | Worker Dispatcher · `vio_worker_dispatcher_execution` | find | insert, update | Keep lifecycle and execution provenance |
| `findings` | Finding Processing · `vio_finding_processing` | find | insert, update | Keep normalized and redacted historical evidence |
| `remediation_recommendations` | Finding Processing · `vio_finding_processing` | find | insert, update | Keep recommendations associated with historical findings |
| `artifacts` | Finding Processing · `vio_finding_processing` | find | insert, update | Binary retention is temporary. Keep required provenance after cleanup |
| `audit_events` | Audit Service · `vio_audit_writer` | — | insert | Append-only for the writer. Administrative retention policy is pending |
| `memory_metadata` | Memory Service · `vio_memory_metadata` | find | insert, update | Expired or quarantined records leave eligible results. Coordinate actual cleanup with semantic storage |

The Dispatcher also has `find` on `execution_authorizations`. Finding Processing currently has no execution-record grant. The existing `vio_api_scans` role retains `find`, `insert` and `update` on `scans` and adds `find` only on `findings` and `remediation_recommendations`. Finding Processing retains all write ownership for processed results. The API has no access to artifact metadata or GridFS. Orchestrator, Repository Intelligence, Remediation, checkout and scanner workers, and the dashboard receive no direct MongoDB access. No runtime role can delete data, administer users or roles, create unrelated collections, drop collections or databases, administer indexes or validators, or bypass validation. MongoDB can implicitly create a missing standard collection with its existing collection-specific insert grant. Keep provisioning ahead of runtime writes and keep collection drops under administrative control. [MongoDB collection creation privileges](https://www.mongodb.com/docs/v8.0/reference/method/db.createcollection/#access-control).

The local administrator authenticates in `admin` and holds the local initialization role. The dedicated local API identity authenticates in `vio` and holds only `vio_api_scans`. The five remaining roles are defined without permanent users. Service startup uses only its own runtime URI. Keep local passwords in owner-readable, Git-ignored environment files or use approved secret injection. Future Kubernetes deployments should mount or inject a separate Secret per service and keep provisioning credentials separate. The local Docker deployment remains loopback-only and does not establish production isolation.

## Provisioning and maintenance

1. Start local MongoDB using the [Compose guide](../infrastructure/docker/mongodb/README.md). Keep the existing volume and pause Vio writers while provisioning.
2. Use the ignored local administrator and API settings in `infrastructure/docker/mongodb/.env`. Run `node infrastructure/docker/mongodb/provision-database.mjs` from the repository root. The command works on initialized volumes because it runs as an explicit administrator operation. Docker init hooks run only on first initialization.
3. Provisioning checks existing collection, validator, index, role and API account definitions. It scans existing documents against the candidate validators without printing their contents. It creates missing definitions and only grants the scan role to the existing unprivileged dedicated API account, or creates that account with the dedicated password if missing. It leaves existing credentials and matching definitions in place. On the exact prior scan-only API role, it adds only the two read grants. Any other role drift blocks provisioning for review.
4. Review reported drift, invalid records or duplicate keys using a separate administrative session. Resolve them through a deliberate migration before retrying. Provisioning never drops resources, fixes data, changes an existing conflicting definition, or calls `syncIndexes`. Definition changes are separate MongoDB operations. If an apply-phase failure leaves some changes installed, resolve the failure and rerun to verify or complete the rest.

Runtime Mongoose connections keep automatic collection and index creation off. No provisioning credentials are used by normal startup. The server uses strict and error validation on the eight collections. There is no TTL-based cleanup. [MongoDB 8.0 validation levels](https://www.mongodb.com/docs/v8.0/core/schema-validation/specify-validation-level/).

## Validators and indexes

Every implemented collection requires a lowercase UUID v4 string in `_id` and uses the built-in unique `_id_` index. Validators use MongoDB's BSON-aware `$jsonSchema` and single-document expressions. Top-level documents and named nested shapes reject unexpected properties. The Mongoose models disable the version key. Optional fields are omitted in normal writes when absent.

| Collection | Validated BSON fields and relationships | Secondary indexes |
| --- | --- | --- |
| `scans` | Repository shape, ordered registered scope, status, dates, optional paired snapshot fields | `scan_history_order` on `(createdAt DESC, _id DESC)`<br>`scan_history_status_order` on `(status, createdAt DESC, _id DESC)` |
| `execution_authorizations` | Scan and repository, action equals worker, scanner-only snapshot, bounded idempotency key and workload, dates with expiry after authorization | Unique `scan_idempotency_unique` on `(scanId, idempotencyKey)` |
| `execution_states` | Status, bounded integer attempt count, dates, optional job and safe failure code | None |
| `findings` | Scan and execution, snapshot, category and matching location and provenance, severity and confidence, bounded evidence and risk, redacted secret evidence shape, SHA-256 fingerprint, dates | Unique `scan_fingerprint_unique` on `(scanId, fingerprint)`<br>`finding_execution` on `executionId`<br>`finding_history_order` on `(createdAt DESC, _id DESC)`<br>`finding_scan_history_order` on `(scanId, createdAt DESC, _id DESC)` |
| `remediation_recommendations` | Scan and finding IDs, bounded recommendation, optional code example and model, source and dates | `recommendation_finding_scan` on `(findingId, scanId, _id)` |
| `artifacts` | Scan and execution, type/worker mapping, status and dates, shape of validated data and approved storage reference, SHA-256 and bounded byte counts | `artifact_scan` on `(scanId, _id)`<br>`artifact_scan_execution` on `(scanId, executionId, _id)`<br>Partial unique `artifact_gridfs_file_unique` on `validated.storage.fileId` |
| `audit_events` | Event type and matching category, bounded producer and actor, optional scan, execution and correlation fields, bounded resource, safe codes, dates and schema version | Partial `audit_scan_recording` on `(scanId, recordedAt DESC)`<br>Partial `audit_execution_recording` on `(executionId, recordedAt DESC)`<br>Partial `audit_trace` and `audit_request` on the respective correlation IDs |
| `memory_metadata` | Scan scope, source variant, untrusted classification, status, dates, optional SHA-256 hash and opaque point reference | `memory_scan_status` on `(scanId, status, _id)`<br>Partial unique `memory_point_unique` on `semanticStorage.pointId` |

Current writes and reads use primary keys, deduplication keys, and stable scoped ordering. The leading index key in `scan_idempotency_unique` serves scan-association lookup. Scan history uses the two compound indexes for descending creation time and UUID ordering. The status-filtered query uses equality on the leading status key. Scan details use the primary index. Public findings use the global and scan-specific history indexes and apply exact severity and category filters. Reassess dedicated filter indexes with representative volume. The bounded recommendation join matches finding and scan IDs and uses the existing association index for UUID order. Evaluate reconciliation and expiry query indexes when those paths are implemented. There are no indexes over free-text evidence.

### Future storage

Finding Processing owns the service-controlled `artifacts` GridFS bucket. Its future collections `artifacts.files` and `artifacts.chunks` have no runtime grants or application validators. When binary handling is implemented, provision the driver-compatible `(filename, uploadDate)` and unique `(files_id, n)` indexes administratively. Grant `find` and `insert` for implemented operations. The current Node.js driver inspects indexes on the first upload to an empty bucket. Verify this path with collection-scoped `listIndexes` and administrator-installed indexes before enabling uploads. Grant `remove` only when the implemented upload-abort or controlled cleanup path needs it. Metadata expiry and binary cleanup remain separate. [MongoDB 8.0 GridFS](https://www.mongodb.com/docs/v8.0/core/gridfs/).

Memory stores optional opaque point references only. Future Qdrant access belongs to the Memory Service identity, with authorization-derived scan filters, checks against authoritative metadata, and coordinated expiry and deletion. No semantic storage credentials or deployment are provisioned.

Module 7 exercised GridFS streaming using the same bucket name in a disposable database. Its temporary Finding Processing identity had collection-specific `find`, `insert`, `remove`, and `listIndexes` on the binary collections. The restricted Gateway account could bind scan metadata and was denied GridFS reads. The fixture did not change deployed roles or database definitions. See the [checkout fixture and limits](../workers/repository-checkout/README.md).

## Repository review and verification

Repositories construct their own filters and update operators from runtime-validated IDs, cursors, strict input schemas and allowlisted lifecycle changes. Scope fields are excluded from ordinary scan updates. Duplicate keys and database failures are translated to stable errors without raw diagnostics. Scoped lists use deterministic keyset order, return at most 50 records, and apply a five-second server-side query limit. Indexed single-record operations and lifecycle updates keep fixed shapes. Connection configuration bounds pool size, pool checkout wait, server selection, connection and socket inactivity. Returned records use defined application contracts. There are no caller-selected sort or projection fields.

The opt-in `npm run test:database:integration` suite creates a disposable database and six temporary runtime identities. The local administrator provisions and removes that isolated database and identities. Direct-driver tests cover valid persistence, all eight unique primary keys, BSON rejection (MongoDB code 121), cross-collection and administrative denials (code 13), validation bypass, repeated provisioning, and rejection of incompatible existing records or role definition drift. The scan and execution integration suites cover conditional writes, stale transitions and concurrent claims. Finding, artifact, audit and memory regressions cover association, uniqueness, scoped reads and lifecycle behavior. NoSQL injection regressions cover array and object identifiers, MongoDB operators, nested shapes, and unexpected update fields. See [project progress](../PROGRESS.md) for observed results.

## Processed result reads

The API Gateway uses its existing restricted account and the existing collections. Management and write grants remain with their established owners. Scan-specific reads check scan existence and constrain the finding query by the validated scan ID. The recommendation join matches scan and finding IDs and selects one record per returned non-secret finding. The API projection and DTO exclude raw reports, storage references and internal metadata. Secret-finding evidence uses the fixed redaction marker and omits persisted free text and code. The database role still permits collection reads. The response restrictions are enforced in application code.

The isolated integration suite verifies both HTTP retrieval scopes, stable pagination, association checks, index plans and repeatable grant upgrades. It checks that direct reads succeed and that writes to both result collections and reads of artifact metadata and GridFS fail with MongoDB code 13. Production authorization, artifact access and ingestion-time redaction remain separate controls.

## Remaining limits

Collection roles limit which resources a credential can access. A credential with `update` on a collection can still write fields outside the repository's ordinary update contract if the new document remains schema-valid. MongoDB validators check stored shape and selected within-document relationships. They cannot establish workload identity, authenticate evidence, verify cross-collection associations, compare prior lifecycle state, perform scan authorization or policy decisions, sanitize arbitrary content, or defend against prompt injection. Preserve application Zod and Mongoose validation, conditional updates, and future workload identity and OPA checks. Atomic execution claims provide a single database winner. Distributed job reconciliation is still required.

The [API security regression guide](api-security-testing.md) records Module 3.6 results for restricted database and HTTP operations, authentication error codes and concurrent lifecycle tests.


## Scan assignment metadata

The existing `scans` validator accepts optional assignment metadata and preserves old records. It requires the known Orchestrator workload, a UUID v4 assignment ID, a lowercase SHA-256 digest, ordered BSON timestamps, eligible scan states for active assignments and a valid revocation timestamp when revoked. The new validator rejects raw credentials. Existing API role grants and indexes are unchanged. Public projections exclude all assignment metadata.

The provisioning script recognizes the exact previous scan validator with strict/error settings. It preflights documents before updating that validator in place. Unknown validator drift and incompatible documents still stop provisioning. Pause writers and run the regular administrative provisioning command. There is no data backfill. Verification immediately denies elapsed expirations while the stored status can remain ACTIVE. No TTL index is installed. See the [assignment design](scan-assignment.md).

## Module 6 execution binding

The Dispatcher reads a narrow projection of the immutable grant with its existing find privilege. Its existing `execution_states` insert and update privileges cover the execution claim, a trusted Job UID, projected-token Pod UID association and dispatch deadline. Conditional writes bind only one Job and one Pod for an execution attempt. The validator upgrade is compatible with old execution documents. It was applied to a disposable test database. The retained Vio database was not migrated in this module.

### Module 11 scanner report processing metadata

The strict `artifacts` validator accepts optional scanner-report staging, intake receipt and processed coverage fields. Older documents remain compatible. The administrative provisioner recognizes the prior artifact validator, checks existing documents before updating it, and keeps the existing unique scan-and-fingerprint index. The Finding Processing role owns writes. The API Gateway retains existing read-only findings and remediation permissions. Disposable tests gave a separate identity the minimum GridFS permissions on `artifacts.files` and `artifacts.chunks`. No standing GridFS grant or TTL was added.

An available report is bound to an accepted execution attempt. Processing records a summary only after the normalized writes succeed. A conditional repository update prevents replacing the summary. Database validation constrains shape and persisted associations within the document. Independently checking current grant, assignment and execution ownership remains a service responsibility. Explicit cleanup removes both GridFS files and chunks, then marks the artifact deleted and preserves coverage and provenance.
