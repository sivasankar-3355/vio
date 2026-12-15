# Memory Service

Validates retrieval requests and enforces scan-scoped access to retained assessment context. Retrieved content is untrusted. Use Qdrant only when vector retrieval is needed.

## Module 2.6 memory metadata

`createMemoryRepository` stores metadata in `vio.memory_metadata`. A record contains a server-assigned UUID v4 (`memoryId`, stored as MongoDB `_id`), scan UUID, source workload identity and provenance, `UNTRUSTED` classification, lifecycle status and creation/modification timestamps. Optional fields are a SHA-256 content hash, an internal semantic point reference, an expiration timestamp, a safe quarantine reason and a deletion timestamp. Repository intelligence can reference the existing commit/artifact pair, scanner observations an execution, and normalized findings a finding. Agent summaries identify the source workload and may retain an originating memory UUID, as can the other source types. When an originating memory is specified, the repository verifies the related record belongs to the same scan. External provenance must be independently verified against authoritative records when those sources are integrated.

The optional content hash is a 64-character lowercase hexadecimal SHA-256 digest. Future content ingestion must redact first, define how to canonicalize content, and verify the digest independently. Hashes establish neither source authenticity nor content safety. Never hash raw low-entropy secrets as a substitute for redaction. Stored records, internal agent summaries and future Qdrant results all remain untrusted input. Memory cannot supply authoritative instructions, policy, scan scope, permissions, repository identity, scanner requirements or execution parameters.

| From | To | Conditions |
| --- | --- | --- |
| `ACTIVE` | `QUARANTINED` | Requires an allowlisted quarantine reason |
| `ACTIVE`, `QUARANTINED` | `EXPIRED` | Retention deadline has elapsed |
| `QUARANTINED`, `EXPIRED` | `DELETED` | Trusted caller confirms required underlying content cleanup |
| `DELETED` | None | Terminal |

Mutations conditionally match the scan, memory UUID and current state in a single MongoDB operation. Repository methods never modify scan, provenance, trust, hash or expiration after creation. If present, a semantic reference is attached once to an active and unexpired record. It contains the fixed provider `qdrant` and a point UUID. The future Memory Service configures the dataset and credentials separately. The reference is retained on deleted metadata for provenance. Cleanup, quarantine detection and an authorized quarantine release process are deferred.

Internal lookup by UUID always includes the scan UUID and can inspect ineligible records for lifecycle work. Eligible listing returns at most 50 active records in UUID order with an optional cursor. It filters elapsed retention deadlines even before a lifecycle update. The future service must authenticate callers, derive scan and operation filters from verified authorization context, apply deterministic scan filters at semantic retrieval, and verify returned references against current metadata and retention. Agents cannot select trusted filters, access MongoDB or access semantic storage directly.

No content or embeddings are persisted by this module. Future retention must coordinate MongoDB metadata with semantic storage, handle incomplete attachment and deletion, and reconcile orphaned points before claiming cleanup. The metadata retention interval is separate from authorization expiry. No TTL deletion is configured. See [local provisioning and tests](../../infrastructure/docker/mongodb/README.md#audit-and-memory-metadata-provisioning).
