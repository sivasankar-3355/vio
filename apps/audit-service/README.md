# Audit Service

Maintains an append-only assessment audit record with scan-level correlation. It records workload identity events, agent invocations, policy decisions, worker execution, denied actions, and security violations. Logs exclude credentials, JWTs, raw secrets, and unnecessarily sensitive repository content. Basic auditing begins with workload identity and authorization.

## Module 2.6 audit persistence

`createAuditEventWriter` appends to `vio.audit_events`. The Audit Service assigns a UUID v4 (`eventId`, stored as MongoDB `_id`), schema version, category and recording timestamp. Each event has an allowlisted type and attempted action, a producer, and a producer-reported occurrence timestamp. A verified or unverified actor marker, scan/execution UUIDs, a typed resource reference, request/trace correlation, a decision and a safe reason code are included when applicable. Early authentication failures can have no scan, actor identity or correlation. An unverified actor marker carries no raw claim. Request IDs use the API's UUID v4 format. Optional trace IDs use a nonzero 32-character lowercase hexadecimal value. No new tracing infrastructure is involved. Occurrence time can be skewed and should not be used as authoritative ordering across producers.

| Category | Event types | Intended producer |
| --- | --- | --- |
| Scan lifecycle | `scan.lifecycle` | API Gateway |
| Workload authentication | `workload.authentication` | Receiving service |
| Workload token issuance | `token.issuance` | Workload Identity Issuer |
| Authorization | `api.authorization`, `operation.authorization` | Receiving service for API decisions, Tool Gateway for operation decisions |
| Agent-to-agent | `agent.invocation` | Tool Gateway |
| Worker execution | `worker.lifecycle` | Worker Dispatcher |
| Artifact | `artifact.access`, `artifact.validation` | Finding Processing |
| Scanner result | `scanner.result-validation` | Finding Processing |
| Memory | `memory.access`, `memory.mutation` | Memory Service |
| Security policy | `policy.failure` | Service enforcing the policy |

The future Audit Service must derive the producer component and workload identity from authenticated credentials and independently verify the event actor before marking it verified. Producer identity identifies the authenticated reporter, and actor identity identifies the workload that performed or attempted the action. Those identities enter the writer through a separate trusted context. Event payloads cannot supply them or select the category and recording metadata. Structural validation cannot establish authenticity, scope or delivery completeness.

The writer exposes append only and rejects unacknowledged inserts. Its runtime role has only `insert` on `audit_events`. Administrative inspection and retention require separate credentials. Privileged administrators can alter data, compromised producers can report misleading events, and the writer cannot detect a producer suppressing events. Security audit persistence is separate from operational Pino logging.

The schema accepts bounded structured fields and excludes headers, tokens, credentials, repository contents, prompts, raw scanner or LLM results, stack traces, free-text descriptions and arbitrary metadata. Future producers must sanitize before delivery and the receiver must validate again. Arbitrary sensitive strings can still resemble identifiers.

Module 2.6 left delivery and handling of missing records for later work. Module 4.7 adds bounded authenticated delivery for the private acceptance paths below. See [local provisioning and tests](../../infrastructure/docker/mongodb/README.md#audit-and-memory-metadata-provisioning).

## Module 4.7 private ingestion

The Audit Service accepts bounded JSON on `POST /internal/v1/audit/events` in the isolated Kind acceptance path. Its dedicated TokenReview identity verifies the exact caller and projected `vio-audit-service` audience. OPA checks the producer and event type for the Issuer, Tool Gateway and Orchestrator. The receive path derives the producer from TokenReview, rejects caller-supplied producer or actor fields and uses the existing insert-only writer. A successful response is HTTP 204 after a journaled write acknowledgement. It contains no audit data.

Each delivery keeps its producer event ID and request ID across its bounded retries. The Audit Service assigns its own row ID. A retry after a lost acknowledgement can produce two rows with matching event and request IDs. Operator inspection can correlate those rows without granting the writer read or update access. Audit dependency failures are handled directly and never sent asynchronously or recursively to the same Audit Service. Callers that require an audit acknowledgement fail closed before protected success. See the [historical workload verification](../../docs/workload-security-testing.md#module-47-runtime-acceptance-on-kind).
