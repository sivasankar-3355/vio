# API Gateway

The Express API Gateway validates public GitHub repository URLs, establishes authoritative scan scope, and creates MongoDB scan records. It owns validated scan state transitions, including snapshot binding and completion. It initiates the Orchestrator through an authenticated internal API request that the receiver authorizes with OPA. It serves scan history, progress, findings, coverage, and recommendations to the dashboard.

## Current foundation

The foundation implements the local HTTP server, environment validation, middleware, and health probes. It uses Express 5, strict TypeScript, Zod, dotenv, Helmet, CORS, Pino with pino-http, and express-rate-limit. Nx provides build and serve targets, infers lint from the workspace ESLint configuration, and runs the existing Vitest setup. The project is tagged `type:service` and `scope:api`.

```text
apps/api/
├── .env.example
├── project.json
├── eslint.config.mjs
├── tsconfig.app.json
├── tsconfig.spec.json
├── src/
│   ├── app.ts              # Express factory and middleware composition
│   ├── main.ts             # Configuration, HTTP listener, and shutdown
│   ├── config/             # Environment schema and structured logging
│   ├── controllers/        # Health and scan responses
│   ├── errors/             # Application error contract
│   ├── middleware/         # Request validation and error responses
│   ├── routes/             # Health and versioned scan routing
│   ├── scans/              # Scan policy, history, persistence and service
│   └── validators/         # GitHub repository URL parsing
└── test/                   # Offline tests and opt-in MongoDB integration tests
```

## Development

Run from the repository root with Node.js 22 and the workspace npm version. Start [local MongoDB](../../infrastructure/docker/mongodb/README.md) first.

```sh
npm ci
npx nx serve api
npx nx build api
npx nx lint api
npx nx test api
```

The development server listens at `http://127.0.0.1:3000` by default. Use the Nx serve target to resolve the built workspace libraries.

### Environment

MongoDB configuration is required at startup. Follow the local MongoDB guide to populate the ignored `apps/api/.env` with the dedicated API user URI. Keep the database administrator credentials out of the API environment. Process environment variables take precedence over the file. Invalid settings stop startup, and diagnostics report variable names without their values.

| Variable | Default | Accepted values |
| --- | --- | --- |
| `NODE_ENV` | `development` | `development`, `test`, or `production` |
| `HOST` | `127.0.0.1` | `127.0.0.1` or `::1` for loopback-only access |
| `PORT` | `3000` | Decimal integer from 1 to 65535 |
| `LOG_LEVEL` | `info` | `fatal`, `error`, `warn`, `info`, `debug`, `trace`, or `silent` |
| `CORS_ALLOWED_ORIGINS` | `http://localhost:4200` | Comma-separated exact HTTP(S) origins, including a port where applicable |
| `REQUEST_BODY_LIMIT` | `100kb` | Positive decimal integer with a `b`, `kb`, or `mb` suffix |
| `RATE_LIMIT_WINDOW_MS` | `60000` | Positive integer up to the Node timer limit of 2147483647 |
| `RATE_LIMIT_MAX_REQUESTS` | `120` | Positive safe integer per client IP and window |

`MONGODB_URI` has no fallback. The API user authenticates against `vio`. The local provisioning command assigns `vio_api_scans`, limited to `find`, `insert`, and `update` on `vio.scans`. The [database configuration reference](../../libs/database/README.md) lists the optional pool and timeout settings. The listener starts after the connection and initial ping succeed.

The CORS default matches the dashboard's documented development URL. Add the exact origin to the list if you use another dashboard port or hostname. The deployment module will configure an appropriate container bind address for Kubernetes.

### Health and shutdown

| Method and path | Responses |
| --- | --- |
| `GET /health/live` | `200` with `{"status":"ok"}` while the server can answer |
| `GET /health/ready` | `200` with `{"status":"ready"}` when initialized and MongoDB responds to a bounded ping, or `503` with `{"status":"not_ready"}` while unready or draining |

Health responses disable caching. Readiness returns only the health status when the database is unreachable. Liveness is independent of MongoDB. SIGINT and SIGTERM clear readiness and close the listener. In-flight HTTP requests have up to ten seconds to finish. The process closes remaining HTTP connections on timeout and closes MongoDB after HTTP draining. Database startup and shutdown diagnostics omit connection details.

## Middleware order

1. Pino HTTP generates a server-owned `X-Request-Id` and logs the method, registered route pattern when matched, status and duration. Serializers and redaction exclude request URLs, query strings, headers, bodies, and raw exceptions. Operational logging is separate from future security audit events.
2. Helmet applies the default security headers. Express framework identification and proxy trust are disabled.
3. CORS applies the explicit origin allowlist and handles allowed preflights. Credentialed CORS is disabled. CORS is a browser control. Authentication and authorization require their own enforcement.
4. Health routes run before rate limiting and JSON parsing.
5. The in-memory limiter counts requests by direct peer IP and returns a sanitized `429`. Its state is process-local. A distributed production deployment will require a distributed abuse-control strategy.
6. Express parses JSON with the configured byte limit and rejects compressed bodies. Route-specific Zod middleware can validate body, parameters and query inputs. Handlers read the parsed result from `response.locals.validated`.
7. The versioned router is mounted at `/api/v1`. The final middleware returns sanitized JSON errors with stable codes and the request ID.

### Repository URL validation

`parseGitHubRepositoryUrl` checks the original string before using the native URL parser. It accepts an HTTPS URL with the exact `github.com` hostname, a valid owner and repository, and an optional `.git` suffix, trailing slash, or explicit `:443`. It returns the canonical HTTPS URL without those optional parts and the validated owner and repository names.

The validator rejects credentials, non-default and ambiguous port spellings, alternate hosts, additional path segments, queries, fragments, encoded paths, traversal, and malformed input. It performs no network access, DNS resolution, or Git commands. Format validation leaves repository existence and visibility unverified. Checkout must still enforce SSRF protection, safe redirect handling, and safe Git execution.

## Create a scan record

`POST /api/v1/scans` accepts an `application/json` object with exactly one field, `repositoryUrl`. The field must be a nonempty string of at most 200 characters and match the GitHub URL rules above. Extra fields, caller-supplied scope or timestamps, and arrays are rejected. The raw query must be empty. The controller passes the validated body to the scan service. The repository constructs the MongoDB document from server-owned fields, preventing mass assignment.

```sh
curl -i http://127.0.0.1:3000/api/v1/scans \
  -H 'Content-Type: application/json' \
  -d '{"repositoryUrl":"https://github.com/company/payment-service.git"}'
```

After MongoDB acknowledges the insert, the API returns `201 Created` with the server-generated scan ID, canonical repository URL, initial lifecycle status, and UTC creation timestamp. An example response follows.

```json
{
  "scanId": "79db5800-f0e2-4e01-aed6-01e6b1ca1434",
  "repositoryUrl": "https://github.com/company/payment-service",
  "status": "ACCEPTED",
  "createdAt": "2026-12-15T10:00:00.000Z"
}
```

`ACCEPTED` is the Architecture v1.0 state for a persisted scan awaiting initiation. This request ends at persistence. Orchestrator invocation, checkout, queues, and scanner execution require later modules and their workload identity and authorization controls.

| HTTP status | Error codes |
| --- | --- |
| `400` | `VALIDATION_ERROR` for invalid request shape, `INVALID_REPOSITORY_URL` for an unsupported URL, or `MALFORMED_JSON` for invalid JSON |
| `409` | `DUPLICATE_SCAN_ID` for a generated identifier collision |
| `413` | `PAYLOAD_TOO_LARGE` above the configured JSON byte limit |
| `415` | `UNSUPPORTED_MEDIA_TYPE` or `UNSUPPORTED_BODY_ENCODING` |
| `429` | `RATE_LIMIT_EXCEEDED` |
| `503` | `SCAN_STORAGE_ERROR` when scan storage fails |
| `500` | `INTERNAL_ERROR` for unexpected errors outside the handled storage path |

Errors use the `{ "error": { "code": "...", "message": "...", "requestId": "..." } }` envelope. Responses and operational logs omit raw exceptions, request bodies and credentials.

Each accepted request creates a distinct record, even for the same repository. The default limit is 120 requests per direct peer IP per minute, with a 100 KB JSON body limit. Request rate limiting provides process-local throttling. Scan admission, storage and execution quotas, and distributed abuse controls remain deferred. Keep this endpoint on trusted loopback access and require appropriate access and abuse controls before any public exposure.

## Read scan history and details

`GET /api/v1/scans` returns HTTP `200` and `{ "data": [], "page": 1, "limit": 20, "hasNextPage": false }` when no records match the requested page. A populated `data` array contains scan DTOs in descending creation time, with descending scan UUID as the unique tie-breaker.

| Query parameter | Accepted values |
| --- | --- |
| `page` | Positive decimal integer from 1 to 1,000. Defaults to 1. |
| `limit` | Positive decimal integer from 1 to 100. Defaults to 20. |
| `status` | Optional exact lifecycle state. See the status table below. |

The maximum offset is 10,000, computed as `(page - 1) * limit`. The history query string is limited to 128 characters. Query keys and values use their literal ASCII spellings. The API validates the raw query before numeric conversion, independently of Express's simple query parser. Duplicate keys, encoded or nested keys and values, alternate decimal spellings such as leading zeros or exponents, empty values, unsupported fields, arbitrary sorts, and projections are rejected. MongoDB receives only an explicit status equality filter or an empty filter and a fixed projection.

The repository reads up to `limit + 1` records and the response omits the extra record. `hasNextPage` is true only when another record exists and the next page stays within the allowed window. The API does not count the collection. Offset pagination scans past earlier matching index entries, so deeper pages cost more. Concurrent inserts or status changes can shift rows across page boundaries, causing repeats or omissions across requests.

`GET /api/v1/scans/:scanId` returns one scan DTO with HTTP `200`. The ID must match the existing lowercase UUID v4 contract. Query parameters are unsupported for details. Both DTOs expose `scanId`, `repositoryUrl`, `status`, and UTC ISO `createdAt`. They include `startedAt`, `completedAt`, and `commitSha` when available. They omit scope, internal database fields, artifact identifiers, and findings or remediation data.

| HTTP status | Error code |
| --- | --- |
| `400` | `VALIDATION_ERROR` for invalid query syntax, limits or scan ID |
| `404` | `SCAN_NOT_FOUND` for a valid ID with no stored record |
| `429` | `RATE_LIMIT_EXCEEDED` |
| `503` | `SCAN_STORAGE_ERROR` when MongoDB reads fail or exceed their time limit |
| `500` | `INTERNAL_ERROR` for unexpected errors outside the storage path |

Both reads use the existing middleware and restricted scan-role credential, with a two-second MongoDB execution limit in addition to the connection and socket settings. History reads disable disk-backed sorting. Install the two compound history indexes using the existing administrative provisioning command before serving these endpoints on an existing database. The application only needs its existing collection permissions. [Database security inventory](../../docs/database-security.md#validators-and-indexes).

Anyone who can reach the public API can read scan records. These loopback endpoints assume a trusted single-user environment. UUID validation checks syntax and provides no object-level authorization. The endpoints are unsuitable as authenticated workload interfaces. Internal scan-scoped authorization remains deferred to the workload identity and authorization module.

```sh
curl -i 'http://127.0.0.1:3000/api/v1/scans?page=1&limit=20&status=ACCEPTED'
curl -i 'http://127.0.0.1:3000/api/v1/scans/79db5800-f0e2-4e01-aed6-01e6b1ca1434'
```

## Cancel a pending scan

`POST /api/v1/scans/:scanId/cancel` takes a lowercase UUID v4 and an empty request body. Send no query parameters. The API rejects payload fields, including lifecycle state, repository and scope data, and timestamps. Cancellation retains the record in history.

| HTTP response | Behavior |
| --- | --- |
| `200` | An `ACCEPTED` scan becomes `CANCELLED`. A replay returns the existing cancelled record. Both use the scan details DTO. |
| `400 VALIDATION_ERROR` | Invalid scan ID or unsupported query or payload. Existing body parser limits and errors still apply. |
| `404 SCAN_NOT_FOUND` | No scan has that valid ID. |
| `409 SCAN_STATE_CONFLICT` | The scan is initializing, running, cancelling, completed, partially completed, or failed. This includes a concurrent transition that wins before cancellation. |
| `429 RATE_LIMIT_EXCEEDED` | The existing API rate limit applies. |
| `503 SCAN_STORAGE_ERROR` | MongoDB could not complete the write or the follow-up read. A retry can return a cancellation already recorded. |

The API Gateway owns authoritative scan state. Today scan creation only persists an `ACCEPTED` record and dispatches no work. Cancellation attempts one conditional update by scan ID and `ACCEPTED` status, without reading first. If the condition misses, the repository reads the stored state to distinguish a replay from a missing record or conflict. A successful cancellation sets `updatedAt` and `completedAt` using MongoDB time and preserves scope, creation time, and any existing start time. A replay leaves timestamps unchanged.

Anyone who can reach the API can cancel a pending scan under the trusted-local access model. A scan UUID provides no authorization. Keep the API local. Future internal lifecycle calls require scan-scoped workload authentication and authorization in Module 4. Operational request logs remain separate from security audit events.

Running-scan cancellation requires blocking new operation authorizations, rejecting queued executions, terminating active Kubernetes Jobs, handling late results, reconciling execution state, and then finalizing authoritative cancellation. The Worker Dispatcher owns individual execution state, and Finding Processing owns results. MongoDB's single-document update cannot coordinate these external systems.

```sh
curl -i -X POST 'http://127.0.0.1:3000/api/v1/scans/79db5800-f0e2-4e01-aed6-01e6b1ca1434/cancel'
```

## Internal scan records

Use `createScanService(repository).create({ repositoryUrl })` within the API Gateway. A strict schema rejects extra fields. The service validates and canonicalizes the URL, derives the fixed scope, and generates a lowercase UUID v4 with Node's `randomUUID()`. The repository validates lookup IDs, initial scope, and transition input again before executing explicit queries.

| Field in `vio.scans` | Meaning |
| --- | --- |
| `_id` | Server-generated UUID, returned internally as `scanId`. MongoDB's unique `_id_` index enforces uniqueness. |
| `repository` | `canonicalUrl`, `owner`, and `repository` from the validated URL. |
| `allowedActions` | Maximum scope for that repository. See the [shared action identifiers](../../libs/shared-types/README.md#scan-contracts). |
| `status` | Lifecycle state, initially `ACCEPTED`. |
| `assignment` | Optional private Orchestrator assignment metadata. Public projections omit it. |
| `createdAt`, `updatedAt` | Required timestamps, initially the same. |
| `startedAt`, `completedAt` | Initially absent. Set on entry to `INITIALIZING` or a terminal state, respectively. |
| `snapshot` | Initially absent. Future paired reference with `commitSha` and opaque `artifactId`. |

Scope expresses the maximum permitted operations for the repository. Later planning determines applicability, including running Terraform checks only when Terraform files are present. Scope construction is deterministic and makes no network or model calls. Knowing a scan ID grants no authorization.

| State | Meaning | Next states |
| --- | --- | --- |
| `ACCEPTED` | Scan record and scope established | `INITIALIZING`, `FAILED`, `CANCELLED` |
| `INITIALIZING` | Checkout, snapshot binding, and discovery underway | `RUNNING`, `CANCELLING`, `FAILED` |
| `RUNNING` | Plan validation, checks, results, or remediation underway | `COMPLETED`, `PARTIALLY_COMPLETED`, `FAILED`, `CANCELLING` |
| `CANCELLING` | Stop scheduling and reconcile outstanding work | `CANCELLED`, `FAILED` |
| `CANCELLED` | Stopped at user or operator request | Terminal |
| `COMPLETED` | All applicable planned checks and required steps succeeded | Terminal |
| `PARTIALLY_COMPLETED` | Usable results with explicit coverage gaps | Terminal |
| `FAILED` | Mandatory initialization failed or no usable assessment results | Terminal |

The repository uses a single conditional MongoDB update matching `_id` and the expected status. Its allowlist covers status and lifecycle timestamps only. If the update misses and the stored state equals the requested target, the retry returns the stored record without writing. If another state won, it returns `SCAN_STATE_CONFLICT`. A request with identical expected and target status just checks the current state. The check describes current state and does not attest to who performed a transition. See [MongoDB single-document atomicity](https://www.mongodb.com/docs/manual/core/write-operations-atomicity/).

The repository exposes insertion, lookup by ID, and a typed lifecycle operation. The Mongoose schema also marks scan ID, repository fields, actions, and creation time immutable. A service using raw database access with the API's credentials could bypass these application safeguards. Collection permissions do not constrain which fields an authorized writer updates. Lifecycle validity is separate from authorization and future execution checks for completion, partial completion, and cancellation.

Future snapshot binding must verify the scan, authorized repository, checkout execution, and validated artifact metadata. It will bind commit and artifact together with an atomic predicate that requires the snapshot to be absent. The scan starts without a snapshot. Module 2.5 adds an internal structural check for a Finding Processing artifact projection. It checks the available, unexpired snapshot category, the scan and execution IDs, the checkout action and worker, the canonical repository from the approved execution, and a full lowercase 40-hex commit SHA. It returns the existing reference with its checkout association and makes no database writes. The future Module 7 caller must verify workload authorization, checkout provenance, artifact ownership and validation, and the authoritative scan lifecycle independently. An identical binding replay must preserve the stored binding. A different commit or artifact must be rejected.

Errors use the existing sanitized application contract. Invalid input has separate `INVALID_SCAN_INPUT`, `INVALID_REPOSITORY_URL`, `INVALID_SCAN_ID`, `INVALID_SCAN_SCOPE`, or `INVALID_SCAN_TRANSITION` codes. Persistence errors include `DUPLICATE_SCAN_ID`, `SCAN_NOT_FOUND`, `SCAN_STATE_CONFLICT`, and `SCAN_STORAGE_ERROR`. Raw driver errors are discarded.

Run `npx nx test api` for offline tests. The [MongoDB guide](../../infrastructure/docker/mongodb/README.md#scan-collection-provisioning) covers the administrative setup and live persistence, index, concurrency, and permission tests.

## Findings and remediation retrieval

`GET /api/v1/scans/:scanId/findings` checks the lowercase UUID v4 and verifies that the scan exists. Its findings query is restricted to that scan. `GET /api/v1/findings` reads across scan history and includes `scanId` on every finding. Both return `{ data, page, limit, hasNextPage }` and use `Cache-Control: no-store`.

| Query | Accepted values |
| --- | --- |
| `page` | Positive decimal integer, default 1, maximum 1,000 |
| `limit` | Positive decimal integer, default 20, maximum 100 |
| `severity` | Optional. `critical`, `high`, `medium`, `low`, `informational`. Omit the filter to include unknown (`null`) severity. |
| `category` | Optional. `sast`, `sca`, `secrets`, `api-security`, `container`, `iac`, `ai-security`. |

Filters use exact matches and combine with AND. The maximum offset is 10,000, calculated as `(page - 1) * limit`. Validation uses the raw query and rejects duplicate, encoded, nested and unsupported keys or values, leading zeroes, and caller-selected sorting or projections. The API constructs MongoDB predicates from the validated scalars.

Findings sort by descending creation time and descending UUID for ties. The repository reads at most `limit + 1` findings to determine whether a subsequent page exists within the allowed window. It makes no total-count query. MongoDB queries have two-second server time limits and do not spill to disk. Concurrent inserts can move results between offset pages. The global and scan-specific history indexes support their respective sort order. Optional filters apply within that order.

The response identifies each finding by `findingId`, `scanId` and category. It includes normalized severity, optional confidence, and the scanned commit SHA. Non-secret findings include bounded title, description, original scanner severity when available, scanner provenance, classification, category-specific location and up to two approved evidence entries. Evidence may be sanitized source or configuration text or structured vulnerability metadata. The DTO excludes artifact references, MongoDB field names, execution IDs, fingerprints, raw scanner output and operational metadata. Missing severity and optional metadata remain unknown.

One bounded MongoDB join retrieves recommendations only for non-secret findings on the returned page. The join matches both finding and scan IDs and selects at most one recommendation per finding, using the lowest recommendation UUID for stable ordering. Each recommendation includes its public identifier, summary, recommendation text, source and optional location and code example. Text remains bounded by the persistence limits. An empty recommendation list is valid. No agent is invoked.

Secret findings use a fixed title and `[REDACTED]` evidence. They show the scanner rule when present, repository-relative file and starting line, and common finding metadata. The API withholds stored secret-finding free text, fingerprints and recommendation text or code because the current model has no separate redaction-safe representation for that content. Primary redaction remains required before persistence. Field allowlisting cannot detect secrets embedded in every approved text field.

Successful reads return `200`, including an empty page for an existing scan with no matching findings. Invalid IDs and queries return `400 VALIDATION_ERROR`, missing scans return `404 SCAN_NOT_FOUND`, and request limiting returns `429 RATE_LIMIT_EXCEEDED`. Temporary read failures return a sanitized `503` with `SCAN_STORAGE_ERROR` or `FINDING_STORAGE_ERROR`.

Anyone who can reach the trusted-local API can retrieve these results, including global history. Keep the API off public networks. Finding Processing still owns findings and remediation writes. The Gateway uses collection-specific `find` grants for those collections. Use the [database provisioning procedure](../../docs/database-security.md#provisioning-and-maintenance) before starting the Gateway against an existing volume.

Scanner evidence and recommendations are untrusted JSON text. Future Angular integration must use safe text interpolation and code rendering, avoid sanitizer bypass, validate links, constrain any Markdown renderer, and keep snippets inert. Future agents must preserve provenance, treat the content as data and use deterministic tool authorization independently of those findings.

```sh
curl -sS 'http://127.0.0.1:3000/api/v1/findings?category=sast&severity=high&limit=20'
curl -sS 'http://127.0.0.1:3000/api/v1/scans/79db5800-f0e2-4e01-aed6-01e6b1ca1434/findings?page=1'
```

## Internal API preparation

The Gateway's internal scope read projects only the validated scan ID, canonical repository, maximum permitted actions, current state and optional snapshot reference from the existing repository. The read has no HTTP registration. The transition payload reuses the existing validator and lifecycle policy. Snapshot binding and Orchestrator initiation are validated contract shapes for later use.

The proposed `/internal/v1` namespace is reserved for authenticated workload traffic. Its endpoints are unmounted, and public scan and findings routes keep their existing behavior. Mounting protected routes requires receiver authentication, authenticated TLS, audience checks and operation policy enforcement. The prepared assignment verification service remains transport-independent. Snapshot binding also requires independently verified checkout and artifact evidence in Module 7. See the [internal API contracts and authorization matrix](../../docs/internal-api-contracts.md).

The [Kubernetes workload identity bootstrap](../../docs/workload-identity-bootstrap.md) verifies audience-restricted ServiceAccount authentication. Module 4.2 locates the reusable TokenReview code in the issuer. The Kind probe verifies the Gateway identity with that code, and any future Gateway composition must preserve Nx service boundaries. Module 4.6.5 adds the [isolated assignment verification listener](../../infrastructure/istio/assignment-mesh/README.md). The existing local public routes retain their access model.

### Versioned API conventions

`/api/v1` serves scan creation, history, details, pending cancellation, and findings with associated remediation recommendations.

The gateway is for trusted local access in this module. Workload identity, OPA enforcement, authorized Orchestrator calls, other application schemas, and scan execution are deferred to their assigned modules.

See the [API security regression guide](../../docs/api-security-testing.md) for the endpoint inventory, test commands, OWASP coverage and remaining limitations.


## Scan assignment foundation

The Gateway can establish one assignment internally once a scan is `INITIALIZING`. Set `SCAN_ASSIGNMENT_TTL_SECONDS` to an integer from 60 through 3,600, with a default of 1,800. The restricted API identity retains its existing scan privileges. The assignment verification contract is unmounted. See the [scan assignment guide](../../docs/scan-assignment.md) for state rules and trusted handoff requirements.
