# Tool Gateway

Authenticates workloads and validates agent-initiated A2A and operation requests. It enforces OPA decisions, forwards authorized A2A requests, persists approved execution records and is the sole producer of their references on the BullMQ execution queue, and audits decisions and execution events. It fails closed when authorization cannot be established.

## Execution authorization persistence

Module 2.3 defines the Tool Gateway's insert-only `vio.execution_authorizations` repository. It uses an explicitly supplied connection and generates a lowercase UUID v4 stored as MongoDB's `_id` and exposed as `executionId`. Each record includes `scanId`, `action`, `workerType`, canonical `repository`, optional `snapshot` (`commitSha` and `artifactId`), `requestingWorkload`, `authorizedAt`, `expiresAt`, and `idempotencyKey`. Module 5 adds optional approval metadata to this schema so earlier records remain readable.

The repository validates strict input shape, canonical GitHub repository identity, the registered one-to-one action/worker mapping, and expiry later than authorization time. Checkout has no snapshot. A scanner requires the verified snapshot reference. These are structural checks. The future trusted caller of `recordApproved` must first authenticate the workload, load and verify authoritative scan scope and state, obtain the OPA decision, and derive the stored identity, scope, snapshot and approval times from trusted data. The repository cannot establish that a workload identity or snapshot is genuine.

The unique compound index on `(scanId, idempotencyKey)` also supports lookup by scan. Replays of the same operation, workload, repository and snapshot return the original ID and timestamps, even if the proposal has newer timestamps. Replaying an expired approval cannot renew it. Changing any of those operation parameters under the same key fails with a conflict. A different operation request can use a different key to run the same scanner within a scan. Approval expiry is checked independently by the future Dispatcher before use. Approvals remain available for history, with retention to be defined separately.

### Planned dispatch flow

1. The Tool Gateway authenticates the workload and retrieves trusted scan scope.
2. It obtains an OPA allow decision and persists the approved execution authorization.
3. It publishes only the `executionId` reference.
4. The Worker Dispatcher retrieves and independently verifies the approval, expiry, relevant scan state, scope, and worker parameters.
5. The Dispatcher creates or retrieves execution state, claims it, and launches the registered Job.

MongoDB persistence and BullMQ publishing are separate writes. Module 5 adds an unmounted producer and request-driven recovery. The [Worker Dispatcher README](../worker-dispatcher/README.md) describes the future Job-side recovery boundary.

## Operation JWT verification

Module 4.4 adds Express-compatible middleware in `src/auth/`. The existing Tool Gateway directory remains outside the Nx application graph. Workspace lint, type checking and Vitest cover its source directly. No production app, protected route, remote JWKS client, or operation handler is mounted.

| Module                   | Responsibility                                                                                                                                                                                                                                                                                   |
| ------------------------ | ------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------ |
| `operation-token.ts`     | Extract one case-insensitive Bearer scheme with one space and a compact JWT from raw Authorization headers. Reject duplicates and values above 4,096 JWT characters. Verify RS256 signatures using `jose.jwtVerify`, then validate the complete claim set and build a frozen workload context.   |
| `verification-keys.ts`   | Resolve an exact RFC 7638 SHA-256 `kid` from a trusted public JWKS. Validate matching thumbprints, unique identifiers, RSA keys of at least 2,048 bits, and only public RS256 signing-key parameters.                                                                                            |
| `middleware.ts`          | Keep the verified context in a request-keyed private map. Deny invalid credentials with 401 and a Bearer challenge. Deny unavailable key infrastructure with 503. Validate operation input separately, returning 400 for malformed requests and 403 for valid requests outside credential scope. |
| `operation-contracts.ts` | Reuse the Gateway's scan ID, action, GitHub canonicalization and snapshot validation conventions for the credential and proposed operation.                                                                                                                                                      |

Only `alg`, `typ` and `kid` are accepted in the protected header. The type is `vio-operation+jwt`. Critical extensions, embedded keys and header-supplied key URLs are rejected before key lookup. The payload requires exactly the existing issuer format. The issuer is `vio-workload-identity-issuer` and the audience is the single string `vio-tool-gateway`. Both `sub` and `actor` identify the current assigned workload, the Orchestrator. Delegation, extra claims such as `nbf`, and alternate audience encodings are rejected. NumericDate values are nonnegative integers, the lifetime must be positive and at most 300 seconds, and clock tolerance defaults to five seconds with accepted settings of zero through five. Tolerance applies to expiry and future issuance checks.

The signed scope requires lowercase UUIDv4 scan and assignment IDs, one registered action and one canonical GitHub target. Checkout carries the repository URL. Scanner operations also carry the snapshot commit and artifact ID. Request binding uses exact equality for scan, action, repository URL and applicable snapshot. The authenticated context contains verified identities, audience, token ID, times and signed scope. Raw tokens, keys and assignment credentials stay out of that context and error responses. The middleware emits no request or credential logs. Frozen values and TypeScript readonly types cannot isolate trusted state from arbitrary code running in the service process.

### Key trust and rotation

Local tests supply public JWKS material generated from ephemeral RSA keys. The prepared remote resolver takes a fixed, trusted deployment URL with a canonical HTTPS DNS destination on port 443 and the exact `/.well-known/jwks.json` path. The deployment must provide the issuer hostname and authenticated TLS trust before composing the resolver into a service. It uses normal TLS verification, rejects redirects and accepts up to 16 KiB and five public keys. JWT headers and request data never supply the destination or key material. Keep private keys in the issuer.

| Setting           |   Default |                                  Bounds |
| ----------------- | --------: | --------------------------------------: |
| Fetch timeout     |  3,000 ms |                            100–5,000 ms |
| Refresh cooldown  | 30,000 ms |                         1,000–60,000 ms |
| Cache maximum age | 60,000 ms | 1,000–300,000 ms, at least the cooldown |

`jose` coalesces concurrent fetches. An unknown key can trigger a refresh after the cooldown. An attempt cooldown also throttles refresh failures. Once the cache reaches maximum age, a successful fetch is required before keys can be used again. Publish the incoming public key before switching the issuer and retain the previous key through token expiry and clock tolerance. Allow caches time to observe changes. Key removal is bounded by cache behavior. Immediate emergency invalidation still needs a deployment procedure. Remote behavior is tested with controlled fetch responses. Production TLS and live remote retrieval remain unverified. [jose remote resolver documentation](https://jsr.io/@panva/jose/doc/jwks/remote)

### Authorization still required

After authentication and credential-scope matching, obtain independently verified current scope and assignment from the API Gateway over approved authenticated transport. Require the same scan, current active unexpired assignment ID, assigned workload, eligible scan lifecycle, permitted action, repository and verified snapshot where applicable. Reject a revoked, expired or replaced assignment even if the JWT is within its lifetime. Build OPA operation input from that authoritative context, the authenticated identity, and the validated request. Credentials, stored hashes, private keys and caller-provided authorization flags stay out of that input. Deny an unavailable, negative or mismatched decision. Authenticated transport, authoritative assignment lookup and OPA enforcement still gate route activation. [Scan assignment design](../../docs/scan-assignment.md)

A stolen JWT may be replayed. Short lifetimes limit exposure and `jti` supports correlation. Execution idempotency and independent Dispatcher checks remain part of the approved flow. Future cross-service reuse could extract a reviewed verifier into an explicitly approved shared library, which would centralize cryptographic fixes and add a shared dependency. Keeping receiver-local adapters would preserve isolation and require coordinated updates. This module shares only existing wire-contract constants and keeps implementation local to the Tool Gateway.

Run the stand-alone Gateway tests with `npm run test:executions -- apps/tool-gateway/test/operation-token.spec.ts`. The Express fixture binds loopback and uses no external services.

## Independent operation authorization

Module 4.6.6 composes the verifier with current Gateway scope and the OPA
operation decision. The Tool Gateway uses its own projected ServiceAccount
credential on TCP 3003. The operation JWT remains in the receiving process.
It validates the live assignment, requested action, canonical target and
applicable snapshot, then passes verified facts only to OPA. A revoked or
replaced assignment denies a later use of an otherwise valid JWT.

The handler requires an idempotency key consistent with the existing
execution repository. Repeated requests repeat authorization. In the
synthetic fixture, an explicit allow and audit acknowledgement reach a
501 stub. Authorization does not create an execution record or publish a
Job reference. Persistence must independently apply the existing
idempotency constraint when operation submission is implemented. Dispatch
must revalidate authorization against current state because authorization
and later execution are separate operations.

The receiver distinguishes invalid credentials, out-of-scope requests and
unavailable dependencies. It requires an audit acknowledgement and never
includes a raw token in audit metadata. Deployed JWKS distribution and
authenticated audit delivery are pending. See the [Kind receiver guide](../../infrastructure/istio/receiving-mesh/README.md).

## Module 5 execution submission

The unmounted operation receiver can now compose the existing JWT, current assignment, OPA and audit checks with execution submission. The test receiver uses strict JSON with a 1 KiB limit. Its body contains only `scanId`, `action`, `target` and `idempotencyKey`. The server derives the worker from the registered action and builds the grant from authoritative scope. Checkout uses the canonical GitHub URL during INITIALIZING. Scanner requests use the current commit and artifact during RUNNING. The test supplies worker availability through trusted composition. Terraform stays unavailable until trusted inventory can reach the existing OPA policy.

An acknowledged authorization audit precedes the journaled MongoDB insert. The immutable `approval` group stores the authoritative assignment ID, a SHA-256 hash of the ordered scan, assignment, workload, action, canonical repository and snapshot fields, and the request ID of the authorization audit event. The hash describes the operation and contains no credential material. Historical grants without the group remain readable and cannot be adopted by a new submission. The existing unique `(scanId, idempotencyKey)` index still selects one logical execution. The first grant retains its metadata and expiry on every retry. A changed operation or assignment under the same key returns 409.

The dispatch window is up to 120 seconds, capped by assignment expiry and independent of the JWT lifetime and future Job runtime deadline. The credential must still be valid at request authorization and before enqueue. The submission component permits four concurrent grants or publishes per process. The fixture has no distributed admission quota or live queue depth policy.

The queue accepts only `{"executionId":"<uuid>"}`, using that UUID as the BullMQ job ID. The receiver returns 202 with `executionId` and `status: ACCEPTED` after Redis acknowledges the add. A 503 after grant persistence means publication failed or its acknowledgement was lost. The sanitized failure audit uses the same request ID, the execution ID and `INVALID_STATE`. To recover, submit the original operation and key with a valid credential. The receiver repeats current authorization and audit, reloads the same grant through the unique key and adds the same job ID while the grant is unexpired. Expired grants return 409. Revoked assignments and terminal scans fail the current authority checks before any retry reaches MongoDB or Redis.

Recovery is request-driven. If a caller never retries, its grant expires. Scheduled reconciliation and independently claiming and rechecking work before creating Jobs belong to the Dispatcher. Queue deduplication applies while Redis retains the job. The existing atomic Dispatcher state claim remains necessary after job eviction or Redis data loss. There is no cross-system exactly-once guarantee.

Run the fixture using `bash infrastructure/docker/redis/verify-execution-queue.sh` with the authenticated local MongoDB container running. It provisions a disposable MongoDB database and restricted identities, and starts and removes an authenticated loopback-only Redis container. No route, producer, consumer, worker or new infrastructure is deployed by the module. Live receiver enforcement, authenticated audit delivery and Redis isolation on Kind remain acceptance gates.
