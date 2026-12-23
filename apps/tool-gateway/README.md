# Tool Gateway

Authenticates workloads and validates agent-initiated A2A and operation requests. It enforces OPA decisions, forwards authorized A2A requests, persists approved execution records and is the sole producer of their references on the BullMQ execution queue, and audits decisions and execution events. It fails closed when authorization cannot be established.

## Execution authorization persistence

Module 2.3 defines the Tool Gateway's insert-only `vio.execution_authorizations` repository. It uses an explicitly supplied connection and generates a lowercase UUID v4 stored as MongoDB's `_id` and exposed as `executionId`. Each record includes `scanId`, `action`, `workerType`, canonical `repository`, optional `snapshot` (`commitSha` and `artifactId`), `requestingWorkload`, `authorizedAt`, `expiresAt`, and `idempotencyKey`. Policy-decision correlation metadata is deferred until there is an approved contract.

The repository validates strict input shape, canonical GitHub repository identity, the registered one-to-one action/worker mapping, and expiry later than authorization time. Checkout has no snapshot. A scanner requires the verified snapshot reference. These are structural checks. The future trusted caller of `recordApproved` must first authenticate the workload, load and verify authoritative scan scope and state, obtain the OPA decision, and derive the stored identity, scope, snapshot and approval times from trusted data. The repository cannot establish that a workload identity or snapshot is genuine.

The unique compound index on `(scanId, idempotencyKey)` also supports lookup by scan. Replays of the same operation, workload, repository and snapshot return the original ID and timestamps, even if the proposal has newer timestamps. Replaying an expired approval cannot renew it. Changing any of those operation parameters under the same key fails with a conflict. A different operation request can use a different key to run the same scanner within a scan. Approval expiry is checked independently by the future Dispatcher before use. Approvals remain available for history, with retention to be defined separately.

### Planned dispatch flow

1. The Tool Gateway authenticates the workload and retrieves trusted scan scope.
2. It obtains an OPA allow decision and persists the approved execution authorization.
3. It publishes only the `executionId` reference.
4. The Worker Dispatcher retrieves and independently verifies the approval, expiry, relevant scan state, scope, and worker parameters.
5. The Dispatcher creates or retrieves execution state, claims it, and launches the registered Job.

MongoDB persistence and BullMQ publishing are separate writes. Future recovery must reconcile approvals left unpublished and references left undispatched while rechecking expiry and scope. The [Worker Dispatcher README](../worker-dispatcher/README.md) describes the Job-side recovery boundary. This module adds no runnable Gateway or queue producer.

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
