# API Gateway security regression testing

Module 3.6 covers the Express Gateway in the trusted-local deployment. The API has no user authentication or ownership checks. A caller that reaches it can create scans, read scan details and findings across repositories, and cancel an accepted scan. CORS governs what browser origins may read responses. It grants no caller identity or authorization. This review maps specific controls to the [OWASP API Security Top 10 2023](https://api-security.owasp.org/editions/2023/en/0x11-t10/) and does not establish overall compliance.

## Registered endpoints

| Method | Path | Behavior |
| --- | --- | --- |
| GET | `/health/live` | Process heartbeat |
| GET | `/health/ready` | Readiness depends on bounded database availability |
| POST | `/api/v1/scans` | Validate and canonicalize a GitHub repository URL, persist authoritative scope in `ACCEPTED` |
| GET | `/api/v1/scans` | Bounded scan history with optional exact status |
| GET | `/api/v1/scans/:scanId` | Public projection of one scan |
| POST | `/api/v1/scans/:scanId/cancel` | Cancel an accepted scan, with idempotent replay |
| GET | `/api/v1/scans/:scanId/findings` | Bounded findings and associated remediation for an existing scan |
| GET | `/api/v1/findings` | Bounded global findings and associated remediation |

Express handles `HEAD` on the registered `GET` routes and produces a method response for `OPTIONS` on matched routes. CORS middleware handles allowed browser preflight before application routes. Method discovery and preflight perform no scan mutation. The production composition has no debug, metrics, OpenAPI, test fixture, workload token or protected internal scan endpoints. The boundary test checks representative paths and rejects `PATCH` or `DELETE` on scan details. The proposed internal paths and their public-prefix variants return `404` for the tested methods without store access. [Express 5 application settings and methods](https://expressjs.com/en/5x/api/application/)

Express reports the `simple` query parser. The public scan and finding handlers validate the raw query separately. Scan creation, details and cancellation require an empty raw query. List requests reject unsupported keys, duplicates and encoded or nested representations before using validated scalars to build filters. There are no request-defined database operators, projections or sorts.

## Execution and observed results

Use the existing Nx and Vitest suites from the repository root. The ordinary API tests use mocks and ephemeral loopback HTTP listeners. The opt-in database suites use restricted runtime identities, disposable databases or test-owned records. Keep MongoDB bound to localhost and use the existing [local database setup](database-security.md#provisioning-and-maintenance).

```sh
npx nx test api --skip-nx-cache
npx vitest run --config apps/api/vitest.integration.config.mts
npm run test:database:integration
npm run test:executions:integration
npm run test:findings:integration
npm run test:metadata:integration
npm run verify
npm run audit
npm audit --omit=dev --audit-level=high
```

| Suite | Observed result |
| --- | --- |
| Offline API | 300 passed in nine files. Includes real loopback HTTP with mocked persistence and focused validator, repository and DTO checks. |
| Live API scans | Nine passed. Four cases exercised incompatible transitions, simultaneous cancellation, initialization competing with cancellation, and terminal-state protection. |
| Consolidated database | 25 passed. Covers MongoDB authentication and grants, schema rules and indexes, restricted HTTP reads, rejected-write state preservation and provisioning. |
| Related live regressions | Four execution, nine finding and artifact, and six audit and memory tests passed. |
| Workspace | Formatting, lint, strict type checking, all five Nx test targets, 160 standalone tests and all 11 builds passed. |

All applicable suites above executed. The MongoDB authorization checks asserted code `13` for unauthorized operations, `18` for incorrect credentials, `121` for document validation failures, and `11000` for duplicate unique keys. The restricted API identity read findings and remediations and was denied writes to both. Reads of artifact metadata, GridFS, execution, audit and memory collections were denied, as were writes to the latter service-owned records. Runtime identities were also denied user administration, collection and index administration, validator modifications and validation bypass. Administrative setup and cleanup were separate from requests under test. MongoDB validators enforce document shape and selected within-document rules. The API still owns immutable scope, cross-document associations and scan-level authorization.

MongoDB concurrency tests verified a single winner for competing conditional status changes, stable terminal timestamps on replays, and preservation of repository and scope. Cancellation only transitions an accepted scan through the public route. Single-document atomicity provides no distributed exactly-once guarantee.

## OWASP coverage matrix

Test references name the suites above and identify the corresponding executable cases. **Partially verified** means tests demonstrate the listed control while material parts of the risk remain applicable. **Deferred** indicates the security mechanism is not built. **Not applicable** describes the current surface only.

| OWASP 2023 category | Status | Controls and passed test references | Remaining limitation or deferred control |
| --- | --- | --- | --- |
| API1 Broken Object Level Authorization | Partially verified | Scan ID validation, scoped findings queries and same-scan recommendation matching. `app.spec.ts` “rejects malformed scan IDs”; live database “serves bounded finding pages”. | Anyone with API access can read or cancel eligible scans. A UUID is no ownership check. Module 4 adds internal scan-scoped authorization. User ownership is outside the approved architecture. |
| API2 Broken Authentication | Deferred | Loopback-only API startup and verified database authentication. `env.spec.ts` “provides loopback development defaults”; live database “rejects anonymous reads and incorrect credentials”; `server.spec.ts` unmounted protected routes case. | Public routes have no user authentication. Workload authentication, trust bootstrap, audience checks and JWT validation are Module 4 work. |
| API3 Broken Object Property Level Authorization | Partially verified | Strict creation/cancel input and public DTO allowlists. `app.spec.ts` “rejects invalid request shapes” and “rejects JSON payload”; `finding-response.spec.ts` secret evidence and internal field cases; live database “rejects invalid create and cancel requests”. | DTO rules are common to callers. Trusted redaction before ingestion and internal per-workload disclosure policy remain future controls. |
| API4 Unrestricted Resource Consumption | Partially verified | Bounded rate, bodies, pagination, projection, query execution, recommendation join and evidence output. `app.spec.ts` request and pagination boundary cases; `finding-repository.spec.ts` “bounds the projected finding read”; `finding-response.spec.ts` oversized field case. | The limiter is process-local and identifies the immediate peer. Distributed admission, scan quotas and execution time/resource controls require the execution modules. |
| API5 Broken Function Level Authorization | Partially verified | Sensitive internal routes are unmounted. Scan mutation only exposes creation and accepted-scan cancellation. `server.spec.ts` protected route and unsupported method checks; live database code 13 role denials. | Caller permissions for mounted protected operations and OPA enforcement are deferred. Any local caller can use the exposed public functions. |
| API6 Unrestricted Access to Sensitive Business Flows | Partially verified | Local rate limits and guarded cancellation. `app.spec.ts` rate-limit checks; live scan “serves concurrent cancellation” and “allows exactly one winner”. | Repeat creation is a legitimate operation. Admission quotas and distributed workflow abuse controls are deferred. |
| API7 Server Side Request Forgery | Partially verified | Exact GitHub HTTPS and path validation before persistence, including localhost, private hosts and metadata URL inputs. `repository-url.spec.ts`; `app.spec.ts` “rejects invalid repository URLs” and “persists only a new authoritative record”. No destination was contacted. | Actual checkout, DNS/redirect handling, approved egress and SSRF verification are Module 7 work. |
| API8 Security Misconfiguration | Partially verified | Helmet, explicit CORS, trusted local binding, server request IDs, safe error handling, log minimization and bounded probes. `app.spec.ts` HTTP foundation and finding log case; `env.spec.ts` loopback tests; `server.spec.ts` readiness and shutdown. | Field allowlists and redaction cannot remove sensitive material embedded in every permitted string. Deployment TLS, ingress, policies and operational audit remain future controls. |
| API9 Improper Inventory Management | Verified | Reviewed production router composition and checked the endpoint/method inventory locally. `server.spec.ts` protected and unregistered route checks and implicit methods; live tests exercise the registered scan and finding operations. | Review the inventory again before activating internal API versions and deployment ingress. |
| API10 Unsafe Consumption of APIs | Not applicable | The Gateway has no external checkout, scanner or agent HTTP client. `app.spec.ts` scan creation confirms no outbound fetch, and the finding JSON fixture remains inert data while the scan state stays unchanged. | Future internal clients need trusted destinations, schema and association checks, bounded retries and response handling. API tests do not establish browser XSS or agent prompt-injection resistance. |

## Verified defect and remediation

Scan creation validated the parsed query object. Express normalized a non-empty query containing separators to an empty object, allowing creation despite the no-query contract. The regression reproduced HTTP `201` in a mocked persistence fixture. Scan creation now uses the existing raw-query path with an empty-string schema, consistent with details and cancellation. The HTTP test `requires an empty raw creation query before storage` now verifies `400` and no insert. The isolated MongoDB test verifies no extra scan or mutation after rejection. This change preserves accepted repository URLs and the trusted-local access model.

## Dependency review

The workspace audit reported **eight low and five moderate** entries with zero high or critical. The audit excluding development dependencies reported zero entries. The flagged build and tooling paths still matter to developer machines and CI, since they handle source and configuration during builds. The audit alone cannot establish exploitation or absence of unknown issues.

| Advisory and reported severity | Installed affected path | Available remediation and remaining exposure |
| --- | --- | --- |
| [GHSA-4x64-245j-54h4](https://github.com/advisories/GHSA-4x64-245j-54h4), [GHSA-2xp8-p559-r942](https://github.com/advisories/GHSA-2xp8-p559-r942), [GHSA-9j36-46c5-8qff](https://github.com/advisories/GHSA-9j36-46c5-8qff) · Moderate | Transitive `css-what@7.0.0` via `css-select@6.0.0` and `beasties@0.4.1` under direct `@angular/build@21.2.33`. CSS selector processing during the dashboard build. | Patched `css-what` starts at `8.1.0`. npm proposes `@angular/build@22.3.1`, a major upgrade requiring Angular build compatibility review. |
| [GHSA-rfgr-cjwv-66j6](https://github.com/advisories/GHSA-rfgr-cjwv-66j6) · Moderate | Transitive `semver@7.7.4` nested under direct `@angular/build@21.2.33`. Development version-range parsing. | Patched 7.x starts at `7.8.6`. npm proposes the same major Angular build upgrade for the affected chain. |
| [GHSA-3924-r96c-gp9w](https://github.com/advisories/GHSA-3924-r96c-gp9w) · Low | Transitive `minimatch@11.0.8` via Nx tooling at `24.1.1`. Direct dependents reported by the audit include `nx`, `@nx/angular`, `@nx/eslint`, `@nx/eslint-plugin` and `@nx/js`. Indirect entries include `@nx/devkit` and `@nx/workspace`. | Advisory range ends at `11.0.9`. npm proposes moving the Nx chain to `24.0.6`, flagged as breaking by the audit. Review a compatible coordinated Nx/dependency release before upgrading or overriding it. |

Dependencies and the lockfile were left as-is. No force fix was applied.

## Deferred runtime controls

Module 4 must establish workload bootstrap and identity, trusted scan assignment, audience and credential validation, OPA API and A2A enforcement, and attributable audit events. Non-mounted internal endpoints and public DTO restrictions are the exercised controls today. Checkout egress and repository safety, protected tool execution, agent handling of untrusted context, and deployment isolation remain separate implementation and verification work.

## Development dependency review, 23 December 2026

The full `npm audit --audit-level=high` gate reports 15 packages with findings
(8 low, 3 moderate and 4 high). The production-only audit reports zero.
`npm ls` traces the four high package entries to Angular's build tooling:

| Reported package | Installed | Relationship                                                                                                                                                                                                         |
| ---------------- | --------- | -------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------- |
| `domutils`       | 3.2.2     | Direct availability advisories. Both high advisories are fixed in 4.1.0. [CVE-2026-145165](https://github.com/advisories/GHSA-42h4-gpjh-8xhf) · [CVE-2026-145164](https://github.com/advisories/GHSA-67qx-9g9r-35qr) |
| `css-select`     | 6.0.0     | Consumes the affected `domutils` through the selector build path.                                                                                                                                                    |
| `htmlparser2`    | 10.1.0    | Consumes the same affected `domutils`; npm lists an available fix for this dependency path.                                                                                                                          |
| `beasties`       | 0.4.1     | Brings both dependencies into `@angular/build@21.2.33` for critical CSS processing.                                                                                                                                  |

No direct Vio application or library imports of those parsing APIs were found.
The reviewed dependency path builds the dashboard, and its inputs are part
of the build workspace. Build and CI availability remain relevant when
building unreviewed input. npm proposes `@angular/build@22.3.2` as the force-fix
for the full affected chain, a major upgrade. A compatible Angular/Nx
upgrade or a tested compatible dependency update needs a separate review
and fresh audit. The original audit gate and lockfile remain in effect.

### Module 4.7 follow-up, 29 December 2026

The fresh registry audit again reported 15 development dependency entries, including four high package entries, and zero in the production-only audit. `npm ls` traced both branches of the dashboard critical-CSS toolchain to the same installed `domutils@3.2.2`. The four entries comprise `domutils`, with two direct high availability advisories, and three dependent packages in the audit tree. One advisory covers excessive CPU use in DOM subset handling. The other covers excessive allocation while reading nested feeds. Dashboard builds and CI are the exposed context. The production-only dependency graph excludes the four packages. [DOM subset advisory](https://github.com/advisories/GHSA-42h4-gpjh-8xhf) · [Feed parsing advisory](https://github.com/advisories/GHSA-67qx-9g9r-35qr)

The registry reports `domutils` versions through 4.0.2 affected by both high advisories. Its suggested full-chain fix, `@angular/build@22.3.2`, selects `beasties@0.5.5`, which moves to `css-select@^7` and `htmlparser2@^12`. Angular Build 22.3.2 requires Angular 22, TypeScript 6.0, and Node 22.22.3 or a supported newer release in its declared engine range. The current workspace uses Angular Build 21.2.33, TypeScript 5.9.3 and Node 22.20.0. Nx Angular 24.1.1 declares a peer range including Angular Build 22. That range does not verify the whole migration. [Angular update guide](https://angular.dev/update-guide)

Track the fix as a separate coordinated Angular, TypeScript and Node change. Check the resolved lockfile for both paths, run the dashboard build and full workspace checks, and verify the full and production-only audits again. A targeted transitive override would need compatibility validation because `domutils@4.1.0` is outside the presently selected major version. The Module 4.7 verification kept the audit gate, dependency versions and lockfile in place.
