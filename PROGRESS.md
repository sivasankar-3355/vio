# Vio progress

See [ROADMAP.md](ROADMAP.md) for implementation order and [ARCHITECTURE.md](ARCHITECTURE.md) for the intended design.

| Module | Status | Deliverable |
| --- | --- | --- |
| 1.1 | Complete | Integrated Nx workspace with npm, strict TypeScript, and Nx Cloud disabled |
| 1.2 | Complete | Component placeholders and planned source dependency boundaries |
| 1.3 | Complete | Architecture v1.0 freeze, updated development instructions and roadmap, and workload identity issuer and finding processing placeholders |
| 1.4 | Complete | Standalone Angular dashboard with a violet and white theme |
| 1.5 | Complete | Express API Gateway foundation with health probes and local HTTP security controls |
| 1.6 | Complete | Nine Nx libraries, shared contracts, and enforced dependency boundaries |
| 1.7 | Next | Linting, testing, and environment configuration |
| 2–17 | Pending | Database and scan lifecycle through end-to-end security testing and threat model validation |

## Architecture v1.0 amendment

The approved baseline fixes the inventory at twelve long-running application and platform components, three AI agents, eight deterministic worker types, and four Vio application namespaces. Changes to the inventory, infrastructure, or communication paths require explicit developer approval.

Finding Processing owns artifact handling and result processing. The Worker Dispatcher owns Kubernetes execution status and Job lifecycle management. The roadmap keeps its existing module order. Module 7 establishes the authorized GridFS artifact foundation before repository discovery and scanner integration. Module 11 completes scanner result processing.

## Local LLM environment

- Installed native Ollama 0.40.21 and verified `qwen3.5:4b` in Q4_K_M GGUF format (model ID `d8b0f5e9760c`, 3.32 GB on disk).
- Configured manual startup on `http://127.0.0.1:11434` with 4,096 context tokens, one concurrent inference, one loaded model and a two-minute idle timeout. Tested with temperature 0.1 and thinking disabled. The three agents will share this instance and keep separate contexts, system instructions, workload identities and authorization.
- Verified API health, basic reasoning, a JSON Schema scan plan covering six applicable workers, and remediation reasoning with a fictional credential. Ollama reported about 3.2 GB of loaded model memory. macOS reported 57% system-wide memory free before inference and a low of 29% during inference. The sampled pressure level rose from 1 to 2 with zero swap used. Concurrent Docker and Kind workload performance remains unmeasured.
- Verified duplicate-start protection, the default two-minute expiry and shutdown with a loaded model. After shutdown, macOS reported 53% system-wide memory free and pressure level 1. Use the start, check and stop scripts in [the local LLM architecture section](ARCHITECTURE.md#local-llm-development).

## Angular dashboard foundation

- Registered `dashboard` in Nx with the `type:frontend` and `scope:dashboard` tags. Angular 21.2.27 and Nx Angular 24.1.1 use the existing strict TypeScript 5.9.3 configuration with strict Angular templates.
- Added lazy-loaded Overview, New Scan, Scan History, Assessment Details, and Findings pages. The reusable shell includes responsive navigation and breadcrumbs. Shared dashboard components provide panels, metrics, empty states, and textual severity and status indicators. SCSS tokens cover the light theme and responsive layout.
- Verified a clean `npm ci`, the production build, TypeScript and Angular template compilation, ESLint, and 36 Vitest tests. Headless Chrome verified the local dev server, navigation, breadcrumbs, responsive layouts at 1440px, 390px, and 320px, empty data states, repository URL format validation, and absence of API requests.
- All assessment data and scan execution are pending API integration. The dashboard displays empty states and validates only the input format.
- See the [dashboard README](apps/dashboard/README.md) for commands and conventions.

## Express API Gateway foundation

- Registered `api` with build, serve, lint, and test targets. The project uses strict TypeScript. Module 1.6 standardized its tags on `type:service` and `scope:api`.
- Added Express 5.3.0, Zod, dotenv, Helmet, CORS, Pino, pino-http, express-rate-limit, and the Node, Express, and CORS type definitions. The gateway defaults to `http://127.0.0.1:3000` and allows the verified Angular development origin `http://localhost:4200`.
- Implemented liveness and readiness, graceful signal handling, environment validation, server-generated request IDs, structured and sanitized logs, exact-origin CORS, process-local rate limiting, bounded JSON parsing, and consistent error responses. Added reusable Zod request validation and strict GitHub repository URL parsing for future scan routes.
- Verified `npm ci`, Nx builds and lint for both projects, 82 API tests, and 36 dashboard tests. Verified the Nx development server and loopback binding, startup failure for invalid configuration and occupied ports, and graceful draining of a live request during shutdown.
- The versioned API prefix is reserved. Frontend integration, scan initiation, data access, workload authorization, dependency readiness checks, and Orchestrator communication are pending. URL validation checks syntax only, and rate limiting is process-local.
- See the [API Gateway README](apps/api/README.md) for settings, commands, and endpoint conventions.

## Shared library foundation

- Registered `shared-types`, `database`, `queue`, `llm-client`, `scanner-sdk`, `repository-utils`, `finding-normalizer`, `risk-engine`, and `observability`. Each has an `@vio/<library>` public entry point using the existing root TypeScript paths, a strict Nx build, and inferred lint. Private package metadata gives the Nx TypeScript executor the same names when remapping build dependencies to their declarations. No npm dependencies were added.
- Shared Types exports `ScannerId` for the seven vulnerability scanners, `RepositoryCheckoutWorkerId` for checkout, `WorkerId` for all eight, and `VulnerabilitySeverity` for the dashboard's five severity levels. The dashboard indicator imports the severity type. The remaining eight entry points are empty and the API's Pino logger remains local.
- ESLint enforces the documented scope allowlist, public entry points, and acyclic project dependencies. Frontend and worker restrictions include transitive internal dependencies. Finding Normalizer and Risk Engine are reserved for Finding Processing. These are development-time controls. Future applications and workers must use the documented tags when registered. See the [component dependency rules](docs/README.md#planned-dependency-restrictions).
- Verified uncached builds and lint for all 11 projects, all 82 API tests and 36 dashboard tests, and 28 temporary boundary lint checks. Verified alias resolution, compilation of API imports against built declarations, the absence of backend-only dependencies from the dashboard project graph, and side-effect-free imports of all nine built libraries. The API regression tests required a loopback-enabled run. The type-only and empty entry points have no dedicated runtime test targets.

## Architectural decisions

- Assess public GitHub repositories in a trusted local deployment. Use deterministic checkout and discovery before model-assisted planning.
- Keep three AI agents: Orchestrator, Repository Intelligence, and Remediation. Remediation is read-only and recommendation-only. Checkout and scanner workers are deterministic Kubernetes Jobs.
- Separate workflow coordination from authorization. Receiving services enforce API decisions. The Tool Gateway enforces A2A and operation decisions with OPA. The Workload Identity Issuer provides short-lived scan-scoped JWTs, and the Worker Dispatcher validates queued work independently.
- Use MongoDB for scan data and temporary GridFS snapshots and artifacts. Use Redis and BullMQ for reference-only execution and results queues. Use Qdrant only when vector retrieval is required. Develop on Kind before deploying to EKS. Begin basic auditing in Module 4.

## Outstanding design decisions

- Workload authentication bootstrap, exact JWT claim semantics, token exchange and delegation, and signing key distribution and rotation.
- GridFS archive and metadata formats, transfer limits, authorized retrieval contracts, retention, and cleanup.
- Worker result and status contracts, retry and reconciliation behavior, and persistence interfaces.
- Concrete native admission rules and restricted checkout and scanner egress mechanisms.
- Trusted scanner database updates and distribution to offline workers.

## Known issues and limitations

- Nx discovers the Angular dashboard, Express API Gateway, and nine shared libraries. The remaining application and worker placeholders contain documentation only. Platform infrastructure and its runtime security controls are planned.
- After Module 1.5, npm continued to report eight low and four moderate development dependency advisories. `npm audit --omit=dev` reported zero production dependency advisories.
- A future publicly exposed deployment requires access and abuse controls beyond the trusted-local design.

Architecture v1.0 documents intended controls. Runtime enforcement, identity issuance, GridFS integration, queue consumers, and scanner coverage remain pending.
