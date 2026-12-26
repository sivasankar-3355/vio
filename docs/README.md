# Vio component boundaries

This document defines planned Nx dependency rules for the components under [apps](../apps/README.md), [libs](../libs/README.md), [workers](../workers/README.md), and [infrastructure](../infrastructure/README.md). Nx currently registers the dashboard, API Gateway, Workload Identity Issuer, and nine shared libraries. Other application and worker directories remain outside the Nx project graph. See [ARCHITECTURE.md](../ARCHITECTURE.md) for runtime responsibilities and authorization.

## Execution boundaries

- The dashboard calls the API. The API submits assessments to the orchestrator and exposes assessment results through its public contract.
- The three AI agents are **orchestrator**, **repository-intelligence**, and **remediation**. The orchestrator coordinates assessments, repository intelligence interprets repository evidence, and remediation produces recommendations for human review.
- The Tool Gateway enforces OPA decisions on A2A and operation requests. It persists approved execution records and publishes references to the execution queue. The Worker Dispatcher independently validates them and manages deterministic Kubernetes Jobs. Finding Processing handles snapshot access and worker result submission, owns the results queue, and uses the Finding Normalizer and Risk Engine shared libraries.
- The Workload Identity Issuer enforces OPA credential issuance decisions. Its operation JWTs are limited to one scan, one audience and one action within authoritative scope. Runtime issuance remains disabled.
- The memory service owns persisted assessment context. The audit service owns the append-only assessment event record. Other components access those records through service contracts.
- Remediation is read-only and recommendation-only. It can read findings and evidence through service contracts. Its only output is advice for human review. File edits, fix execution, commits, pull requests, and changes to assessment targets are prohibited.

## Nx tags

Assign each project one `type:` tag and one `scope:<directory-name>` tag when it is registered. Add `platform:backend` to libraries reserved for backend or worker code. Shared Types and Observability are browser-compatible. For example, `apps/orchestrator` will have `type:agent` and `scope:orchestrator`, and `workers/ai-security` will have `type:worker` and `scope:ai-security`.

| Type tag | Directories |
| --- | --- |
| `type:frontend` | `apps/dashboard` |
| `type:agent` | `apps/orchestrator`, `apps/repository-intelligence`, `apps/remediation` |
| `type:service` | `apps/api`, `apps/tool-gateway`, `apps/worker-dispatcher`, `apps/finding-processing`, `apps/workload-identity-issuer`, `apps/memory-service`, `apps/audit-service` |
| `type:worker` | All components under `workers/`, including `repository-checkout` |
| `type:lib` | All components under `libs/` |

Documentation and deployment directories sit outside the Nx project graph. OPA uses its official runtime and configuration outside the Nx application projects.

## Planned dependency restrictions

The table is an allowlist for internal source imports. Applications and workers can import only the libraries listed for their scope. They communicate with other deployable components through typed service or job contracts. Imports of another application's or worker's source, including relative imports across project roots, are prohibited.

| Source scope | Allowed internal library imports |
| --- | --- |
| `dashboard`, `workload-identity-issuer` | `shared-types`, `observability` |
| `api` | `shared-types`, `observability`, `database`, `repository-utils` |
| `orchestrator` | `shared-types`, `observability`, `llm-client` |
| `repository-intelligence` | `shared-types`, `observability`, `llm-client`, `repository-utils` |
| `remediation` | `shared-types`, `observability`, `llm-client` |
| `tool-gateway` | `shared-types`, `observability`, `queue`, `database`, `repository-utils` |
| `worker-dispatcher` | `shared-types`, `observability`, `queue`, `database` |
| `finding-processing` | `finding-normalizer`, `risk-engine`, `shared-types`, `scanner-sdk`, `database`, `queue`, `observability` |
| `memory-service`, `audit-service` | `shared-types`, `observability`, `database` |
| `repository-checkout` | `shared-types`, `observability`, `repository-utils` |
| `sast`, `sca`, `secrets`, `api-security`, `container`, `iac`, `ai-security` | `shared-types`, `observability`, `repository-utils`, `scanner-sdk` |

`shared-types` and `observability` have no internal project dependencies. Other libraries may depend on those two libraries only. Cross-project imports use public library entry points, and the project dependency graph must remain acyclic. Deployment definitions consume built artifacts and runtime configuration.

### Workspace enforcement

The root ESLint configuration uses `@nx/enforce-module-boundaries` and the scope allowlist above. Nx follows internal dependency chains to detect backend-only libraries under the frontend, Database or Queue under workers, and access to Finding Normalizer or Risk Engine from outside Finding Processing. Frontend projects cannot import backend packages. Shared Types and Observability are dependency-free.

For example, `dashboard → @vio/shared-types` and `api → @vio/database` are allowed. Lint rejects `dashboard → @vio/database`, `api → @vio/risk-engine`, `dashboard → apps/api/src/app`, and a relative import from an app into a library's source. Finding Processing may import `@vio/finding-normalizer` and `@vio/risk-engine`. Workers may import `@vio/scanner-sdk` where listed above, with database and queue imports prohibited.

Apply the documented type and scope tags when a future application or worker is registered. Its corresponding rules are already in the root configuration. Nx and ESLint enforce development-time import boundaries. Runtime authorization, credentials, and network controls are enforced separately by the deployed platform.

[Internal scan API contracts](internal-api-contracts.md) documents proposed workload interfaces and their prerequisites under Architecture v1.0.

[API Gateway security regression testing](api-security-testing.md) records the endpoint inventory, verification commands and OWASP API Security Top 10 2023 coverage.

The [Kubernetes workload identity bootstrap](workload-identity-bootstrap.md) records the ServiceAccount inventory, TokenReview trust boundary and live Kind checks.

The [issuer foundation](../apps/workload-identity-issuer/README.md) describes the operation credential, signing keys, JWKS and activation requirements.

The [workload security verification report](workload-security-testing.md) records the Module 4.7 regression commands, measured results and remaining runtime gates.

The [runtime security acceptance plan](runtime-security-release-plan.md) lists the evidence needed before live checkout and dispatch can be enabled.

The [Repository Intelligence delegation proposal](repository-intelligence-delegation.md) describes the unapproved runtime contract for Module 8. The [offline inventory](../apps/repository-intelligence/README.md) documents verified fixture behavior.
