# Vio component boundaries

This document defines planned Nx dependency rules for the components under [apps](../apps/README.md), [libs](../libs/README.md), [workers](../workers/README.md), and [infrastructure](../infrastructure/README.md). The directories hold documentation only. Tags and enforcement belong to the modules that introduce Nx projects. See [ARCHITECTURE.md](../ARCHITECTURE.md) for runtime responsibilities and authorization.

## Execution boundaries

- The dashboard calls the API. The API submits assessments to the orchestrator and exposes assessment results through its public contract.
- The three AI agents are **orchestrator**, **repository-intelligence**, and **remediation**. The orchestrator coordinates assessments, repository intelligence interprets repository evidence, and remediation produces recommendations for human review.
- The Tool Gateway enforces OPA decisions on A2A and operation requests. It persists approved execution records and publishes references to the execution queue. The Worker Dispatcher independently validates them and manages deterministic Kubernetes Jobs. Finding Processing handles snapshot access and worker result submission, owns the results queue, and uses the Finding Normalizer and Risk Engine shared libraries.
- The Workload Identity Issuer handles short-lived workload JWTs. Its delegated permissions are limited by registered policies and authoritative scan scope.
- The memory service owns persisted assessment context. The audit service owns the append-only assessment event record. Other components access those records through service contracts.
- Remediation is read-only and recommendation-only. It can read findings and evidence through service contracts. Its only output is advice for human review. File edits, fix execution, commits, pull requests, and changes to assessment targets are prohibited.

## Planned Nx tags

Assign each project one `type:` tag and one `scope:<directory-name>` tag when it is registered. For example, `apps/orchestrator` will have `type:agent` and `scope:orchestrator`, and `workers/ai-security` will have `type:worker` and `scope:ai-security`.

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
| `api` | `shared-types`, `observability`, `database` |
| `orchestrator` | `shared-types`, `observability`, `llm-client` |
| `repository-intelligence` | `shared-types`, `observability`, `llm-client`, `repository-utils` |
| `remediation` | `shared-types`, `observability`, `llm-client` |
| `tool-gateway`, `worker-dispatcher` | `shared-types`, `observability`, `queue`, `database` |
| `finding-processing` | `finding-normalizer`, `risk-engine`, `shared-types`, `scanner-sdk`, `database`, `queue`, `observability` |
| `memory-service`, `audit-service` | `shared-types`, `observability`, `database` |
| `repository-checkout` | `shared-types`, `observability`, `repository-utils` |
| `sast`, `sca`, `secrets`, `api-security`, `container`, `iac`, `ai-security` | `shared-types`, `observability`, `repository-utils`, `scanner-sdk` |

`shared-types` and `observability` have no internal project dependencies. Other libraries may depend on those two libraries only. Cross-project imports use public library entry points, and the project dependency graph must remain acyclic. Deployment definitions consume built artifacts and runtime configuration.
