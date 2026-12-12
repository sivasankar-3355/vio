# Vio component boundaries

This document defines responsibilities and planned Nx dependency rules for the components under [apps](../apps/README.md), [libs](../libs/README.md), [workers](../workers/README.md), and [infrastructure](../infrastructure/README.md). The directories hold documentation only. Tags and enforcement belong to the modules that introduce Nx projects.

## Execution boundaries

- The dashboard calls the API. The API submits assessments to the orchestrator and exposes assessment results through its public contract.
- The three AI agents are **orchestrator**, **repository-intelligence**, and **remediation**. The orchestrator coordinates assessments, repository intelligence interprets repository evidence, and remediation produces recommendations for human review.
- The tool gateway validates requests and hands off jobs to the worker dispatcher. Repository checkout and all scanners run as deterministic workers with typed inputs and structured outputs. Checkout supplies repository snapshots. API security analyzes specifications and checked-in definitions, IaC analyzes checked-in infrastructure, and AI security applies deterministic checks to supplied artifacts.
- The memory service owns persisted assessment context. The audit service owns the append-only assessment event record. Other components access those records through service contracts.
- Remediation is read-only and recommendation-only. It can read findings and evidence through service contracts. Its only output is advice for human review. File edits, fix execution, commits, pull requests, and changes to assessment targets are prohibited.

## Planned Nx tags

Assign each project one `type:` tag and one `scope:<directory-name>` tag when it is registered. For example, `apps/orchestrator` will have `type:agent` and `scope:orchestrator`, and `workers/ai-security` will have `type:worker` and `scope:ai-security`.

| Type tag | Directories |
| --- | --- |
| `type:frontend` | `apps/dashboard` |
| `type:agent` | `apps/orchestrator`, `apps/repository-intelligence`, `apps/remediation` |
| `type:service` | `apps/api`, `apps/tool-gateway`, `apps/worker-dispatcher`, `apps/memory-service`, `apps/audit-service` |
| `type:worker` | All components under `workers/`, including `repository-checkout` |
| `type:lib` | All components under `libs/` |

Documentation and deployment directories sit outside the Nx project graph.

## Planned dependency restrictions

The table is an allowlist for internal source imports. Applications and workers can import only the libraries listed for their scope. They communicate with other deployable components through typed service or job contracts. Imports of another application's or worker's source, including relative imports across project roots, are prohibited.

| Source scope | Allowed internal library imports |
| --- | --- |
| `dashboard`, `api`, `tool-gateway` | `shared-types`, `observability` |
| `orchestrator` | `shared-types`, `observability`, `llm-client`, `risk-engine` |
| `repository-intelligence` | `shared-types`, `observability`, `llm-client`, `repository-utils` |
| `remediation` | `shared-types`, `observability`, `llm-client` |
| `worker-dispatcher` | `shared-types`, `observability`, `queue` |
| `memory-service`, `audit-service` | `shared-types`, `observability`, `database` |
| `repository-checkout` | `shared-types`, `observability`, `repository-utils` |
| `sast`, `sca`, `secrets`, `api-security`, `container`, `iac`, `ai-security` | `shared-types`, `observability`, `repository-utils`, `scanner-sdk`, `finding-normalizer` |

`shared-types` and `observability` have no internal project dependencies. Other libraries may depend on those two libraries only. Cross-project imports use public library entry points, and the project dependency graph must remain acyclic. Deployment definitions consume built artifacts and runtime configuration.
