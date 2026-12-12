# Vio progress

See [ROADMAP.md](ROADMAP.md) for implementation order and [ARCHITECTURE.md](ARCHITECTURE.md) for the intended design.

| Module | Status | Deliverable |
| --- | --- | --- |
| 1.1 | Complete | Integrated Nx workspace with npm, strict TypeScript, and Nx Cloud disabled |
| 1.2 | Complete | Component placeholders and planned source dependency boundaries |
| 1.3 | Complete | Architecture v1.0 freeze, updated development instructions and roadmap, and workload identity issuer and finding processing placeholders |
| 1.4 | Next | Angular frontend foundation with a purple and white theme |
| 1.5–1.7 | Pending | Express backend, shared libraries, linting, testing, and environment configuration |
| 2–17 | Pending | Database and scan lifecycle through end-to-end security testing and threat model validation |

## Architecture v1.0 amendment

The approved baseline fixes the inventory at twelve long-running application and platform components, three AI agents, eight deterministic worker types, and four Vio application namespaces. Changes to the inventory, infrastructure, or communication paths require explicit developer approval.

Finding Processing owns artifact handling and result processing. The Worker Dispatcher owns Kubernetes execution status and Job lifecycle management. The roadmap keeps its existing module order. Module 7 establishes the authorized GridFS artifact foundation before repository discovery and scanner integration. Module 11 completes scanner result processing.

## Local LLM environment

- Installed native Ollama 0.40.21 and verified `qwen3.5:4b` in Q4_K_M GGUF format (model ID `d8b0f5e9760c`, 3.32 GB on disk).
- Configured manual startup on `http://127.0.0.1:11434` with 4,096 context tokens, one concurrent inference, one loaded model and a two-minute idle timeout. Tested with temperature 0.1 and thinking disabled. The three agents will share this instance and keep separate contexts, system instructions, workload identities and authorization.
- Verified API health, basic reasoning, a JSON Schema scan plan covering six applicable workers, and remediation reasoning with a fictional credential. Ollama reported about 3.2 GB of loaded model memory. macOS reported 57% system-wide memory free before inference and a low of 29% during inference. The sampled pressure level rose from 1 to 2 with zero swap used. Concurrent Docker and Kind workload performance remains unmeasured.
- Verified duplicate-start protection, the default two-minute expiry and shutdown with a loaded model. After shutdown, macOS reported 53% system-wide memory free and pressure level 1. Use the start, check and stop scripts in [the local LLM architecture section](ARCHITECTURE.md#local-llm-development). Module 1.4 remains next.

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

- Nx currently discovers zero projects. Applications, workers, infrastructure, and runtime security controls are planned. Their placeholders contain documentation only.
- The initial dependency installation reported five low-severity npm audit findings associated with transitive `minimatch`.
- A future publicly exposed deployment requires access and abuse controls beyond the trusted-local design.

Architecture v1.0 documents intended controls. Runtime enforcement, identity issuance, GridFS integration, queue consumers, and scanner coverage remain pending.
