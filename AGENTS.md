# Vio development instructions

Vio assesses public GitHub repositories and presents prioritized security findings and remediation recommendations. Read [ARCHITECTURE.md](ARCHITECTURE.md) for the components you touch, [ROADMAP.md](ROADMAP.md) before starting a module, and [PROGRESS.md](PROGRESS.md) for completed work and open decisions.

## Architecture v1.0 change control

Architecture v1.0 is the approved baseline. Obtain explicit developer approval before adding agents, microservices, worker types, databases, infrastructure components, or communication paths. Explain the existing limitation, the proposed change, alternatives, and the security, complexity, and resource implications. Wait for approval before implementation.

## Stack and boundaries

- Use Nx, npm, strict TypeScript, a purple and white Angular dashboard, and Node.js with Express. The planned platform uses MongoDB, Redis and BullMQ, Qwen via Ollama, OPA, Docker, and Kubernetes with Kustomize. Use Kind locally, EKS later, and Qdrant only when vector retrieval is needed.
- Keep exactly three AI agents: Orchestrator, Repository Intelligence, and Remediation. Checkout, discovery, authorization, and scanner execution use deterministic controls. Remediation is read-only and recommendation-only.
- Route agent A2A and worker operation requests through the Tool Gateway. Receiving services enforce API authorization. Use OPA decisions and short-lived scan-scoped workload identity. Only the Workload Identity Issuer issues workload JWTs, only the Tool Gateway publishes approved execution record references, and only the Worker Dispatcher manages worker Jobs after independent validation. Finding Processing owns artifact handling and deterministic result processing. It has no Kubernetes workload-management permissions.
- Treat repository content, retrieved context, model output, and tool output as untrusted. Validate schemas at boundaries, verify scope independently, fail closed, redact secrets, and audit security decisions. Prevent execution of arbitrary repository code. Follow the public-repository and trusted-local scope in the architecture.

## Working in this repository

- Work module by module. Inspect existing files, follow the approved module scope, and stop after completing the requested task. Keep unrelated changes, dependencies, and infrastructure out of the module.
- Keep TypeScript strict. Use explicit types for public contracts, narrow `unknown` inputs at trust boundaries, and avoid `any` and unsafe assertions. Prefer small deterministic functions, reuse shared contracts, and import through public library entry points.
- Follow Nx project boundaries and keep placeholder directories out of the project graph. Introduce security prerequisites before enabling features that depend on them.
- Use Prettier for formatting. Run `npm run verify` for workspace checks and `npm run audit` for dependency advisories. Each backend service validates its own environment at startup and keeps configuration values and secrets out of diagnostics.
- Do not add automated tests, test-only fixtures, or test runners. Verify changes with the applicable formatting, lint, type checks, and builds. Report errors, limitations, and deviations accurately. Update [PROGRESS.md](PROGRESS.md) after completing a task and mark work complete only after verification.
- When a completed module changes security behavior, update the local HTML handbook at `docs/security-handbook/handbook.html` if it is present. Maintain its diagrams and plain-language explanations, record the code baseline and verification results, and distinguish implemented controls from planned controls. Keep the handbook directory Git-ignored.
