# Orchestrator

AI agent that owns the assessment lifecycle. It coordinates mandatory deterministic checkout and repository discovery before asking Qwen for a structured scan plan. Deterministic validation preserves baseline coverage. All A2A and worker operation requests go through the Tool Gateway. It reads processed findings and execution summaries from Finding Processing through an authorized internal API, requests remediation through the Tool Gateway, and coordinates completion. It uses the applicable deterministic baseline when Qwen fails and excludes raw scanner output from LLM context.


## Deterministic scan assignment context

The request builder captures a single validated handoff from the future authenticated API Gateway initiation flow. A model proposal may supply only a registered action. Deterministic code fixes the scan ID, assignment credential and audience from the handoff and local contract, and refuses expired handoffs. Keep both the builder and its output inside trusted execution code. The helper has no network client or runtime integration. See the [scan assignment guide](../../docs/scan-assignment.md).

## Module 9 isolated workflow

The offline control loop takes an already authenticated handoff and explicit fixture adapters for authority, credentials, Tool Gateway, inventory and processed results. It returns an immediate scan ID with an asynchronous fixture result. Its per-instance admission bound is 32 distinct scans. Duplicate starts are rejected for the lifetime of that instance. Durable restart and multi-replica admission require an approved Gateway workflow contract.

```text
Authenticated handoff → current INITIALIZING assignment
  → checkout grant → exact bound repository snapshot
  → inventory bound to scan, commit and artifact
  → optional advisory scanner ordering → bounded deterministic plan
  → compare-and-set INITIALIZING → RUNNING
  → one authorized scanner at a time → trusted processed results
  → compare-and-set terminal status
```

The API Gateway still owns scan state and starts scans in `ACCEPTED`. This fixture begins at `INITIALIZING`, when assignment and checkout are eligible. Each operation uses a fresh scoped credential and an exact repository target. Only an explicit transient response can retry a submission, with the same idempotency key. Ambiguous submissions, revoked or expired authority, conflicting state changes and unverified results require reconciliation before issuing more work. Existing cancellation paths stay in the Gateway.

The advisory adapter gets a bounded list of fixed scanner and applicability labels. The planner excludes repository text, paths, credentials, scan IDs and artifact data from its input. A valid response can order eligible actions. Mandatory coverage remains part of the deterministic plan, and malformed or unavailable advice falls back to baseline ordering. Missing detection remains uncertain for a nonempty snapshot. Terraform requires affirmative inventory evidence, and missing worker capabilities are recorded as unavailable.

Only a trusted, associated processed result counts as coverage. A mix of processed results and coverage gaps yields `PARTIALLY_COMPLETED`. Zero processed results yields `FAILED` when the state can be finalized, while ambiguous execution state yields a local reconciliation outcome and leaves Gateway state to existing authority. The fixture exercises complete coverage with synthetic results but does not start an actual scan or call Ollama. Live protected calls need the [remaining runtime approvals](../../docs/runtime-security-release-plan.md).

For SCA, the isolated planner distinguishes a visible supported npm lockfile from other dependency evidence and from no observed evidence. The inventory's bounded list of sample paths can omit a lockfile, so the planner leaves applicability conservative. The worker decides actual coverage, including unsupported formats or stale and missing advisory data. This adds no scanner to the live capability list.
