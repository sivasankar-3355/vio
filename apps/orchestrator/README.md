# Orchestrator

AI agent that owns the assessment lifecycle. It coordinates mandatory deterministic checkout and repository discovery before asking Qwen for a structured scan plan. Deterministic validation preserves baseline coverage. All A2A and worker operation requests go through the Tool Gateway. It reads processed findings and execution summaries from Finding Processing through an authorized internal API, requests remediation through the Tool Gateway, and coordinates completion. It uses the applicable deterministic baseline when Qwen fails and excludes raw scanner output from LLM context.


## Deterministic scan assignment context

The request builder captures a single validated handoff from the future authenticated API Gateway initiation flow. A model proposal may supply only a registered action. Deterministic code fixes the scan ID, assignment credential and audience from the handoff and local contract, and refuses expired handoffs. Keep both the builder and its output inside trusted execution code. The helper has no network client or runtime integration. See the [scan assignment guide](../../docs/scan-assignment.md).
