# Shared Types

Defines transport-neutral types for assessment requests, job inputs and results, findings, and audit events.

## Consumers and boundaries

Use `@vio/shared-types` in registered applications, workers, and libraries. This browser-compatible library has no internal or external dependencies. Keep Node.js modules, backend infrastructure, and service credentials out of its public contracts.

## Implementation status

Module 1.6 exports `ScannerId`, `RepositoryCheckoutWorkerId`, `WorkerId`, and `VulnerabilitySeverity`. The scanner union contains the seven vulnerability scanners. Checkout is a separate worker that produces a snapshot. Severity labels align with the dashboard. The assessment, persistence, API, job, identity, and agent contracts are deferred to their owning modules.
