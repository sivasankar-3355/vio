# Tool Gateway

Authenticates workloads and validates agent-initiated A2A and operation requests. It enforces OPA decisions, forwards authorized A2A requests, persists approved execution records and is the sole producer of their references on the BullMQ execution queue, and audits decisions and execution events. It fails closed when authorization cannot be established.

## Execution authorization persistence

Module 2.3 defines the Tool Gateway's insert-only `vio.execution_authorizations` repository. It uses an explicitly supplied connection and generates a lowercase UUID v4 stored as MongoDB's `_id` and exposed as `executionId`. Each record includes `scanId`, `action`, `workerType`, canonical `repository`, optional `snapshot` (`commitSha` and `artifactId`), `requestingWorkload`, `authorizedAt`, `expiresAt`, and `idempotencyKey`. Policy-decision correlation metadata is deferred until there is an approved contract.

The repository validates strict input shape, canonical GitHub repository identity, the registered one-to-one action/worker mapping, and expiry later than authorization time. Checkout has no snapshot. A scanner requires the verified snapshot reference. These are structural checks. The future trusted caller of `recordApproved` must first authenticate the workload, load and verify authoritative scan scope and state, obtain the OPA decision, and derive the stored identity, scope, snapshot and approval times from trusted data. The repository cannot establish that a workload identity or snapshot is genuine.

The unique compound index on `(scanId, idempotencyKey)` also supports lookup by scan. Replays of the same operation, workload, repository and snapshot return the original ID and timestamps, even if the proposal has newer timestamps. Replaying an expired approval cannot renew it. Changing any of those operation parameters under the same key fails with a conflict. A different operation request can use a different key to run the same scanner within a scan. Approval expiry is checked independently by the future Dispatcher before use. Approvals remain available for history, with retention to be defined separately.

### Planned dispatch flow

1. The Tool Gateway authenticates the workload and retrieves trusted scan scope.
2. It obtains an OPA allow decision and persists the approved execution authorization.
3. It publishes only the `executionId` reference.
4. The Worker Dispatcher retrieves and independently verifies the approval, expiry, relevant scan state, scope, and worker parameters.
5. The Dispatcher creates or retrieves execution state, claims it, and launches the registered Job.

MongoDB persistence and BullMQ publishing are separate writes. Future recovery must reconcile approvals left unpublished and references left undispatched while rechecking expiry and scope. The [Worker Dispatcher README](../worker-dispatcher/README.md) describes the Job-side recovery boundary. This module adds no runnable Gateway or queue producer.
