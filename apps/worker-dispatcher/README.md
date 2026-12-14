# Worker Dispatcher

Consumes approved execution record references from BullMQ. It independently verifies authorization, the approval record, current scan scope, job identity, expiry, relevant lifecycle state, and arguments. Queue access alone conveys no authorization.

The Dispatcher owns Kubernetes execution status. It is the only Vio component authorized to create and manage worker Jobs from registered templates. It monitors status, handles deadlines, cancellation and cleanup, and reconciles execution after failures or restarts. Agent-supplied Pod specs, images, and shell commands are prohibited. Finding Processing handles raw scanner results, normalization, and risk scoring.

## Execution state persistence

Module 2.3 defines the Dispatcher-owned `vio.execution_states` repository with the corresponding execution UUID as MongoDB's `_id`. It stores `status`, `attemptCount`, `updatedAt` and optional `claimedAt`, `job` (namespace, name and UID), `startedAt`, `completedAt`, and `failureCode`. Failure codes are limited to `DISPATCH_FAILED`, `WORKER_FAILED`, and `DEADLINE_EXCEEDED`. Repository scope, approval decisions, credentials, and raw results belong outside the mutable state.

| Current state | Allowed next states |
| --- | --- |
| `QUEUED` | `DISPATCHING`, `FAILED`, `TIMED_OUT`, `CANCELLED` |
| `DISPATCHING` | `RUNNING`, `FAILED`, `TIMED_OUT`, `CANCELLED` |
| `RUNNING` | `COMPLETED`, `FAILED`, `TIMED_OUT`, `CANCELLED` |
| `COMPLETED`, `FAILED`, `TIMED_OUT`, `CANCELLED` | None |

After independent verification in a future module, `ensureQueued` inserts an initial state with zero attempts or returns the existing state without resetting it. `claimQueued` is the only state transition written in Module 2.3. Its single conditional update requires the execution ID, `QUEUED` and zero attempts, sets `DISPATCHING`, increments attempts and sets both `claimedAt` and `updatedAt` using the database clock. A claim conflict leaves timestamps and attempts unchanged.

The remaining transitions are represented by a pure validator. Future code must verify the Job's actual status before marking an execution complete, confirm that an existing worker has stopped before recording cancellation, and set start and completion timestamps from trusted lifecycle events. Execution completion is separate from successfully processing findings. Retry, cancellation and reconciliation writes belong to the Dispatcher implementation. MongoDB serializes the claim for a single record. Crash recovery and prevention of duplicate Jobs still require a deterministic Job identity and reconciliation across MongoDB and Kubernetes.

These persistence sources have standalone TypeScript, ESLint and Vitest checks. The Dispatcher and Tool Gateway are pending Nx project registration when their respective applications are initialized.
