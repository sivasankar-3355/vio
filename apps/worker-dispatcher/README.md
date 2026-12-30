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

After independent verification, `ensureQueued` inserts an initial state with zero attempts or returns the existing state without resetting it. The `claimQueued` conditional update requires the execution ID, `QUEUED` and zero attempts, sets `DISPATCHING`, increments attempts and sets both `claimedAt` and `updatedAt` using the database clock. A claim conflict leaves timestamps and attempts unchanged.

The offline Job and Pod binding methods added in Module 6 record the trusted Job UID first, then set the Pod UID and transition to `RUNNING` through a second conditional update. Terminal transitions are represented by a pure validator. Future code must verify the Job's actual status before marking an execution complete, confirm that an existing worker has stopped before recording cancellation, and set start and completion timestamps from trusted lifecycle events. Execution completion is separate from successfully processing findings. Retry, cancellation and reconciliation writes belong to the Dispatcher implementation. MongoDB serializes the claim for a single record. Crash recovery and prevention of duplicate Jobs still require a deterministic Job identity and reconciliation across MongoDB and Kubernetes.

These persistence sources have standalone TypeScript, ESLint and Vitest checks. The Dispatcher and Tool Gateway are pending Nx project registration when their respective applications are initialized.

## Module 6 isolated implementation

1. Validate a queue-shaped message with exactly one lower-case UUID v4 `executionId`. Read the immutable grant with the Dispatcher's existing find permission and a bounded projection. Require the original requesting workload, an assignment-aware grant, a recognized action and matching worker type, and an unexpired grant.
2. Request current scope from the dedicated API Gateway boundary and compare the execution, assignment, repository, action, lifecycle and snapshot. Checkout is eligible in `INITIALIZING` before snapshot binding. Scanners require `RUNNING` and the identical snapshot. Terraform stays denied until verified inventory can establish applicability.
3. Atomically claim once and recheck current authority. Generate a deterministic Job name from execution and attempt. Duplicate deliveries cannot reserve another attempt. A candidate is a fixture dry-run document.
4. After an original trusted create response, record its Job UID and deadline. Reconcile a trusted Pod observation only against that recorded Job UID, its controller owner reference, matching labels, namespace and the registered ServiceAccount. Reject an unbound or foreign Job, even if its name matches. If the create response or its durable UID is lost, the fixture stays blocked. A live recovery procedure must reconcile that ambiguous outcome before retrying.
5. The Issuer checks the worker's projected token through TokenReview and binds its exact ServiceAccount and Pod UID to independently loaded active execution facts. The execution and assignment must still be current. The receiving service checks the exact execution binding again and independently retrieves artifact ownership before allowing a snapshot read.

The eight templates use the existing dedicated worker accounts, with a single pinned BusyBox no-op fixture image. Each specifies a fixed entrypoint, non-root UID/GID 10001, read-only root filesystem, RuntimeDefault seccomp, dropped capabilities, no privilege escalation, bounded scratch and resource limits. The template allows one Pod, zero retries and a 60-second deadline. Default token automount is disabled. A read-only projected token file is specified for the issuer audience with a requested 600-second lifetime. No fixture uses the Orchestrator assignment secret.

Run the workspace suite with `npm run verify`. On the intended local Kind lab, the tests below submit Job and policy definitions for server-side validation only.

```sh
VIO_DISPATCHER_KIND_DRY_RUN=1 npm run test:executions -- apps/worker-dispatcher/test/dispatch.spec.ts
kubectl --context kind-security-lab apply --dry-run=server -k infrastructure/istio/dispatcher-mesh
```

The [private contract](../../docs/internal-api-contracts.md#module-6-dispatcher-scope-and-worker-binding) is unmounted. No runtime consumer, Kubernetes create client or worker credential signer is wired. The fixture observation adapter compares the exact template. Live reconciliation must account for Kubernetes defaults and reject incompatible mutations before adopting any observation. Actual worker images, Job and Pod RBAC, Vio-specific admission and network isolation, worker mesh transport, audit delivery, worker credential policy, terminal reconciliation and cleanup remain runtime gates. A successful Job exit must never substitute for confirmed result processing.


## Disposable Kind acceptance

The [Kind runner](../../infrastructure/kubernetes/overlays/kind/dispatcher-acceptance/README.md) verified a single approved no-op Job through temporary impersonated Dispatcher permissions, enforcing admission, a duplicate-create conflict and owner UID checks. It removed the fixture and revoked the permissions. The test uses the original create response to verify the UID, and the runtime recovery contract for a lost response remains open. Live queue integration and worker authorization stay disabled.
