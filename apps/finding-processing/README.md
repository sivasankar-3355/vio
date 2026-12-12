# Finding Processing Service

Owns worker result intake, temporary repository snapshots and artifacts, and processed findings. The Result Collector authenticates and authorizes submissions and binds them to authoritative scan and job records. The Result Validator enforces output schemas and size limits and redacts sensitive values. The artifact module handles temporary GridFS storage and restricted uploads and reads.

The collector publishes only validated scanner result references to the BullMQ results queue. The processing module consumes those references, normalizes and deduplicates findings, computes deterministic risk priorities, and persists findings. Checkout snapshots follow their own validation and scan-binding path. They bypass vulnerability normalization and risk scoring.

The service exposes result status, processed findings, and execution summaries to the Orchestrator through an authorized internal API. It has no Kubernetes workload-management permissions.

It imports the Finding Normalizer, Risk Engine, Shared Types, Scanner SDK, Database, Queue, and Observability shared libraries. See [Architecture v1.0](../../ARCHITECTURE.md#finding-processing-service).
