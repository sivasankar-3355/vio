# Shared Types

Defines transport-neutral types for assessment requests, job inputs and results, findings, and audit events.

## Consumers and boundaries

Use `@vio/shared-types` in registered applications, workers, and libraries. This browser-compatible library has no internal or external dependencies. Keep Node.js modules, backend infrastructure, and service credentials out of its public contracts.

## Implementation status

Module 1.6 exports `ScannerId`, `RepositoryCheckoutWorkerId`, `WorkerId`, and `VulnerabilitySeverity`. The scanner union contains the seven vulnerability scanners. Checkout is a separate worker that produces a snapshot. Severity labels align with the dashboard. Full persistence documents, HTTP payloads, job templates, identity, and agent message contracts are owned by their respective services.

## Scan contracts

Module 2.2 exports `ScanId`, `RepositoryIdentity`, `ScanScope`, `ScanStatus`, and `SnapshotReference`. A scan ID is represented as a lowercase UUID v4 string. A snapshot reference groups a verified commit SHA and an opaque artifact ID. The API Gateway validates inputs at runtime and owns scan creation and lifecycle rules.

`ScanActionId` reuses the registered worker IDs. The frozen `SCAN_ACTION_IDS` list contains `repository-checkout`, `sast`, `sca`, `secrets`, `api-security`, `container`, `iac`, and `ai-security`. Checkout remains separate from `ScannerId`. These IDs identify approved worker operations within the scan's maximum scope. They do not specify a scan plan or the eventual JWT wire format.

`SCAN_STATUSES` reflects Architecture v1.0's eight lifecycle states. See the [API Gateway lifecycle table](../../apps/api/README.md#internal-scan-records) for meanings and allowed transitions.

## Module 2.3 execution contracts

`ExecutionId` is a server-generated lowercase UUID v4. `ApprovedOperationReference` carries only that identifier. `ExecutionAuthorization` uses the existing scan, action, worker, repository and snapshot contracts. Its timestamps are `Date` values in the persistence representation. Future transport serialization belongs to the relevant service contract. `ExecutionState`, `ExecutionStatus`, `WorkerJobReference` and `ExecutionFailureCode` describe Dispatcher-owned state. Runtime validation is the responsibility of the consuming service. The library adds no MongoDB or Kubernetes dependency.

## Module 2.4 finding and remediation contracts

`SecurityFinding` and `RemediationRecommendation` reuse `ScanId`, `ExecutionId`, `SnapshotReference`, and the existing scanner and severity vocabulary. `FindingCategory` is `ScannerId`, which excludes checkout. `FindingSeverity` carries a normalized `VulnerabilitySeverity` or `null` for unknown severity. `FindingConfidence` and optional `RiskAssessment` describe separate concepts. Provenance, classifications, locations, and evidence have explicit shapes. The public contracts use `Date` for timestamps without importing runtime validation or database packages.

Finding Processing owns runtime validation and persistence. See its [persistence documentation](../../apps/finding-processing/README.md#module-24-persistence) for field limits, fingerprint constraints and deferred authorization.

## Module 3.5 internal scan DTOs

The library exports browser-compatible scope, transition, snapshot binding, initiation and safe internal error contracts. They reuse the established scan, execution and snapshot identifiers. The API Gateway owns runtime Zod validation. The shared types confer no authorization and carry no transport or persistence dependencies. See the [internal API contracts](../../docs/internal-api-contracts.md).

## Module 2.5 snapshot and artifact contracts

`ArtifactId` is an opaque string to snapshot and finding consumers. The metadata repository generates lowercase UUID v4 IDs. The existing `SnapshotReference` shape is unchanged. `RepositorySnapshot` adds the scan, checkout execution, authorized repository identity, and creation timestamp to that reference. It describes an association for the API Gateway to verify and bind in Module 7.

`ArtifactType`, `ArtifactStatus`, `ArtifactFailureCode`, `ArtifactChecksum`, and `ArtifactSize` describe metadata. Findings and snapshots contain no binary content or GridFS identifiers. Finding Processing owns the runtime schemas and storage representation. See its [snapshot and artifact documentation](../../apps/finding-processing/README.md#module-25-snapshot-and-artifact-metadata).

### Audit and memory metadata

- `WorkloadIdentity` names the existing string workload identity used by execution approvals. Audit contracts add event identifiers, the type-to-category mapping, producer and actor identities, bounded resource references, correlation, decisions and reason codes. Memory contracts add scan-associated metadata, provenance, untrusted classification, lifecycle and content integrity.
- The types are browser-compatible and transport-neutral. The semantic point reference is for internal service contracts and is excluded from `MemoryMetadata`. MongoDB documents, provider credentials and raw content stay out of shared contracts. Runtime validation lives in the [Audit](../../apps/audit-service/README.md) and [Memory](../../apps/memory-service/README.md) persistence modules.
