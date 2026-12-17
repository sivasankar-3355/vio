# Vio implementation roadmap

Follow this order and use [ARCHITECTURE.md](ARCHITECTURE.md) for component requirements and [PROGRESS.md](PROGRESS.md) for status.

## Module 1 · Project Foundation

- **1.1** Initialize the Nx monorepo.
- **1.2** Establish project structure and module boundaries.
- **1.3** Document and freeze Architecture v1.0 and persistent development instructions.
- **1.4** Establish the Angular frontend foundation.
- **1.5** Establish the Express backend foundation.
- **1.6** Establish the shared library foundation.
- **1.7** Configure linting, testing, and environments.

## Modules 2–17

| Module | Implementation |
| --- | --- |
| 2 | Database and Data Models |
| 3 | API Gateway and Scan Lifecycle |
| 4 | Workload Identity and Centralized Authorization |
| 5 | Tool Gateway and BullMQ |
| 6 | Kubernetes Worker Dispatcher and Job Lifecycle Management |
| 7 | Repository Checkout, Snapshot Storage, and Authorized Artifact Retrieval |
| 8 | Repository Intelligence Agent |
| 9 | Orchestrator Agent and Qwen Integration |
| 10 | Semgrep Scanner Integration |
| 11 | Finding Processing Service, Finding Normalizer, and Risk Engine |
| 12 | Remaining Security Workers |
| 13 | Remediation Agent |
| 14 | Memory Service, Audit Service and Security Monitoring |
| 15 | Angular Dashboard and Reporting |
| 16 | Kubernetes Security Hardening and EKS Deployment |
| 17 | End-to-End Security Testing and Threat Model Validation |

Module 4 introduces the Workload Identity Issuer, workload authentication, scoped JWT issuance and validation, OPA integration, and API, A2A, operation, and credential issuance authorization. Basic audit logging begins in Module 4 for workload identity and authorization events. Module 14 expands auditing and monitoring.

### Module 4.6 · Authenticated transport and policy enforcement

- **4.6.1** Install and verify Istio Ambient on Kind with Calico.
- **4.6.2** Establish workload identity and strict mTLS.
- **4.6.3** Apply Istio authorization policies and waypoint enforcement.
- **4.6.4** Integrate OPA securely and protect its management API.
- **4.6.5** Integrate credential issuance.
- **4.6.6** Integrate receiving-service policy enforcement.
- **4.7** Run end-to-end workload security tests.

Module 5 establishes the two logical queue contracts and approved execution records. Module 6 adds independent execution verification, restricted Job management, deadlines, cancellation, cleanup, and reconciliation. Module 7 establishes the Finding Processing artifact endpoints, GridFS snapshot storage, and scan- and job-scoped artifact access before Modules 8 and 10 use them.

Module 10 introduces Semgrep and its structured output contract. Module 11 completes validated scanner result intake, the results queue producer and consumer, normalization, risk scoring, and persistence. Keep end-to-end scanner results disabled until that path is available.

Build foundational security controls before enabling dependent capabilities. Keep scan initiation and protected execution paths disabled until their identity and authorization controls are available. Introduce worker isolation, request verification, and resource limits as execution capabilities are added. Modules 16 and 17 harden the deployment and verify the threat model.
