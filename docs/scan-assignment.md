# Trusted scan assignment

Module 4.3 binds the Orchestrator workload to one scan using a separate high-entropy credential and Kubernetes workload authentication. The API Gateway owns establishment, verification and revocation. It stores assignment ID, workload, status, timestamps and the SHA-256 digest of the canonical credential string in the existing scan record. The 32 random bytes use unpadded Base64URL. Verification checks encoding and compares fixed-length digests with `timingSafeEqual`. The raw credential is returned once through the internal handoff. Public endpoints cannot supply or retrieve assignment fields. [Node.js crypto documentation](https://nodejs.org/api/crypto.html)

## Lifecycle

| Scan or assignment state | Effect |
| --- | --- |
| `ACCEPTED` | The existing public create operation retains this initial status. The scan has no assignment and can be cancelled through the public API. |
| `INITIALIZING` with no assignment | Internal establishment matches the scan ID, this state and absence of the assignment in one conditional write. Only one caller obtains a credential. |
| `INITIALIZING` or `RUNNING` with an active assignment | Verification requires the matching workload and credential, and a future expiry. The default lifetime is 1,800 seconds with bounds of 60 and 3,600. MongoDB sets the creation and expiration timestamps and the Gateway checks expiration using server time. |
| `CANCELLING` or terminal | The existing conditional lifecycle write revokes any active assignment in the same document and sets the revocation timestamp. A replay preserves that timestamp. |
| Revoked or expired | Issuance eligibility ends. Elapsed expiration is effective even while the stored state reads ACTIVE. The schema also accepts an explicit EXPIRED status. There is no expiry writer, automatic renewal, reassignment, reactivation or TTL index. |

Explicit revocation matches the scan, assignment ID and ACTIVE status. Revocation retains scan history. Scan state checks and lifecycle writes remain independently enforced. A lost handoff or process restart requires a future explicit replacement and workflow reconciliation procedure. Persistence cannot recover the raw credential.

## Prepared issuance sequence

1. The Orchestrator uses a trusted authenticated handoff containing scan ID, assignment credential and expiration. The deterministic request builder captures these together. Model output supplies a single registered action and cannot choose a scan, credential or receiver.
2. Validate the strict issuer request containing `scanId`, `assignmentCredential`, `audience` and `action`. The established Tool Gateway audience remains the single operation audience. Authenticate the caller through Kubernetes TokenReview and derive its workload identity.
3. Over future authenticated TLS, the issuer calls `POST /internal/v1/scans/:scanId/assignment/verify` with the TokenReview-derived `workloadId` and the exact submitted `assignmentCredential`. The Gateway authenticates the issuer using the issuer’s audience-restricted bootstrap identity and checks service-specific API authorization. The Gateway returns a generic denial for invalid assignment evidence. A successful response includes assignment ID, workload identity and expiry along with current authoritative scan scope, including any snapshot. It excludes the credential and hash.
4. The issuer validates the closed response schema and binds it to the exact scan and authenticated workload. OPA receives verified ACTIVE status, assignment ID and expiry, workload, requested action and audience, and authoritative scan status, repository, actions and any snapshot. No secrets are passed to OPA. The issuer requires a validated allow decision for this exact context. The policy wire format remains deferred.
5. Sign with RS256 using the existing operation claim shape and the authoritative `reg.assignmentId`. The JWT remains limited to one scan, one audience, one action and the authoritative target. Expiry is the earlier of issuance plus configured operation lifetime and the assignment deadline rounded down to whole seconds. Issuance denies absent prerequisites and nonpositive lifetimes.

Both proposed routes remain unmounted. Local verification exercises the Gateway service, response validation and offline signing with synthetic trusted inputs. Network credential issuance, authenticated application TLS, active OPA integration and scan initiation remain disabled.

## Downstream checks and containment

The future Tool Gateway verifies the JWT signature, issuer, receiver, lifetime, scan, action and target. It independently checks that the current authoritative assignment ID and workload match the signed claims, that the assignment is active and unexpired, and that the scan state and scope still permit the operation. A revoked or replaced assignment denies new operations even when a JWT remains within its time limit. The Dispatcher independently checks the relevant current assignment and execution authorization before launching a Job. Neither service needs the raw assignment credential. Scanner workers receive separate job credentials.

A scan ID and a shared Kubernetes identity alone confer no assignment. Binding the model's proposed action to one deterministic handoff reduces confused deputy risk. Keep assignment credentials out of prompts, tool descriptions, RAG, memory, agent messages, queues, logs and worker inputs. Keep the request builder and any credential-bearing return value within trusted code. TypeScript readonly fields and closure scope do not isolate credentials from arbitrary code execution in the same process. A compromised Orchestrator can access assignments held by that process. This design also requires a separately authenticated workload for a stolen assignment credential to be usable. Future receivers must recheck current authority because a revocation can race with an in-flight issuance. Replay controls, process isolation and containment, and orchestration recovery semantics remain deferred.
