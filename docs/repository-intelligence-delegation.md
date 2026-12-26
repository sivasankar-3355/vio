# Repository Intelligence delegation proposal

**For separate approval.** Module 8 implements offline inventory only. The existing operation JWT is scoped to Tool Gateway, the A2A policy denies requests, and Finding Processing's implemented snapshot reader accepts only a verified worker execution. There is no authenticated agent invocation or agent artifact read path.

## Proposed authority chain

| Hop | Required authority and minimum data |
| --- | --- |
| Orchestrator → Tool Gateway | Authenticate the exact Orchestrator and accept a credential specifically authorized for the single read-only inventory action at Tool Gateway. Independently retrieve the current assignment and bound snapshot. OPA checks the A2A tuple and workflow prerequisites. |
| Tool Gateway → Repository Intelligence | After allow and required audit acknowledgement, have the existing issuer mint a short-lived invocation credential for Repository Intelligence only. Bind the immediate caller to Tool Gateway and record the original Orchestrator actor. The receiver verifies both identities, the exact invocation, scan, assignment, action, commit and artifact, and independently checks current authority and OPA. |
| Repository Intelligence → Finding Processing | Authenticate the actual agent workload and obtain a separate short-lived credential for read-only access to this invocation's snapshot at Finding Processing. The issuer derives it from validated invocation authority. Finding Processing independently checks current assignment, live invocation authority and exact artifact ownership, availability and expiry before streaming. The agent independently checks bytes and digest before releasing its report. |
| Repository Intelligence → Tool Gateway → Orchestrator | Return a bounded structured report correlated to the same authorized invocation, scan, commit and artifact. Verify identifiers at each boundary. Report evidence stays advisory and cannot extend scope, dispatch workers or change scan state. |

Use the existing issuer and trusted JWKS, current authoritative scope, Ambient mTLS and exact workload restrictions in Calico. Determine exact allowed callers, port and route separation, audience and action identifiers, credential format, eligible lifecycle states and OPA tuple data during review. There is no approved change to the existing operation JWT. Any delegation-specific credential must expire before the authorizing assignment and invocation, and must distinguish original actor from the immediate presenting workload. Workloads must independently authenticate application credentials even when mesh transport is authenticated.

The signed invocation context would contain an invocation ID, exact destination and read-only action, original actor and immediate caller, scan and assignment IDs, canonical repository target, commit and artifact IDs, audience and expiry. It must be derived from authoritative scope and OPA's decision. The Orchestrator's assignment secret stays in the original issuance flow. Never forward it, its hash or a Tool Gateway audience token to another service. Do not pass bearer credentials to models, audit logs, queues or OPA.

## Decision and trade-offs

- **Recommended for review: signed, narrowly scoped invocation context plus live assignment and artifact checks.** It avoids a new collection. A bearer credential can be replayed during its validity, so review bounded repeat reads for the exact snapshot, expiry caps, timeout behavior and audit correlation. Require a deterministic way to validate currently applicable invocation authority before issuing or accepting an artifact-read credential. Issuer signing must depend on verifiable Tool Gateway authorization, never an untrusted caller assertion.
- **Alternative: durable invocation state in an explicitly approved owner and existing data model.** This can enforce cancellation or one-time claims more tightly but adds writes, cleanup and migration complexity. Existing worker execution grants have different semantics and must not be silently repurposed.
- **Keep inventory offline.** This retains fixture coverage without granting any new workload permission. It cannot establish runtime isolation or authenticate a report.

## Required evidence

Test rejection of forged credentials, direct or alternate addresses, wrong callers and audiences, other scans and artifacts, stale assignments, route and action substitution, invocation expiry and replay outside the approved retry semantics. Confirm dependency failure in the issuer, Gateway, OPA, audit or storage blocks protected access. Verify exact artifact ownership and report association, report size limits, and audit acknowledgement without exposing source or credentials. Demonstrate real permitted requests and denials on the intended Kind lab before runtime acceptance. No live A2A or agent artifact permissions are active.
