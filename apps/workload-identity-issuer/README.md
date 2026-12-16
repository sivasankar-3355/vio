# Workload Identity Issuer

Deterministic service that authenticates workloads and issues short-lived, signed workload JWTs for specific audiences. It derives delegated permissions from registered workload policies and authoritative scan scope, prevents caller-selected identities, impersonation, and privilege escalation, and supports signing key rotation. Signing keys stay within the issuer's trust boundary and are inaccessible to agents.

See [workload identity and authorization](../../ARCHITECTURE.md#centralized-authorization-and-workload-identity) for the approved claim inventory and decisions deferred to Module 4.

Module 4.1 provisions the Issuer ServiceAccount, narrowly scoped TokenReview permission and [bootstrap verification contract](../../docs/workload-identity-bootstrap.md). Runtime composition and issuance follow separately.
