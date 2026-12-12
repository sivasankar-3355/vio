# Scanner SDK

Defines common interfaces and helpers for deterministic scanners, including how they accept evidence and return findings.

## Consumers and boundaries

Use `@vio/scanner-sdk` in vulnerability scanner workers and Finding Processing. The library may import Shared Types and Observability. Keep unrestricted command execution helpers and direct database, Redis, and Kubernetes API access out of the SDK.

## Implementation status

Module 1.6 registers an empty public entry point. Future work covers scanner input, execution metadata, raw result envelopes, error reporting, artifact submission, and execution limits. Scanner execution and transport contracts are deferred to their owning modules.
