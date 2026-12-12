# Observability

Provides shared logging, metrics, and tracing interfaces. The audit service owns the persisted audit record.

## Consumers and boundaries

Use `@vio/observability` in registered applications, workers, and eligible libraries. Keep the common entry point browser-compatible and dependency-free. Keep sensitive data out of logs and leave persisted security audit records to the Audit Service.

## Implementation status

Module 1.6 registers an empty public entry point. Structured operational logging, request, scan, and execution correlation, safe redaction, and metrics conventions are future work. The existing API Pino logger remains local because its request logging and redaction are service-specific. Distributed tracing, metrics exporters, and audit infrastructure are outside this module.
