# Finding Normalizer

Shared Nx library used by Finding Processing. Maps validated scanner results to a shared finding schema and deduplicates equivalent findings deterministically. It preserves scanner identity, original severity, confidence, and redacted evidence, and associates findings with commit, file, and code location where applicable.

## Consumers and boundaries

Use `@vio/finding-normalizer` only in the Finding Processing Service. The library may import Shared Types and Observability. Inputs must be validated by Finding Processing before normalization. Preserve original severity, redacted evidence, and provenance.

## Implementation status

Module 1.6 registers an empty public entry point. Module 11 will introduce shared finding contracts, scanner adapters, deterministic finding identity, and deduplication.
