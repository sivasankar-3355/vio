# Risk Engine

Shared Nx library used by Finding Processing. Assigns deterministic priorities using severity, exploitability, confidence, exposure, and asset importance when supported by evidence. It preserves original scanner severity and CVSS. Unknown runtime exposure and exploitability remain unknown.

## Consumers and boundaries

Use `@vio/risk-engine` only in the Finding Processing Service. The library may import Shared Types and Observability. Keep authoritative scoring deterministic. Preserve original severity and CVSS, and explain scoring decisions with available evidence.

## Implementation status

Module 1.6 registers an empty public entry point. Module 11 will introduce severity mapping, vulnerability prioritization, and risk scoring. There is no scoring formula or model inference.
