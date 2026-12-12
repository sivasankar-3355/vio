# LLM Client

Provides a shared model-provider interface and client configuration for the three AI agents.

## Consumers and boundaries

Use `@vio/llm-client` only in Orchestrator, Repository Intelligence, and Remediation. The library may import Shared Types and Observability. It has no authorization role. Applications must continue to use the approved authorization boundaries.

## Implementation status

Module 1.6 registers an empty public entry point. Future work covers Ollama communication, Qwen configuration, structured output, timeouts, bounded retries, response validation, and safe errors. There is no SDK, Ollama connection, inference, or agent logic.
