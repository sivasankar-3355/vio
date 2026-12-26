# Repository Intelligence

Module 8 inventories synthetic snapshots offline. The report describes technologies that may be present and supplies evidence for later planning. Each candidate scanner still needs independent applicability, capability and authorization checks.

```text
Trusted fixture context (scanId, commitSha, artifactId, digest, storedBytes)
  + local tar.gz byte stream
  → bounded archive validation and private inventory
  → finish checksum and byte-count verification
  → report with the same scan, commit and artifact IDs
```

## Discovery and limits

| Signal | Evidence used |
| --- | --- |
| Languages | Known source extensions and file counts. Counts estimate composition and may include generated or vendored files. |
| Package ecosystems | Recognized manifests and lockfiles for npm, PyPI, Maven, Gradle, Go, Cargo, RubyGems, Packagist and NuGet. No version or vulnerability inference. |
| API descriptions | JSON or simple root YAML OpenAPI 3 and Swagger 2 markers. This does not validate the API description or inspect routes in source code. |
| Terraform | `.tf` or `.tf.json` paths indicate candidates. Variable files alone do not establish applicability. |
| Containers | Build and Compose filenames and selected built-in Kubernetes API version and kind pairs. No Helm or Kustomize rendering. |
| AI frameworks and tooling | Exact allowlisted package names in npm dependency sections and direct Python requirements, including LangChain, LangGraph, LlamaIndex, CrewAI, MCP and selected SDK or retrieval clients. Transitive, dynamic and undeclared dependencies may be missed. |

The report contains fixed signal labels, total matching file counts and up to ten sorted relative paths per signal. It separately reports recognized unsupported technologies, incomplete parsing and unclassified files. Signals can overlap. A missing signal means no evidence was observed under the inventory rules. Candidate labels do not establish scanner support. No scanner or secret-detection action runs.

The archive reader inherits Module 7 limits of 16 MiB stored, 32 MiB expanded file data, 2 MiB per entry, 2,000 files, 100-byte portable paths and a 30-second stream deadline. It rejects path traversal, links and special files. The inventory reads entries in memory and returns a report only after the stream passes integrity and structural checks. JSON and marker inspection are limited to 128 KiB per file and strict UTF-8. YAML is scanned only for simple markers at the document root. Tags, aliases, templates and references are never expanded. Executable code, natural-language instructions and manifest scripts are never evaluated. No subprocess, network or inference client is invoked. Evidence paths are still untrusted data.

Run `npm run test:intelligence`. The code stays outside the Nx application graph and is linted, type-checked and tested by the root scripts. No live A2A, credential issuance, protected artifact route, model enrichment or report persistence is enabled.

See the [delegation proposal](../../docs/repository-intelligence-delegation.md) and the [runtime acceptance plan](../../docs/runtime-security-release-plan.md#repository-intelligence-release-gates-before-module-9).
