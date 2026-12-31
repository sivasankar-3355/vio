# SCA worker · Module 12.1

This worker matches resolved npm dependencies against a versioned offline OSV advisory archive. It uses no model, installs no dependencies and runs no repository scripts.

## Coverage

The supported input is npm `package-lock.json` version 2 or 3. Each nested lockfile is handled separately with its repository-relative path. The adapter uses exact package names and versions for direct and transitive entries. It records a placement as direct if it is top-level and declared by the root lockfile package. A nested placement is transitive. Other placements are unknown. It does not fetch packages, follow aliases or workspace links, or infer versions from a range.

A recognized manifest without a supported lockfile, another ecosystem, an unsupported or malformed lockfile, and an unresolved entry produce explicit incomplete coverage. A manifest next to a checked lockfile is represented by that lockfile. The report retains explicit coverage reasons for malformed locks, unsupported inputs and unresolved packages. No advisories means OSV returned a complete match result for the checked entries and selected database. It says nothing about packages outside that coverage or vulnerabilities missing from the advisory database.

## Scanner and advisory data

| Release input | Pin |
| --- | --- |
| OSV-Scanner | 2.8.1 |
| Official image, Linux ARM64 | `ghcr.io/google/osv-scanner@sha256:d54c8b417adc0332f8e4c56ce5022c334ff2a977b91390f8d3e8af3caeb162bf` |
| Official image, Linux AMD64 | `ghcr.io/google/osv-scanner@sha256:1084f5dbd0581d266834c9aa2dcb0c02b7908f12e2c2d7c5e0fde52308c2aa82` |
| Standalone Linux ARM64 SHA-256 | `883a9bd165b837e92a745ec87d7a307d663420009f553d1a78415a399a7d63fc` |
| Standalone Linux AMD64 SHA-256 | `57f5f728d1d2e5fe74c38e9e900d3ce707316b206360cfc3a798eb997d183b1f` |
| Standalone macOS ARM64 SHA-256 | `93c32a5854767fe0d99a5065ee082d9d9f62a20499b3dae2d0d7d21e62d84fe5` |

[Release assets](https://github.com/google/osv-scanner/releases/tag/v2.8.1) · [Offline mode](https://google.github.io/osv-scanner/usage/offline-mode/) · [Exit codes and JSON output](https://google.github.io/osv-scanner/output/) · [OSV data sources](https://google.github.io/osv.dev/data/)

For an authorized release, a trusted operator downloads the [official npm database ZIP](https://storage.googleapis.com/osv-vulnerabilities/npm/all.zip) outside the worker, records the upstream publication time and SHA-256, and reviews the archive before distributing it. The worker expects a release-pinned executable at `/opt/vio/osv-scanner` and an immutable read-only database mount containing `/opt/vio/osv-db/osv-scalibr/npm/all.zip`. The trusted launcher and collector receive the same `{ digest, publishedAt }` metadata. Worker requests, repositories and model output cannot provide it. Retain an immutable copy for reproducibility and rotate it at least weekly. Published timestamps in the future, databases older than seven days, missing files, and digest mismatches cannot produce a successful scan. The hash checks that the worker used the approved bytes. Trust in the upstream release and trusted provisioning remains separate.

The child process gets only a private scratch directory with normalized lockfiles, a minimal environment and fixed arguments.

```text
scan source --offline --no-resolve --format=json --all-packages --verbosity=error --lockfile <staged lockfile>
```

The worker checks reported sources and coordinates against every staged lockfile and discards raw diagnostics. Results are bounded to 32 lockfiles, 512 KiB per input lockfile, 2 MiB of staged lockfiles, 4,000 unique package coordinates across files, a 256 MiB compressed advisory archive, 4 MiB of CLI stdout, 250 findings, and a 256 KiB submitted report. The child process has a 25-second deadline and the DB digest read has a five-second deadline. OSV exit 0 indicates no matches and exit 1 indicates matches, provided the JSON accounts for the entire staged inventory. Other exit codes fail. The Job remains subject to the existing restricted workload policy and requires memory and elapsed-time sizing with the pinned Linux image before activation.

## Protected submission and API output

1. The worker uses its projected Kubernetes token to request one `snapshot:read` credential and one separate `result:submit` credential. The existing issuer and receiver check `sca-worker` against `sca`, the scan, assignment, execution, attempt, Job UID, Pod UID and snapshot. Credentials are audience-bound to Finding Processing and scoped to one action. Independent OPA and acknowledged audit checks remain mandatory.
2. The worker streams only the authorized archive and verifies commit, exact byte count and SHA-256 using the shared archive reader. The result body carries IDs, scan timing, checked lockfiles, coverage, known advisory IDs and coordinates. GridFS stores the sanitized report and the existing results queue receives only its artifact ID.
3. The collector checks the terminal attempt, report hash, operator-pinned database metadata, and exact package placements against the immutable snapshot. It independently checks current authorization before persistence. It does not re-run OSV to establish completeness or authenticate claims from a compromised scanner. Alias grouping uses documented OSV aliases for the same lockfile, package and resolved version. Different packages, versions and lockfiles stay separate. SAST results keep their existing IDs.
4. The findings API returns safe package coordinates, advisory classification, the read-only database revision and a canonical OSV link built from an allowlisted identifier. The sanitized internal report retains declared affected semver events, vendor-reported fixed boundaries and supplied CVSS vectors. A fixed boundary in an advisory is not a verified upgrade recommendation. The normalizer preserves a vendor severity when present and leaves severity unknown otherwise. It does not infer exploitability, calculate an unsupplied CVSS score or generate a remediation.

## Verification scope

Manual verification used the actual Vio lockfile, the SHA-256-verified macOS ARM64 CLI and the official npm database published on 31 December 2026. The CLI processed 759 unique package coordinates, exited 1 and returned 18 advisory groups accepted by the parser. The pinned Linux ARM64 image returned the same results in a read-only container with no network, 1 CPU and a 768 MiB memory limit. A missing offline database returned exit 127. The manually downloaded archive had SHA-256 `205f1b8897bb85f7842bc4c7cee594f814dc83f6a30188a1865b999432b66aac`. These checks cover local offline matching and parsing. The protected composition remains unmounted. A connected Kind SCA Job, worker identity transport, GridFS result round trip and scheduling measurements remain runtime acceptance work.
