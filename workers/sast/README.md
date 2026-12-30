# SAST worker

Module 10 provides an isolated Semgrep adapter and scoped worker authorization contracts. The fixture uses Semgrep CE 1.189.0 at OCI index digest `sha256:2408c330d17e5454690bb878ecbe48161ca20dca131c763128f0dc4b01e27d40`. It builds a disposable image containing the local rules and adapter. [Official image registry](https://hub.docker.com/r/semgrep/semgrep) · [Semgrep CE exit status, output and configuration](https://docs.semgrep.dev/customize-semgrep-ce)

## Scan behavior

The adapter verifies the input archive length and SHA-256 digest before running the scanner. It stages only bounded regular Python, JavaScript and TypeScript source files from the archive parser in private scratch space. Repository rules and ignore files stay outside that workspace. Semgrep gets fixed arguments, no registry URL, no Git ignore processing, no inline suppression, no telemetry or version checks, and one job. The runner limits per-file bytes, scanner output, finding count, time and memory. Timeout or excessive output terminates the process group. The Kind fixture uses a non-root identity, read-only root filesystem, bounded scratch and deny-all Pod networking.

The rules cover explicit Python shell interpretation, selected string-formatted SQL calls, and dynamic browser `innerHTML` assignment. The report preserves the tool version, local ruleset revision, exact worker and snapshot IDs, timestamps, coverage, rule IDs and validated line ranges. Severity and CWE values come from the fixed rule catalogue. It excludes raw matches, source lines, arbitrary messages and tool diagnostics. Missing source, skipped files, parse errors and tool failures remain visible as limited or failed coverage. This narrow ruleset does not establish comprehensive SAST coverage.

## Execution authorization and result intake

The worker asks for separate one-action RS256 credentials for snapshot read and result submission. Both expire no later than the current execution deadline and are scoped to Finding Processing, the assigned Job and Pod, the execution attempt and the verified snapshot. Dispatcher scope reads require an eligible Issuer or Finding Processing identity confirmed through the Gateway's existing TokenReview role and an independent OPA decision. The Issuer checks Pod-bound bootstrap identity and current authority before signing after audit acknowledgement. Finding Processing independently verifies the credential, current binding and policy, then requires an audit acknowledgement before snapshot or result access.

Finding Processing validates the bounded result body, persists the canonical sanitized report to the existing GridFS bucket, then publishes only its artifact ID through the intended results queue. A retry of the same result reuses the same immutable report and queue ID. A conflicting payload for the same attempt is denied. The results queue has no live consumer in this module. An acknowledged report is evidence of intake, while the final normalized result and scanner coverage belong to Module 11.

## Verification

```sh
bash workers/sast/verify-kind.sh
# Run separately on an idle kind-security-lab with the existing OPA waypoint ready.
bash infrastructure/istio/workload-acceptance/verify-receivers.sh sast
# Run separately with the existing local test MongoDB available.
bash workers/sast/verify-results-queue.sh
npm run verify
```

The Kind test has one synthetic SAST Job and no scanner network access. Its archive is mounted read-only by the operator for that run. The lab separately verifies the exact Pod-bound ServiceAccount token through the Issuer's existing TokenReview RBAC and checks wrong-audience denial. The protected HTTP path is exercised on loopback with real signing, OPA, restricted MongoDB/GridFS and an isolated Redis producer. Scope, Kubernetes authentication responses and audit acknowledgement are supplied by fixture boundaries in the loopback test. The [connected Kind fixture](../../infrastructure/istio/workload-acceptance/README.md#connected-module-10-fixture) also passed with real Pod-bound TokenReview, mesh-protected Dispatcher and Gateway callbacks, independent OPA decisions and six journaled audit events. The fixture supplied synthetic scan and execution state using Job and Pod UIDs read from Kubernetes. Its worker could reach DNS and the two private listeners. Requests to the Kubernetes API, OPA and Dispatcher failed. The receiver refused a different artifact, wrong action and revoked assignment. A duplicate result reused the same sanitized report and left one reference-only Redis job. A conflicting retry failed.

Cleanup removed the test resources and restored the previous OPA policy mount, arguments and worker namespace labels. Normal service startup leaves the private endpoints unmounted. The fixture uses loopback MongoDB and Redis inside the receiving Pod. Production transport to those stores, ongoing queue consumption, live workloads and report normalization remain separate acceptance work.
