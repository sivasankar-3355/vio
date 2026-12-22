# Workload Identity Issuer

The issuer is the enforcement point for OPA's `credential_issuance` category. It authenticates with [Kubernetes projected ServiceAccount tokens and TokenReview](../../docs/workload-identity-bootstrap.md). The Tool Gateway independently authorizes operation and A2A requests. OPA owns the workload permissions and common rules that issuance and operation decisions reuse. See [Architecture v1.0](../../ARCHITECTURE.md#centralized-authorization-and-workload-identity).

Module 4.2 registers the existing service in Nx. The Express process binds to IPv4 loopback and serves `GET /health/live`, `GET /health/ready`, and `GET /.well-known/jwks.json`. Ready means the key configuration loaded and shutdown has not begun. Request IDs are generated server-side. Request logging omits URLs, query strings, headers, body values and raw errors. The current routes reject request bodies, and the listener bounds header size and request time. No Kubernetes Service, production verifier or credential-bearing HTTP route is active.

## Local setup

From the workspace root, generate a 3072-bit RSA signing key in a new ignored directory and supply its path explicitly. The generator creates the directory with mode `0700`, writes the PKCS#8 private key with mode `0600`, writes a corresponding SPKI public key, and refuses an existing destination.

```sh
mkdir -p tmp
node apps/workload-identity-issuer/scripts/generate-key.mjs tmp/vio-issuer-keys
JWT_SIGNING_KEY_FILE=tmp/vio-issuer-keys/signing.pem npx nx serve workload-identity-issuer
curl --fail http://127.0.0.1:3001/health/ready
curl --fail http://127.0.0.1:3001/.well-known/jwks.json
npx nx test workload-identity-issuer
```

The server validates environment values at startup. `HOST` is fixed to `127.0.0.1`, `PORT` defaults to 3001, and `JWT_ALGORITHM` accepts only `RS256`. `JWT_TTL_SECONDS` defaults to 60 and accepts integers from 1 through 300. Exactly one private key file is required in all environments. The issuer derives its public key from the private key and accepts up to four additional comma-separated SPKI public key files through `JWT_VERIFICATION_KEY_FILES`. Each RSA key must be at least 2048 bits. Missing, invalid, weak, duplicate or overexposed keys fail startup with a safe diagnostic. Configuration and key contents are omitted from diagnostics. There is no automatic key generation or reload on service startup. [Supported jose releases](https://github.com/panva/jose#supported-versions)

## Operation credential contract

The proposed `POST /internal/v1/tokens` route is unmounted. Its strict JSON schema accepts only `scanId` (lowercase UUID v4), `audience` (`vio-tool-gateway` for worker operation requests), `action` (one registered scan action from shared types), and `assignmentCredential` (the canonical 43-character Base64URL form). This is an authorization request. Bootstrap audiences and Kubernetes API audiences are separate from this operation JWT audience. The current contract is for worker operations. API, A2A and delegated credential semantics require their own approved contracts.

The internal signer accepts a trusted operation context and constructs the claims itself. It verifies that the request and authoritative scope agree on the scan and permitted action. Non-checkout operations require an authoritative snapshot. Checkout uses the canonical repository URL alone. The JWT has a protected header with `alg: RS256`, `typ: vio-operation+jwt` and the key's RFC 7638 SHA-256 thumbprint as `kid`. Claims use the fixed issuer `vio-workload-identity-issuer`, the verified workload for both `sub` and `actor` for direct requests, a single `aud`, server NumericDate `iat` and `exp`, and a random UUID `jti`. The `reg` object carries the authoritative `assignmentId`, `runId`, a singleton `actions` array, and a singleton `targets` array containing `{ repositoryUrl, snapshot? }`. When present, the snapshot contains the already-authoritative `commitSha` and `artifactId`.

The JWT lifetime covers the operation request and ends no later than assignment expiry. The signer rounds the assignment deadline down to whole seconds and denies a token without a positive lifetime. Execution authorization and worker job credentials have separate lifetimes. A stolen bearer token can be replayed until expiry if accepted by a receiver. A unique `jti` supports correlation. The Tool Gateway verifier defaults to five seconds of clock tolerance. Replay prevention and credential theft response require dedicated controls.

## Issuance prerequisites

Over STRICT Ambient, the issuance composition authenticates the caller with the Module 4.1 TokenReview verifier, sends the TokenReview-derived workload ID and submitted assignment credential to the API Gateway verification contract, and strictly validates the returned assignment and current scope. It then constructs OPA input for `credential_issuance` using the verified workload identity, requested audience and action, current scan lifecycle, authoritative repository and snapshot scope, assignment evidence, and relevant operation constraints. The input contains an assignment ID, ACTIVE status and expiration, and omits the credential, hash, signing keys and bootstrap tokens.

Before signing, the issuer must validate the OPA decision and bind an explicit allow to that exact workload, scan, audience, action and target context. A negative, unavailable, malformed, stale or mismatched decision must deny issuance. The receiving operation boundary still checks credentials, current scope, authority and OPA independently. The signer requires an explicit allow bound to the exact prepared policy input. The decision is bound in process to the exact context evaluated by OPA. Module 4.6.4 adds the fixed-path OPA decision client and verifies that Kind mesh policy protects its route. The client fails closed on unavailable or invalid decisions. Module 4.6.5 adds the private API verification client and deterministic issuance composition. Token release requires an acknowledged security audit event. Tests use synthetic assignments, ephemeral signing keys and a local audit sink. The runtime has no authenticated audit adapter or mounted token issuance route. A bootstrap allowlist identifies which workloads may authenticate to the issuer. It grants no operation permissions. Offline tests use synthetic trusted grants and ephemeral keys to exercise signing and verification. The HTTP application has no access to the signer or authenticator.

## JWKS and rotation

The JWKS response contains only `kty`, `kid`, `alg`, `use`, `n` and `e` for the active and verification-only keys. Verifiers must use a fixed trusted JWKS URL over authenticated transport and require the approved algorithm, type, issuer, audience and exact operation claims. Disregard JWT header key URLs and header-supplied keys. This module publishes the JWKS on loopback with `Cache-Control: no-store`. Authenticated network publication remains pending. The Tool Gateway has a bounded JWKS cache foundation covered by controlled tests. See the [Tool Gateway verifier](../tool-gateway/README.md#operation-jwt-verification). [JWK thumbprint definition](https://www.rfc-editor.org/rfc/rfc7638)

1. Generate a new key pair and provision the private key within the issuer boundary.
2. Publish the new public key as verification-only while the current key still signs.
3. Allow configured verifiers to discover the new key before switching.
4. Configure the new key as the only active private key. Move the former active public key to the verification-only list.
5. Retain the previous public key through the last credential's expiry, accounting for clock tolerance and caches.
6. Remove the previous public key once its credentials can no longer be accepted.

Rollouts must preserve overlap across replicas. Emergency compromise requires replacing the active key and promptly invalidating the compromised public key in verifiers. Ordinary overlap and bearer expiry are insufficient for immediate revocation. Automatic rotation, certificate provisioning and verifier cache invalidation remain pending.

## Kind key provisioning

The [issuer mount example](../../infrastructure/kubernetes/overlays/kind/examples/issuer-key-mount.yaml) is a disposable Pod outside the overlay. It mounts a Secret from `vio-platform` at `/var/run/vio/signing/signing.pem`. The issuer ServiceAccount runs with automatic token mounting off. The volume is read-only with mode `0440` and `fsGroup: 10001` for the non-root process. The kubelet mounts the Secret, so the service receives no Kubernetes Secret API privileges. Mount the private key only in the issuer container and use whole-volume mounts. Rotation-only public keys can use separately provisioned public files.

The manifest contains no Secret values. For a local mount check, provision the temporary Secret from a dedicated ignored key file and use only the intended `kind-security-lab` context. The Pod checks file access without printing its contents. Remove these disposable resources after the check.

```sh
kubectl --context kind-security-lab -n vio-platform create secret generic vio-issuer-signing-key-check \
  --from-file=signing.pem=tmp/vio-issuer-keys/signing.pem
kubectl --context kind-security-lab create -f infrastructure/kubernetes/overlays/kind/examples/issuer-key-mount.yaml
kubectl --context kind-security-lab -n vio-platform wait --for=jsonpath='{.status.phase}'=Succeeded \
  pod/vio-issuer-key-mount-check --timeout=45s
kubectl --context kind-security-lab -n vio-platform logs pod/vio-issuer-key-mount-check
kubectl --context kind-security-lab -n vio-platform delete pod vio-issuer-key-mount-check
kubectl --context kind-security-lab -n vio-platform delete secret vio-issuer-signing-key-check
```

Kubernetes Secrets need separate etcd encryption-at-rest configuration. Cluster administrators and identities able to create Pods in the namespace may be able to recover mounted credentials. The local mount check verifies file access and mode. It does not verify cluster storage encryption, deployment isolation or application TLS. [Kubernetes Secret security practices](https://kubernetes.io/docs/concepts/security/secrets-good-practices/)

See the [scan assignment guide](../../docs/scan-assignment.md) for the complete issuance sequence and downstream revocation requirements.
