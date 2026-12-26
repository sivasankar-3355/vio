# Repository Checkout Worker

Module 7 verifies checkout and snapshot transport with an operator-created Git origin and a disposable MongoDB database. The checkout harness is test-only. Vio has no active checkout Job, artifact HTTP endpoint, or GitHub egress.

## Verified fixture flow

1. The API's existing parser accepts only HTTPS GitHub owner/repository URLs. The checkout harness revalidates the canonical URL and maps it to the corresponding local bare origin under the trusted fixture root. No remote URL, ref, or executable is chosen by a request or a model.
2. Git opens the fixture's default branch with a shallow bare clone. It uses separate subprocess arguments, a controlled environment, bounded output and a shared deadline. A fresh template directory and disabled hooks and helpers keep Git independent of the host configuration. No worktree, repository hooks, submodule checkout, filter, package installation or script runs. The worker reads regular tracked blobs directly from the pinned commit. Git history and submodule contents are omitted. Git LFS pointers can be present and their external objects are never fetched.
3. The archive uses a deliberately narrow regular-file USTAR subset inside gzip. It has canonical headers, fixed metadata, repository-relative ASCII paths limited to 100 bytes, and no links, special files, PAX metadata, case aliases, or overlapping file and directory paths. The fixture caps are 16 MiB stored, 32 MiB of file data after decompression, 2 MiB per file, 2,000 files and 30 seconds per binary pipeline. A complete Git download still needs an independent byte and scratch-space limit before runtime. Extraction writes private, non-executable files into a fresh directory and removes it on any failure. The caller owns the directory after success.
4. Finding Processing receives compressed bytes and a small manifest with a full commit SHA, expected SHA-256 digest and stored byte count. It compares the verified worker identity with independently loaded execution facts, including scan, attempt, ServiceAccount, Job UID and Pod UID. Only the active checkout worker can upload. The existing artifact primary key reserves one snapshot per execution. An identical available upload retry returns the existing reference. A conflicting or in-flight upload cannot overwrite it. A failed attempt keeps a metadata tombstone, so there is no automatic retry of a failed upload for the same execution.
5. Finding Processing hashes the bytes while streaming to the existing `artifacts` bucket. It reads them back and checks the archive format, bounds, and integrity before setting the artifact to `AVAILABLE`. The Gateway receives a metadata-only binding candidate from a trusted lookup and atomically binds `{ commitSha, artifactId }` while the scan is `INITIALIZING`, its assigned authority is active, and its canonical repository matches the approved checkout. Identical retries preserve the timestamp. A competing snapshot loses.
6. Reads require a current authorized scanner execution whose verified binding names the exact scan, commit, and artifact. Finding Processing checks availability and expiry, then streams and verifies the digest. Consumers must independently verify the complete stream before using extracted files. GridFS identifiers and credentials stay inside Finding Processing.

```text
Trusted Git fixture → pinned commit + tar.gz + SHA-256
  → Finding Processing → GridFS → validate stored archive
  → Gateway atomically binds { commitSha, artifactId }
  → active scanner binding matches scan + artifact + commit
  → stream snapshot → verify digest → extract in private scratch
```

The digest checks archive bytes. Commit provenance depends on trusted checkout and the verification of its execution. Repository source can contain committed secrets and remains restricted.

## Verification

```sh
npm run test:findings
npm run test:findings:integration -- infrastructure/docker/mongodb/snapshot.integration.ts
```

The MongoDB suite provisions its own database, validators, bucket indexes, and separate restricted identities for Finding Processing and the Gateway. Failed or interrupted fixture uploads remove their GridFS files and chunks before metadata becomes `DELETED`. The fixture uses a 30-minute artifact access cutoff independent of execution expiry. Crash recovery, lost database acknowledgements, and retention cleanup require reconciliation before live traffic. See the [runtime security acceptance plan](../../docs/runtime-security-release-plan.md) for activation gates. [MongoDB Node.js GridFS guide](https://www.mongodb.com/docs/drivers/node/current/crud/gridfs/) · [Git clone documentation](https://git-scm.com/docs/git-clone).
