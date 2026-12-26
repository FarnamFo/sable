# Pre-commit security review

This source review covered the Unix Rust core, PyO3 interface, profile selection, command-line handling, installed dependencies and failure behavior. Tests use synthetic data in fresh directories. No production credentials or existing user vaults are needed. This is a developer review on macOS, without independent assurance or power-loss testing.

## Findings and fixes

| Area | Change | Evidence |
| --- | --- | --- |
| Dependency advisories | Upgraded PyO3 from 0.25.1 to 0.29.3 for [RUSTSEC-2026-0176](https://rustsec.org/advisories/RUSTSEC-2026-0176.html) and [RUSTSEC-2026-0177](https://rustsec.org/advisories/RUSTSEC-2026-0177.html). Replaced [unmaintained serde_cbor](https://rustsec.org/advisories/RUSTSEC-2021-0127.html) with cbor4ii while retaining borrowed byte slices. The advisories concern dependency versions. Reachability in Sable was not established. | Cargo Audit, pip-audit and a manual old-writer to new-reader round trip with a disposable profile. |
| Storage isolation | Reject unsafe file modes, owners, hard links, symlinks and special files. Use nonblocking no-follow opens, inspect descriptors and reuse the verified log handle for append. Check profile directories before creation. | Private-file, FIFO, symlink, profile and concurrent writer tests. |
| Resource limits and integrity | Bound config and audit reads, require complete canonical lines, compare decoded BLAKE3 tags using Hash equality and enforce the size limit on writes. | Malformed, truncated, oversized and reordered log tests check that failed verification prevents launch. |
| Interrupted commits | Sync the candidate and parent directory before audit append. Preserve the encrypted candidate if commit fails. | Injected commit failure checks that the old vault survives, the nonce changes and the candidate authenticates. |
| Secret lifetime and output | Wipe Argon2 scratch blocks, preallocate encoded forms, lock both output buffers before spawn, expand encoding coverage and suppress extra set arguments in usage errors. | Overlapping matches at every split, noisy child, encoded stdout/stderr, malformed input and rejected argument tests. |

## Residual risks

- Only launch trusted executables with trusted profiles. All keys are injected. Environment names such as PATH can change program selection. Inherited environment, file descriptors and stdin are visible to the child. Process arguments may be visible even if a usage error hides them.
- Redaction checks exact byte sequences on separate streams. Arbitrary transformations, fragmentation across streams and a malicious child can defeat it. Long patterns can delay interactive prompts. The matcher and process launcher retain native copies outside the locked buffers.
- Use a trusted directory tree on a local filesystem. Mode checks do not assess ACLs or defend against a same-user process replacing directories during an operation. Advisory locks require cooperation.
- Each file update can be durable while the pair is inconsistent. Preserve evidence and restore a verified pair after a failed commit. A matching rollback of both files requires an external checkpoint to detect.
- The broker sets both core-dump limits to zero for the entire hosting process. Use a dedicated CLI process. The extension shares stdin and process settings with any embedding application.

## Repeat the checks

Build the extension in a clean virtual environment as described in the README. Run `cargo fmt --check`, `cargo test --locked --release`, `pytest -q` and `cargo audit`. Check installed public Python dependencies with pip-audit. Advisory data changes over time. Repeat on each target platform and whenever the lockfile or Python environment changes.
