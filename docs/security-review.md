# Pre-commit security review

This source review covered the Unix Rust core, PyO3 interface, profile selection, command-line handling, installed dependencies and failure behavior. Tests use synthetic data in fresh directories. No production credentials or existing user vaults are needed. This is a developer review on macOS, without independent assurance or power-loss testing.

## Sable 4.0 workload security review

The review assumes a trusted local administrator, authenticated public bundle distribution and trusted CI issuer configuration. Integration tests use a disposable signing service and synthetic job claims. Live GitHub and GitLab tenant settings remain outside the test environment.

| Boundary | Findings and changes |
| --- | --- |
| Federation | Loopback HTTP previously lacked key-source authentication. The signed policy now requires a SHA-256 response pin there. The cache binds entries to that pin. The verifier rejects unsupported critical headers and mismatched key types. GitLab source and job projects must agree. |
| Sessions | An allow rule completely covered by a deny no longer qualifies for exchange. Requested lifetime caps apply alongside JWT expiry and the five-minute ceiling. Each operation still requires an independent rule decision. The runner strips inherited session and GitHub request credentials. |
| TLS | The SDK checks the daemon DNS and reserved URI before sending a token. The broker rejects mixed bearer and certificate identities. Client leaves require digital signature usage and client authentication. A renewal observing root removal blocks new SDK handshakes. |
| Authorities | Signing validates the public artifact against its unwrapped key. X.509 issuance checks CA validity, signing usage and the leaf expiry bound. SSH agent installation checks the requested principal, certificate type, lifetime and CA algorithm. |
| Policy | Bounded reads reject unsafe links and permissions. The broker checks file identity after reading, rechecks authentication following JWKS retrieval and lease creation, and drops cached identities on integrity failure. Typed simulations reject identity aliases. Audit selection uses the tightest matching rule before limiting TTL to the request. |

Regression coverage includes a policy edit during a real loopback JWKS fetch, restoration after an integrity failure, wrong response pins, conflicting project claims, mixed credentials, and mismatched wrapped authorities. See [ADR 007](adr/007-workload-identity-and-secret-zero.md) and [ADR 008](adr/008-ephemeral-pki-and-signed-abac-policy.md) for migration and trust assumptions.

A policy MAC authenticates bytes under the vault root. It cannot detect coordinated rollback of all authenticated state. A filesystem check cannot prevent every concurrent change. Applications must recreate contexts on trust withdrawal and close established connections as appropriate. Transient library buffers may contain key material. The checks do not establish hardware isolation or guaranteed erasure.

## Sable 3.0 daemon and lease review

This review covers the local daemon, CLI bridge and lease lifecycle. It assumes a trusted host, UID, runtime directory, application and provider configuration. It does not establish executable identity within a UID. Use separate OS accounts to isolate workloads.

| Area | Hardening and regression coverage |
| --- | --- |
| Peer identity | Authenticate both sides before RPC input. Recheck the endpoint before sending credentials. Track the original process through a kernel handle. The Linux container test opens the filesystem gate and checks rejection before the first byte. Rust tests check exit detection before wait. |
| Lease holder | Check the original process on renewal. Reject requests from a second process and stop renewal before revocation starts. Tests exercise both direct child death and CLI death. |
| PostgreSQL cleanup | Verify session termination and retry failed cleanup. A second database dependency forces a real DROP ROLE failure. The test verifies NOLOGIN, refusal to renew, eventual cleanup and audit verification. |
| Local consistency | Pin the unlocked directory and vault, check journal changes before delivery, and recheck audit and vault metadata at commit. Tests cover paired rollback while unlocked, journal changes, socket replacement and a missing vault at seal. |
| Recovery | Retry authenticated cleanup even if audit verification blocks unseal. Preserve the journal for a later authenticated commit. Test altered and missing journal files, broken audit, process termination, and crashes with live credentials. |

The live tests use PostgreSQL 16 and Redis 7 over disposable loopback connections. They do not validate remote TLS deployments or simulate physical power loss. An unavailable provider, lost journal, complete rollback between sessions or ambiguous remote commit can require manual database reconciliation. Inspect service-side users after an outage. See [daemon lifecycle](adr/005-unix-socket-peer-auth-and-daemon-lifecycle.md) and [lease recovery](adr/006-postgres-dynamic-role-revocation.md).

## Sable 2.1 policy review

| Finding | Change and regression coverage |
| --- | --- |
| An unpinned job could trust a replacement signing identity | Require a pin by default in Python and Rust. Reject incompatible local override flags and test direct calls to the native binding. |
| A valid snapshot could be reused for a different profile | Sign and check the profile, including the root distinction. Test copied pairs under identical policy pins and edits to the signed profile. |
| Old snapshots and relaxed policies could be selected by an untrusted job input | Support independent policy and inventory SHA-256 expectations. Test both verification modes using a previous valid pair and a changed policy. Enforcement depends on trusted release metadata. |
| Invalid merged rules could be left unnoticed in a different profile | Validate the default and every declared profile. Reject ambiguous names, duplicate lists, unknown settings, invalid cardinality and share-shaped policy names. |
| Readers accepted alternate JSON representations and unsafe file inputs | Require canonical signed inventory bytes. Test positional arrays, unknown and duplicate fields, hard links, symlinks, FIFOs, writable files and policy changes during checks. |
| Signed data was staged before the associated vault commit | Only write the signed bytes after the vault commit. Check staged and destination file identity and test interrupted publication. |

Read [the signed inventory decision](adr/005-signed-inventory.md) for remaining trust assumptions. This is a developer review with synthetic fixtures, not independent assurance.

## SBL2 review

The v2 pass covers share parsing, Shamir functional correctness, rekeying, migration, audit verification and process handoff. All fixtures are disposable. The v1 fixture was created by the original broker with the test passphrase `legacy`. The checks below supplement the original review.

| Finding | Change and verification |
| --- | --- |
| Retained root after ordinary rekey | For revocation, `rekey --rotate-root` replaces the root, slot, identifier and signing key. The default remains a rewrap with an explicit warning. Tests cover rotation after migration, consecutive changes, concurrent issuers, old share rejection and tampering in each signing period. |
| Unused shares could reach a child or become a stored value | Non-terminal child stdin receives EOF. The broker rejects entire share strings in secret input, key names and command arguments. This cannot prevent exposure in shell history, process listings or embedded strings. A test passes more than the required quorum and verifies the child reads no input. |
| Echo between prompts and competing readers | Rust serializes broker sessions within each process and masks the full input exchange. PTY tests verify terminal restoration on success and failure. Uncatchable termination can still leave a terminal in need of manual reset. |
| Share and field validation | Validate all public indices before interpolation. Test independent polynomial values, public field vectors, maximum group size, generated subsets, invalid row sizes and checksum-valid malformed share metadata. The arithmetic uses fixed source-level operations. This review does not certify machine-code timing. |
| Ambiguous migration input | Check the authenticated SBL1 payload against its original deterministic encoding, validate record bounds and reject preexisting audit history descriptors. Validate historical key lengths and signing boundaries. Tests cover corrupted logs, truncated vaults, blocked writes, wrong credentials and preserved original history. |
| Stale file during a long prompt | Check file identity, size and timestamps before and after credential collection and before appending. Test replacement of either input while awaiting a quorum, an existing temporary candidate, a closed pipe and regular-file output. These checks reduce accidental races within the trusted-directory model. |

## Original broker findings and fixes

| Area | Change | Evidence |
| --- | --- | --- |
| Dependency advisories | Upgraded PyO3 from 0.25.1 to 0.29.3 for [RUSTSEC-2026-0176](https://rustsec.org/advisories/RUSTSEC-2026-0176.html) and [RUSTSEC-2026-0177](https://rustsec.org/advisories/RUSTSEC-2026-0177.html). Replaced [unmaintained serde_cbor](https://rustsec.org/advisories/RUSTSEC-2021-0127.html) with cbor4ii while retaining borrowed byte slices. The advisories concern dependency versions. Reachability in Sable was not established. | Cargo Audit, pip-audit and a manual old-writer to new-reader round trip with a disposable profile. |
| Storage isolation | Reject unsafe file modes, owners, hard links, symlinks and special files. Use nonblocking no-follow opens, inspect descriptors and reuse the verified log handle for append. Check profile directories before creation. | Private-file, FIFO, symlink, profile and concurrent writer tests. |
| Resource limits and integrity | Bound config and audit reads, require complete canonical lines, compare decoded BLAKE3 tags using Hash equality and enforce the size limit on writes. | Malformed, truncated, oversized and reordered log tests check that failed verification prevents launch. |
| Interrupted commits | Sync the candidate and parent directory before audit append. Preserve the encrypted candidate if commit fails. | Injected commit failure checks that the old vault survives, the nonce changes and the candidate authenticates. |
| Secret lifetime and output | Wipe Argon2 scratch blocks, preallocate encoded forms, lock both output buffers before spawn, expand encoding coverage and suppress extra set arguments in usage errors. | Overlapping matches at every split, noisy child, encoded stdout/stderr, malformed input and rejected argument tests. |

## Residual risks

- Only launch trusted executables with trusted profiles. All keys are injected. Environment names such as PATH can change program selection. The child can see its inherited environment, open inheritable descriptors and an interactive terminal. Process arguments may be visible even if a usage error hides them.
- Redaction checks exact byte sequences on separate streams. Arbitrary transformations, fragmentation across streams and a malicious child can defeat it. Long patterns can delay interactive prompts. The matcher and process launcher retain native copies outside the locked buffers.
- Use a trusted directory tree on a local filesystem. Mode checks do not assess ACLs or defend against a same-user process replacing directories during an operation. Advisory locks require cooperation.
- Each file update can be durable while the pair is inconsistent. Preserve evidence and restore a verified pair after a failed commit. A matching rollback of both files requires an external checkpoint to detect.
- The broker sets both core-dump limits to zero for the entire hosting process. Use a dedicated CLI process. The extension shares stdin and process settings with any embedding application.

## Repeat the checks

Build the extension in a clean virtual environment as described in the README. Run `cargo fmt --check`, `cargo test --locked --release`, `pytest -q` and `cargo audit`. Check installed public Python dependencies with pip-audit. Advisory data changes over time. Repeat on each target platform and whenever the lockfile or Python environment changes.
