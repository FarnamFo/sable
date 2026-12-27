# sable

A Unix secret broker for running a trusted command without creating a plaintext environment file. Rust handles input, encryption, child setup and output filtering. Python handles the CLI and profile selection.

![Sable storing a token, redacting printenv output and verifying the audit log](docs/demo.gif)

## Try it locally

Use a recent stable Rust toolchain, Python 3.11+ and uv. Tested on Apple Silicon macOS. This is an experimental implementation without an independent security review. Use disposable secrets while evaluating it.

```sh
uv venv --python 3.12
source .venv/bin/activate
uv pip install maturin pytest
maturin develop --release
sable init
sable set TOKEN
sable list
sable run -- printenv TOKEN
sable audit verify
sable delete TOKEN
```

Use a strong, unique passphrase. The first prompt sets it without confirmation. There is no recovery mechanism. Each subsequent operation reads it again. For pipes, provide the passphrase on the first line and, for set, the value on the second. Input goes directly to Rust through file descriptor 0. Avoid command-line secrets, shell history and plaintext input files. When credentials arrive through a pipe or file, the child receives EOF on stdin. For interactive use Sable clears queued terminal input before launch. Each input is 1–4096 bytes without NUL or LF. Each vault holds up to 128 keys and 96 KiB of values.

The default vault lives in the current directory. Use `sable -p dev init` and `sable -p dev set TOKEN` for an independent vault under `.sable/dev/`. Set `default_profile = "dev"` in an optional `sable.toml` to select it automatically. An explicit profile wins. Use private, trusted directories and back up the vault and log together while idle. The working directory, profile directories and config must be owned by the effective user and deny group and other writes. Sable rejects linked profiles and requires single-link, owner-only regular files for the vault, lock and audit log (normally mode 0600). Config files and individual audit records are limited to 64 KiB. Review changes to the config before running a command, since the default profile determines which credentials the child receives.

## Check required keys in CI

`sable check` checks **key presence** without prompting, unsealing the vault, decrypting values or writing files. Start with [sable.example.toml](sable.example.toml) and the [editor schema](docs/sable.schema.json). Commit your policy as `sable.toml`. Use names only.

```toml
[policy]
required = ["DATABASE_URL"]

[profiles.prod]
required = ["STRIPE_KEY"]
# public_key = "paste the 64 lowercase hex digits here"
```

The selected profile inherits global names. This example requires both keys in prod. A profile pin overrides the global pin. Once named rules exist, selecting an undeclared named profile fails. The root vault uses only the global rule. Explicit `-p` takes precedence over `default_profile`. Each list must contain unique names. Every declared profile must have 1–128 names after merging. A check requires a public key by default. The editor schema covers syntax, and the CLI enforces the merged policy.

1. On a trusted machine, run `sable -p prod inventory` and unlock once. Paste the printed public key into `[profiles.prod]` as `public_key`. Protect policy changes through review. For a root vault, omit `-p prod` and use `[policy]`.
2. Supply the current signed `.sable/prod/.sable.inventory.json` and matching encrypted `.sable/prod/.sable.vault` to the job with owner-only permissions. Keep them out of Git. The inventory reveals key names. CI needs no audit log, passphrase or shares.
3. Run a trusted, installed CLI from a protected workflow. Choose the profile explicitly. Keep the expected SHA-256 digests in protected release metadata, independently of the files under test. The example expects lowercase hex SHA-256 values computed over the exact approved files. Do not compute expected digests from the untrusted checkout or downloaded artifact during verification.

```sh
sable -p prod check --json \
  --policy-sha256 "${SABLE_POLICY_SHA256:?}" \
  --inventory-sha256 "${SABLE_INVENTORY_SHA256:?}"
```

Add `--inventory-only` if the job receives only the inventory. That mode requires a pin and skips the vault comparison. Both SHA-256 options are optional, but **the signing key alone cannot establish freshness**. Without the protected inventory digest an old signed snapshot can pass, including a complete old pair in vault mode. Without an independently trusted policy, someone able to edit the TOML can weaken requirements or change the pin. Keep the digests current when publishing a new release.

For local drift checks only, `sable check --allow-unpinned` permits a missing pin with a matching vault. It cannot override an existing pin or combine with JSON, inventory-only mode, digest checks or `--require-pin`. The latter remains accepted for compatibility.

| Exit | Meaning |
| --- | --- |
| 0 | Every required name is present |
| 1 | At least one required name is missing |
| 2 | Invalid configuration, missing artifact, unsafe file, wrong pin, invalid signature or mismatched vault |

New writes refresh the signed inventory automatically, including run events. The current inventory format is version 2. It signs the profile name and requires the exact generated JSON bytes. Refresh earlier preview inventories with `sable inventory` in the correct profile. Do not reformat the artifact or change its line endings. Existing SBL2 vaults can use `sable inventory` to bootstrap or repair it. A normal rekey keeps the pin. After `--rotate-root`, verify and update the public key through the trusted setup step. See [the inventory design](docs/adr/005-signed-inventory.md) for recovery and trust limits.

## Team vaults

Use a private terminal without recording or scrollback retention. The first command prints **all three bearer shares once**. Give each recipient a separate share through a secure channel. Anyone with two can open this profile.

```sh
sable -p staging init --threshold 2 --shares 3
sable -p staging set TOKEN
sable -p staging run -- printenv TOKEN
sable -p staging rekey --threshold 3 --shares 5 --rotate-root
sable -p staging audit verify
```

Each operation prompts for the current threshold of distinct shares, one per line. For set, supply the secret value next. For run, supply exactly the requested quorum. Do not paste ahead of prompts. Rust checks each share's checksum, vault prefix, policy and index before reconstruction. There is no recovery if fewer than k shares survive.

Rekey accepts a passphrase vault or the current quorum and issues a fresh set. Both numbers are required and must satisfy 2 ≤ threshold ≤ shares ≤ 255. Keep the previous credentials until the command succeeds and a new quorum verifies the log. Direct output to regular files or null devices is rejected. A pipe can still record shares. Avoid shell tracing, CI logs and untrusted consumers.

**Use `--rotate-root` when removing access.** Ordinary `rekey` replaces the wrapping key and shares only. An old header and its quorum or passphrase can still recover the retained root. Adding `--rotate-root` creates a fresh root, vault ID, payload key and audit key. It preserves the prior log and the secret values. Replace any exposed credentials at their issuers as well. Neither operation invalidates copies of previous vaults or prevents rollback of both files.

The operator issuing shares sees the entire set. Indices identify submitted shares, not individual people. Confirm receipt separately and verify the new quorum before retiring the previous one. Use a trusted terminal or a pipe with a trusted recipient. A successful pipe write does not establish delivery to a teammate.

## Upgrading SBL1

Back up the matching vault and audit log together while idle. Run `sable migrate` in the original directory with the existing passphrase, then `sable audit verify`. For named profiles, include `-p NAME` before each command. Migration is explicit and preserves the original log prefix. You can then use `sable rekey --threshold 2 --shares 3 --rotate-root` to replace passphrase access with threshold access.

## Threat model

| Risk | Control and remaining exposure |
| --- | --- |
| Accidental .env commits and backups | Sable writes encrypted vault data, plaintext audit metadata and a signed inventory of key names. Keep values out of key names, executable paths and arguments. The child can write its own files. |
| Swap and crash dumps | Rust locks input, master and derived key buffers, CBOR plaintext pages and output pipe buffers with mlock and wipes them before unlocking. Lock failure aborts the operation. RLIMIT_CORE is set to zero for the broker and inherited by the child. The 64 MiB Argon2 workspace is wiped on drop but remains pageable. Library scratch space, environment copies, the matcher, OS buffers and child memory can still contain plaintext. |
| Logs and tracebacks | Separate filters replace exact raw, standard and URL-safe Base64 (padded or unpadded), and common URL component, path and form encodings on stdout and stderr, including across reads. Filtering can delay up to the longest pattern minus one byte per stream. Other encodings, split streams, direct terminal writes, files and network traffic bypass it. |
| Metadata and audit edits | The authenticated header protects format and KDF choices. Each audit entry links to its predecessor. The encrypted vault anchors the count and tip. Rolling both files back together, or forging records with the passphrase, is outside this model. |
| Compromised execution | Trust the host, Python runtime, installed packages, environment, vault directory and child. Root, debuggers, malicious children and hostile same-user processes are out of scope. |

The broker never converts decrypted values into Python objects. A Python **child** can read them into its own heap. PyO3 shares an address space with the broker interpreter. This design cannot guarantee zero plaintext on physical disk across swap, OS diagnostics or child behavior.

## Storage and audit

SBL2 uses a random root key, one authenticated key slot and separate HKDF-SHA256 vault and audit keys. The encrypted CBOR payload authenticates the full header. See [the envelope and migration design](docs/adr/003-envelope-encryption-and-rekeying.md) and [threshold arithmetic and share handling](docs/adr/004-constant-time-gf256-shamir.md).

Each INIT, INIT_SHAMIR, MIGRATE, REKEY, ROTATE_ROOT, SET, DELETE or RUN appends one JSON line to `.sable.audit.jsonl`. RUN records an attempted launch before spawning, with the executable only. Entries expose UTC Unix seconds, numeric UID, key names, action, applicable threshold policy and submitted share indices. REKEY and ROTATE_ROOT record the new policy and the indices used to open the previous slot. The field `entry_hmac` contains a keyed BLAKE3 MAC over the previous digest's hex text and compact JSON payload, rather than the HMAC construction. Genesis uses an empty predecessor. Verification reports the first inconsistent line. Listing and verification are read-only.

A profile lock serializes writers. Sable syncs `.sable.vault.tmp`, appends and syncs the audit line, then renames the temporary file over `.sable.vault` and syncs the directory. The rename is atomic. The two files do not form one atomic transaction. After interruption, preserve all files, including any temporary vault. Once audit commit begins, an error leaves the synced encrypted candidate in place for recovery. Never promote it without checking the matching audit chain in an isolated copy. A stale temporary file blocks writes and a chain mismatch blocks access. Restore a known-good matching pair in a clean directory and verify it before use.

## Security review

See [review scope, protections and remaining risks](docs/security-review.md). Keep all real credentials outside test fixtures.

## Development

```sh
cargo test --release
maturin develop --release
pytest -q
# Optional, with VHS installed and the environment active
vhs docs/demo.tape
```

See [the process boundary](docs/adr/001-rust-process-spawning.md) and [vault encryption](docs/adr/002-xchacha20-and-aad.md).
