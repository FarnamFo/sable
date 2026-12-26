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

Use a strong, unique passphrase. The first prompt sets it without confirmation. There is no recovery mechanism. Each subsequent operation reads it again. For pipes, provide the passphrase on the first line and, for set, the value on the second. Input goes directly to Rust through file descriptor 0. Avoid command-line secrets, shell history and plaintext input files. The child inherits remaining stdin. Each input is 1–4096 bytes without NUL or LF. Each vault holds up to 128 keys and 96 KiB of values.

The default vault lives in the current directory. Use `sable -p dev init` and `sable -p dev set TOKEN` for an independent vault under `.sable/dev/`. Set `default_profile = "dev"` in an optional `sable.toml` to select it automatically. An explicit profile wins. Use private, trusted directories and back up the vault and log together while idle. The working directory, profile directories and config must be owned by the effective user and deny group and other writes. Sable rejects linked profiles and requires single-link, owner-only regular files for the vault, lock and audit log (normally mode 0600). Config files and individual audit records are limited to 64 KiB. Review changes to the config before running a command, since the default profile determines which credentials the child receives.

## Threat model

| Risk | Control and remaining exposure |
| --- | --- |
| Accidental .env commits and backups | Sable writes encrypted vault data and plaintext audit metadata. Keep values out of key names, executable paths and arguments. The child can write its own files. |
| Swap and crash dumps | Rust locks input, master and derived key buffers, CBOR plaintext pages and output pipe buffers with mlock and wipes them before unlocking. Lock failure aborts the operation. RLIMIT_CORE is set to zero for the broker and inherited by the child. The 64 MiB Argon2 workspace is wiped on drop but remains pageable. Library scratch space, environment copies, the matcher, OS buffers and child memory can still contain plaintext. |
| Logs and tracebacks | Separate filters replace exact raw, standard and URL-safe Base64 (padded or unpadded), and common URL component, path and form encodings on stdout and stderr, including across reads. Filtering can delay up to the longest pattern minus one byte per stream. Other encodings, split streams, direct terminal writes, files and network traffic bypass it. |
| Metadata and audit edits | The authenticated header protects format and KDF choices. Each audit entry links to its predecessor. The encrypted vault anchors the count and tip. Rolling both files back together, or forging records with the passphrase, is outside this model. |
| Compromised execution | Trust the host, Python runtime, installed packages, environment, vault directory and child. Root, debuggers, malicious children and hostile same-user processes are out of scope. |

The broker never converts decrypted values into Python objects. A Python **child** can read them into its own heap. PyO3 shares an address space with the broker interpreter. This design cannot guarantee zero plaintext on physical disk across swap, OS diagnostics or child behavior.

## Storage and audit

The 58-byte SBL1 header uses little-endian version 1 (u16), Argon2id memory in KiB, iterations and lanes (three u32 values fixed at 65536, 3 and 1), a 16-byte random salt and a 24-byte nonce. HKDF-SHA256 separates vault and audit keys. XChaCha20-Poly1305 authenticates the full header and encrypts CBOR followed by a 16-byte tag.

Each INIT, SET, DELETE or RUN appends one JSON line to `.sable.audit.jsonl`. RUN records an attempted launch before spawning, with the executable only. Entries expose UTC Unix seconds, numeric UID, key names and action. The field `entry_hmac` contains a keyed BLAKE3 MAC over the previous digest's hex text and compact JSON payload, rather than the HMAC construction. Genesis uses an empty predecessor. Verification reports the first inconsistent line. Listing and verification are read-only.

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
