# 005 — Verify required names with a signed inventory

Accepted for v2.1. CI needs a list of names it can authenticate without receiving credentials. The v2 audit chain requires secret verification keys, and reading the payload would expose values. The broker now publishes a separate signed snapshot whenever it writes the vault. Existing SBL2 files remain readable. No vault format change or standing CI decryption credential is needed.

## Creation

Under the profile lock, Rust derives a separate 32-byte Ed25519 seed from the root with HKDF-SHA256 and the label `sable/v2/inventory/ed25519`. The seed buffer is locked and wiped. Ordinary rewraps keep the public key. A new root generates a new signing identity.

Version 2 signs five manifest fields in order. They are the version, profile (empty string for the root vault), lowercase hex public key, lowercase BLAKE3 digest of the complete SBL2 file and sorted unique environment names. The Ed25519 signature covers the ASCII domain `sable/v2.1/key-inventory/v2`, a zero byte and the compact serde_json serialization of the manifest. The outer object contains the manifest and a lowercase hex signature. Require the exact generated JSON with one final LF. This rejects alternate encodings such as positional arrays, unknown or duplicate fields, and silently modified formatting. The earlier preview inventory did not bind its profile. Regenerate it with `sable inventory`. No vault migration is necessary.

Sable stages an empty private temporary file. It holds the signed data in memory until the vault commit succeeds and checks for concurrent changes before publishing. The synced inventory replaces its predecessor via rename. If publication fails after the vault commit, the command reports this explicitly. Confirm which vault and credentials are active before retrying. Normal vault-backed checks reject an outdated snapshot. The authenticated `sable inventory` command validates the audit chain, rebuilds the inventory and prints its public key. It leaves the vault and audit log unchanged and never signs names supplied by CI.

## Verification boundary

The check path opens no unseal session, reads no credentials, and calls no vault decryption function. It validates file permissions, bounds input size, checks key syntax and order, checks the configured public key, and uses [Ed25519 strict verification](https://docs.rs/ed25519-dalek/3.0.0/ed25519_dalek/struct.VerifyingKey.html#method.verify_strict). The default mode hashes the ciphertext file and checks its digest against the signed manifest. Only missing required names go to the policy CLI.

A pinned signing key is required by default. The explicit `--allow-unpinned` option only permits local, vault-backed text checks and never overrides a configured pin. Profiles are bound to the conventional `.sable/NAME` layout. This separates root and named snapshots even if the same pin is configured. Use independent roots across environments. A holder of a root can issue signatures under that identity. Ordinary rekey keeps the signing identity. Use root rotation and update the trusted pin to revoke it.

Protect the CLI, workflow, profile selection and expected digests outside the untrusted workspace. The optional `--policy-sha256` checks the exact TOML bytes consumed by the parser. The optional `--inventory-sha256` checks the exact inventory bytes consumed by the verifier. A release-specific expected digest prevents substitution of a different valid snapshot. Never accept expected digests from the same untrusted artifact. Keep a protected digest for each authorized deployment. Without that binding, an older signed artifact, or an older matching vault and artifact, can be replayed. A trusted key authenticates the signer, not the recency of a snapshot.

The inventory discloses key names and profile. Restrict artifact access. Inventory-only checks skip the vault comparison. Neither mode verifies audit history, value types, nonempty content, expiry, access rights or service availability. File identity checks reduce accidental races. Same-user hostile processes and untrusted parent directories remain outside the supported model.
