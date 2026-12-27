# 003 — Envelope encryption and rekeying

Accepted for SBL2. Generate a random 32-byte vault root key (VRK) and derive two independent subkeys with [HKDF-SHA256](https://datatracker.ietf.org/doc/html/rfc5869), using the labels `sable/v2/vault` and `sable/v2/audit`. One active slot wraps the VRK. Its 32-byte key encryption key (KEK) comes from Argon2id or from the operating system RNG and a threshold split. A passphrase fallback would bypass the threshold.

## Binary layout

Offsets are zero-based with exclusive ends. Each AEAD uses XChaCha20-Poly1305 with a fresh 24-byte nonce per encryption.

| Bytes | Field |
| --- | --- |
| 0–4 | ASCII SBL2 |
| 4–12 | Random vault ID |
| 12–13 | Mode 0 for passphrase or 1 for threshold |
| 13–41 | Three little-endian u32 Argon2id parameters (65536 KiB, 3 passes, 1 lane) and a 16-byte random salt, or k and n followed by 26 zero bytes |
| 41–65 | Wrapping nonce |
| 65–97 | Wrapped root ciphertext |
| 97–113 | Root authentication tag |
| 113–137 | Payload nonce |
| 137 onward | Encrypted CBOR and trailing 16-byte tag |

The wrapping operation authenticates bytes 0–65 as associated data and the VRK ciphertext through its own tag. Its output cannot be its own associated data. The payload authenticates all 137 header bytes including the complete wrapped key. Reject unknown modes, unsafe parameters and invalid lengths before expensive work.

## Changes of authority

Default rekey verifies the current credentials and audit chain, retains the VRK and vault ID, and replaces the slot with a fresh random KEK and polynomial set. The audit signing key stays stable. The encrypted payload contains the changing audit tip, and its associated data includes the new slot. Consequently each rekey reseals the payload with a fresh nonce. It preserves secret values and versions but does incur a full payload write.

Old shares fail against the new slot. An old header and a matching quorum can still recover the same VRK. Use `rekey --rotate-root` to generate an independent root, a new vault ID, and new payload and audit keys. The previous root and payload key are discarded. Old copies remain usable. Replace exposed service credentials at their issuers and retire old copies using the organization's retention procedure. The local audit chain does not prevent rollback of both files.

Migration authenticates the SBL1 payload and verifies the entire original audit chain before generating a new VRK. It reuses the supplied passphrase with a fresh salt. The new encrypted state carries the old audit key and the exact count of historical entries. Verification uses this key for that prefix only. MIGRATE and later records use the new key while linking to the old tip. No existing line is rewritten. Preserve a matching backup before migration.

Each ROTATE_ROOT entry begins a new audit signing period. The encrypted payload contains a sorted array of prior audit keys and inclusive last line numbers. Verification uses each historical key only through its boundary. The next key authenticates the transition itself. A migrated SBL1 prefix, if present, precedes the array. Boundaries must increase, remain below the current count and correspond to actual transitions. Retained audit keys consume space in the 256 KiB payload. Oversized writes fail before share emission. Earlier builds cannot verify a log after a root rotation.

## Failure boundaries

Share issuance occurs after the encrypted temporary file is synced and before the audit append. Failed output aborts the change. A failure later in the commit can leave a candidate and a partial or advanced log. Preserve both sets of credentials and all files if the command fails. Only a successful exit and verification with the new quorum establish that the rotation completed. The vault rename is atomic, while the two-file update requires recovery after some interruptions.
