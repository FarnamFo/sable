# 002 — Authenticate the vault header

Accepted. Independent writes use random 192-bit XChaCha20 nonces, avoiding a persistent counter and its rollback handling. The serialized header is associated data so its salt, nonce, version and KDF parameters are authenticated with the ciphertext.

The loader rejects unsupported parameters before allocating Argon2 memory. Changes to supported fields such as salt or nonce fail tag verification. A future KDF change needs an explicit reader and migration. Authenticating a file alone cannot establish freshness.
