# ADR 008 · Ephemeral PKI and signed ABAC policy

Accepted for v4.

## Authority and rotation

The encrypted SBL2 state carries wrapped authority keys. Each wrapping operation uses XChaCha20-Poly1305 with a fresh nonce and the public artifact as associated data. Separate HKDF-SHA256 labels isolate X.509, Ed25519 SSH and optional composite SSH authorities. Root replacement rewraps the CA material and verifies the existing policy before authenticating it under the new root. It preserves public trust anchors. A suspected CA compromise requires independent replacement of trust anchors and a new trusted profile.

An authorized workload receives an X.509 leaf with a single SPIFFE URI, explicit non-CA basic constraints, digital signature usage and client and server authentication EKUs. Only the daemon endpoint additionally receives a DNS SAN. Its /sabled URI is reserved even under wildcard grants. The trust domain is lowercase DNS syntax. Accepted path segments are restricted to ASCII letters, digits, periods, hyphens and underscores. Empty, dot and parent segments, percent escapes, queries and fragments fail validation. A signature authenticates a peer. Applications must still authorize exact peer identities.

Stage a new authority first and distribute the two-root bundle. Promote after all clients have installed it. Existing leaf certificates continue working under the previous public root. Retire only after old leaves expire and clients can validate the new issuer. Each public file publishes by synced temporary file and atomic rename. Publication and the vault commit are separate. Use the bundle command to repair interrupted publication. Restart or recreate Python SSL contexts to remove retired anchors because loading additional roots into an existing context is additive. When renewal observes a removed CA, the SDK stops renewal and refuses new socket and BIO handshakes. Existing connections and contexts that cannot reach the issuer require separate action. See [Python TLS context limitations](https://docs.python.org/3/library/ssl.html#ssl.SSLContext).

SSH uses an Ed25519 leaf, one principal, a random serial, an optional policy-controlled force-command and no optional forwarding grants. The CLI sends only a public key for signing. Rust installs the certificate and matching private fields with a lifetime constraint in the user's agent. The agent socket must be trusted. Ed25519 is the default CA. The optional composite CA uses the pinned ssh-key release candidate with MLDSA44-Ed25519 enabled. It signs an ordinary Ed25519 leaf. Enable it only after checking client, agent and server compatibility. Distribute the new public key alongside the ordinary CA before switching and do not silently downgrade. The compatibility test verifies the composite signature in Rust. The end-to-end OpenSSH expiry test exercises Ed25519.

Short validity reduces the exposure window for new logins. Policy changes stop subsequent authorization. Existing certificates and established connections remain valid until expiry or explicit external action. There is no online certificate revocation service.

## Policy

The selected profile's sable-policy.toml is parsed into a strict typed schema. The pure evaluator uses exact comparisons and a final slash-star subtree matcher. Explicit deny wins, the shortest matching TTL wins and conflicting forced commands deny. The table order determines the reported rule for ties. Secret names use double underscores as namespace separators. Reserved broker entries never enter workload replies.

Apply requires fresh local vault authentication. The broker compares the reviewed input digest, authenticates the canonical typed JSON together with the original bytes' digest using keyed BLAKE3 under the sable-policy-v4 HKDF subkey, and stores the MAC inside authenticated vault state. No secret signing material or replaceable signature sidecar is exported. Verification occurs at unseal and before authorization. A mismatch blocks use and records POLICY_INTEGRITY_FAILURE when the audit chain remains writable. Restore the exact previous bytes before unsealing if an edit was interrupted. An offline daemon starts sealed and cannot check this MAC until a quorum supplies the root.

Verified decisions include actor, action, rule and TTL in the chained audit. Signing events add certificate serials. Rolling back the complete vault, policy and audit state together remains outside the trust model.
