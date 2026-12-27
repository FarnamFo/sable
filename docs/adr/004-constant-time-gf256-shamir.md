# 004 — Fixed-operation Shamir arithmetic and share handling

Accepted for SBL2. The KEK is 32 independent field elements. Each byte has an independent polynomial with the key byte as its constant term and k−1 uniformly random coefficients from OsRng. Evaluate by Horner's method at public indices 1 through n. Require 2 ≤ k ≤ n ≤ 255. Reject repeated or out-of-range indices before interpolation. Reconstruct at zero and authenticate the wrapped root before using it.

GF(256) uses the polynomial 0x11B. Secret-indexed logarithm tables would introduce secret-dependent memory accesses. Multiplication uses eight shift-and-mask steps with reduction by 0x1B. Inversion uses the fixed exponent chain 1, 2, 3, 6, 7, 14, 28, 56, 63, 126, 127, 254. Loop bounds and interpolation control depend on public parameters. These are source-level properties. There is no independent constant-time certification of optimized binaries, codecs or the surrounding process.

## Share transport

Each [Bech32m](https://bips.dev/350/) string has HRP sblsh and length 76. The 40 decoded bytes contain version 2, the first four bytes of the vault ID, k, n, index and 32 evaluation bytes. The share count fills the spare byte in the draft. Uppercase or lowercase is accepted. The checksum detects transcription errors. The short ID helps catch mix-ups, while authenticated unwrap establishes validity. The audit record identifies submitted indices, which cannot establish who held each share.

Rust reads one line at a time from descriptor 0 with terminal echo disabled across the entire exchange. One process-wide session guard prevents overlapping PyO3 calls from consuming the same credentials. Terminal cleanup discards pending input. Children receive EOF for non-terminal stdin. This also supports controlled pipes. Only public policy numbers and paths cross PyO3. Locked buffers wipe key material, coefficients, share rows and encoded lines on drop. Internal codec scratch space, terminal scrollback and downstream pipes are outside this guarantee. Emit directly through a duplicate of descriptor 1. Reject regular files and null devices, and keep status messages on stderr.

The issuing operator can see all shares. Use a trusted machine and distribute shares separately. This is a local unseal ceremony with transferable bearer shares. Remote approvals, recipient encryption and identity verification require additional mechanisms.
