# 001 — Spawn children in Rust

Accepted. Passing a decrypted mapping to Python subprocess would create immutable interpreter-managed copies. PyO3 accepts only profile paths, key names and public arguments. Rust reads hidden input, borrows values from locked CBOR, and supplies them directly to Command. Once spawn returns, the parent drops the command and wipes the locked vault before waiting.

The cost is a Unix-specific launcher. Command may allocate unwiped copies. The Aho-Corasick automaton remains sensitive until both pipes close. The child receives the entire profile, so isolate unrelated credentials in separate profiles.
