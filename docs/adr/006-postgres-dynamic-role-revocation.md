# ADR 006 · Dynamic database role revocation

Accepted for v3.

## Decision

The broker allocates a random 128-bit ID and a username before invoking the provider. This lets the provider trait take an already journaled record for mint, renew and revoke. A new random 256-bit password belongs to one lease. It can authenticate multiple sessions during that lease. Templates are explicit vault entries. There is no caller-provided SQL or ACL syntax.

For PostgreSQL, connect to the target application database and bind the username, SCRAM verifier, timestamp and parent to server-side format calls. Quote identifiers and literals separately. Create the restricted login and set its default role in one transaction. Membership and the default role make the stable parent own new objects. A client can reset its role, so cleanup also handles direct ownership.

Password expiration leaves established sessions alive. Commit NOLOGIN separately, terminate matching backends and wait for termination, then reassign objects, drop residual grants and remove the temporary role in the target database. The broker checks [termination results](https://www.postgresql.org/docs/16/functions-admin.html#FUNCTIONS-ADMIN-SIGNAL) and verifies that no sessions remain before cleanup. A failed final step leaves logins disabled and the lease pending. Revocation invalidates renewal before contacting the database. Restrict these logins to the application database through server policy. Role names are cluster-wide and cleanup cannot transfer objects in other databases. Require SCRAM authentication and synchronized clocks.

Redis uses a hashed ACL password, a scoped key prefix and explicit read commands. ACL DELUSER also disconnects sessions. Redis ACLs have no server-side lease clock. A daemon outage can leave a Redis user active until recovery. Configure ACL persistence consistently so restart cannot resurrect deleted users.

## Durability

HKDF-SHA256 with info `sable-leases-v3` separates the journal key from vault, inventory and audit keys. XChaCha20-Poly1305 authenticates the encrypted records with the vault slot as associated data and a fresh nonce per write. The broker syncs a private temporary file, renames it and syncs the directory before contacting a provider. It stores identifiers, role template, database, PID and millisecond timestamps. Neither passwords nor admin URLs enter the journal.

A failed or ambiguous mint is immediately eligible for cleanup. Normal revocation removes a record only after provider cleanup and an authenticated audit append. Cleanup is idempotent so retrying a pending record after a crash is safe. Seal discards the root key before network cleanup and defers audit completion to the next unlock. Recovery sweeps all records before serving requests, including prior holders whose PIDs still exist. A corrupt journal or missing audited lease blocks unlock. Preserve the matching journal, vault and audit files together. If recovery fails, disable the affected logins at the database and investigate before restoring a matching backup.

An unlocked session keeps the original encrypted vault bytes for revocation only. This lets cleanup use the authenticated provider configuration even if the live vault disappears. File changes outside the daemon block ordinary access. If the journal authenticates but the audit chain fails verification, the daemon attempts provider cleanup and stays sealed. It leaves the journal for reconciliation after the operator restores the matching audit log.

The filesystem and database do not share a transaction. A delayed remote commit, a network partition, journal loss before a mint was audited, or rollback of the entire profile can require operator intervention. Inspect orphaned `sbl_tmp_` accounts after outages. The daemon starts provider cleanup concurrently for each batch of due leases. Audit and journal updates remain serialized. Timeouts, provider delays and high load can still delay expiry.
