# ADR 005 · UNIX socket peer authentication and daemon lifecycle

Accepted for v3. The earlier [inventory ADR](005-signed-inventory.md) retains its published filename.

## Decision

One daemon serves one unlocked SBL2 profile per runtime directory. It starts sealed. A user supplies a passphrase or quorum once through native masked input. The client checks socket ownership, permissions and the server's kernel credentials before prompting. Before sending credentials it rechecks the socket identity and server liveness. Shutdown only unlinks the original socket inode. The server obtains the UID and PID with Tokio `peer_cred()` on acceptance, before reading any frame. Linux uses SO_PEERCRED and macOS provides peer credentials and a peer PID through local socket APIs. Only the effective UID of the daemon is accepted. Audit metadata records the connecting PID. No caller-supplied identity is trusted.

The runtime directory is mode 0700 and the socket is 0600. An exclusive lock protects stale socket replacement. A 32-bit big-endian byte length precedes one CBOR request and one reply. Requests are limited to 32 KiB, replies to 160 KiB. Sixteen concurrent clients can wait for input, with a two-minute deadline for collecting shares. A single actor orders session changes and journal writes. A local HTTP endpoint would also expose a browser-accessible port and require separate request authentication.

## Lifecycle and boundaries

The daemon disables core dumps and requests Linux non-dumpable mode or macOS PT_DENY_ATTACH before accepting clients. The root key lives in page-locked, zeroizing storage. Successful secret access or renewal resets the idle deadline. Status and listing leave it alone. A directory lock prevents concurrent profile edits while unsealed. Each request reloads the encrypted vault, checks the key slot and authenticates the payload. Run and issuance audit entries commit before delivery.

Explicit seal, idle timeout and shutdown remove the session. If leases exist, the daemon prepares cleanup clients and drops the root before waiting on the databases. The next unlock reconciles outstanding records. SIGTERM exits the daemon. SIGKILL skips cleanup. Restart always begins sealed. An in-flight operation can delay processing a signal or timer. Idle sealing uses a monotonic timer and has no separate system sleep hook.

The UID is the trust boundary. A process with the same UID can request secrets or impersonate the service. A connected descriptor can also be passed on, and peer credentials still identify the original connector. Isolate mutually untrusted workloads under different accounts. The CLI PID holds a run lease and waits for the direct child. The server captures a process handle before reading the request and polls for exit independently of TTL. Linux requires [pidfd_open](https://man7.org/linux/man-pages/man2/pidfd_open.2.html) and macOS uses kqueue NOTE_EXIT. A failed watch rejects the connection. A holder cannot renew after its original process exits, even if the PID is later reused. There is still a short interval between kernel peer identification and watcher registration. On restart, distrust all prior holders.
