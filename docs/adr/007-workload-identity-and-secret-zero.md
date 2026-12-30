# ADR 007 · Workload identity and secret zero

Accepted for v4.

## Decision

Keep the local Unix socket as the management plane. Accept remote data requests only when the operator explicitly supplies a listening address. A client still needs a trusted public CA bundle, server name and endpoint. Bootstrap trust comes from the local kernel identity or a signed assertion from a configured CI issuer. The remote caller does not provision a shared vault password. Initial enrollment, operating system isolation, issuer configuration, CA distribution and local unseal still require trusted operators.

The listener accepts TLS 1.3 and one bounded, length-prefixed CBOR operation per connection. The server proves possession of a certificate with a DNS SAN equal to the configured trust domain. Workload leaf certificates have a single URI SAN. Rustls verifies the chain and certificate lifetime before the broker authorizes the URI. Only the signed OIDC configuration enables clients without a TLS certificate. Those clients must exchange an assertion or present a live session. The remote protocol has no method for vault administration, unsealing, signing policy or simulating other identities.

## CI trust

Only the signed issuer and JWKS URL select keys. Redirects and environment proxies are disabled. The issuer must use HTTPS. Only the JWKS URL may use HTTP on literal IPv4 loopback for isolated tests, with a signed `jwks_sha256` pin. The pin contains 64 hexadecimal digits covering the exact response bytes. Obtain it independently from the trusted fixture. For production use HTTPS and plan for key rotation before optionally pinning a response. The cache respects max-age up to ten minutes, subtracts Age and honors no-store and no-cache. An unknown key fails closed until refresh. Only RS256 and ES256 are eligible. Use a distinct audience per deployment. The verifier checks issue time, expiry, issuer, audience, subject, token ID and any not-before time. The JSON types must match. The Cargo constraint starts at jsonwebtoken 10.3.0, the fixed release for [CVE-2026-25537](https://nvd.nist.gov/vuln/detail/CVE-2026-25537).

For GitHub, require repository, environment, ref, run ID, attempt and check run ID. The signed rule binds the first three exactly and may constrain the numeric identifiers. All job identifiers travel with the session and audit record. GitLab requires project_path and job_project_path to agree, plus environment, ref_path, pipeline_id and job_id. This excludes cross-project pipelines and tokens missing the [job project claim introduced in GitLab 18.4](https://docs.gitlab.com/ci/secrets/id_token_authentication/). A retried job gets its own job ID. The verifier requires these claims and does not infer missing fields from a branch name or subject string. Provision separate profiles for different issuers. See [GitHub's OIDC reference](https://docs.github.com/en/actions/reference/security/oidc).

Store a digest of issuer and token ID with expiry inside SBL2 before returning a random 256-bit bearer session. Refuse more than 256 outstanding replay records per profile. The session table contains token hashes and expires entries within five minutes or at JWT expiry, whichever comes first. A shorter requested lifetime further limits the session. Seal, restart, policy replacement and detected policy integrity failures invalidate sessions. Replaying a consumed assertion fails even after restart unless the authenticated storage is rolled back. A bearer credential can be copied during its lifetime. Never expose it to untrusted build steps or logs.

## Operational limits

The network listener is intended for a restricted service network. Put connection and rate limits in front of it. Audit verification and updates and JWKS lookups share a sequential broker. Invalid requests can consume capacity. Rejections before a parseable policy evaluation, including TLS handshake failures, have no authenticated application identity and are not recorded as rule decisions. Remote leases have no local PID and expire by TTL, manual revocation, seal or recovery. Keep the admin endpoint local.
