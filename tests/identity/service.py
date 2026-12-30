"""Disposable issuer and mutual TLS peers. No key leaves process RAM or tmpfs."""

import json
import secrets
import socket
import ssl
import sys
import time
from http.server import BaseHTTPRequestHandler, HTTPServer
from pathlib import Path


def issuer():
    import jwt
    from cryptography.hazmat.primitives.asymmetric import ec, rsa

    keys = {
        "RS256": rsa.generate_private_key(public_exponent=65537, key_size=2048),
        "ES256": ec.generate_private_key(ec.SECP256R1()),
    }

    class Handler(BaseHTTPRequestHandler):
        def do_GET(self):
            if self.path == "/jwks":
                result = json.dumps(
                    {
                        "keys": [
                            dict(
                                json.loads(
                                    jwt.algorithms.get_default_algorithms()[alg].to_jwk(
                                        k.public_key()
                                    )
                                ),
                                kid=alg,
                                alg=alg,
                                use="sig",
                            )
                            for alg, k in keys.items()
                        ]
                    }
                )
            else:
                alg = self.path[1:]
                now = int(time.time())
                claims = {
                    "iss": "https://test.invalid",
                    "aud": "sable",
                    "sub": "test",
                    "jti": secrets.token_hex(12),
                    "iat": now,
                    "nbf": now,
                    "exp": now + 240,
                    "repository": "org/payments",
                    "ref": "refs/heads/main",
                    "environment": "production",
                    "run_id": "42",
                    "run_attempt": "1",
                    "check_run_id": "99",
                }
                if alg == "issuer":
                    claims["iss"] = "https://other.invalid"
                if alg == "missing":
                    del claims["jti"]
                if alg == "type":
                    claims["run_id"] = 42
                if alg.startswith("gitlab"):
                    claims.update(
                        project_path="org/payments",
                        pipeline_id="42",
                        job_id="99",
                        ref_path=claims["ref"],
                    )
                    if alg != "gitlab-old":
                        claims["job_project_path"] = (
                            "other/project" if alg == "gitlab-cross" else "org/payments"
                        )
                extra = {"crit": ["unsupported"]} if alg == "critical" else {}
                if alg == "branch":
                    claims["ref"] = "refs/heads/feature"
                if alg == "aud":
                    claims["aud"] = "other"
                if alg == "job":
                    claims["check_run_id"] = "100"
                if alg == "expired":
                    claims["exp"] = now - 1
                if alg == "future":
                    claims["nbf"] = now + 60
                if alg == "none":
                    result = jwt.encode(claims, None, algorithm="none")
                else:
                    alg = "ES256" if alg == "ES256" else "RS256"
                    result = jwt.encode(
                        claims, keys[alg], algorithm=alg, headers={"kid": alg, **extra}
                    )
            self.send_response(200)
            self.send_header("Cache-Control", "max-age=60")
            self.end_headers()
            self.wfile.write(result.encode())

    HTTPServer(("0.0.0.0", 8000), Handler).serve_forever()


def context(server):
    ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER if server else ssl.PROTOCOL_TLS_CLIENT)
    if not server:
        ctx.check_hostname = False
    ctx.verify_mode = ssl.CERT_REQUIRED
    ctx.load_verify_locations("/identity/ca.pem")
    ctx.load_cert_chain("/identity/leaf.pem")
    return ctx


def verify(peer, name):
    if peer.getpeercert()["subjectAltName"] != (
        ("URI", "spiffe://prod.internal/payments/" + name),
    ):
        raise ValueError("unexpected peer")


def main(mode):
    if mode == "issuer":
        issuer()
    elif mode == "server":
        while not Path("/identity/leaf.pem").exists():
            time.sleep(0.05)
        with socket.create_server(("0.0.0.0", 8443)) as listener:
            while True:
                conn, _ = listener.accept()
                with conn, context(True).wrap_socket(conn, server_side=True) as peer:
                    verify(peer, "worker")
                    if peer.recv(4) == b"ping":
                        peer.sendall(b"pong")
    else:
        with (
            socket.create_connection(("api", 8443), timeout=4) as s,
            context(False).wrap_socket(s) as peer,
        ):
            verify(peer, "api")
            peer.sendall(b"ping")
            if peer.recv(4) != b"pong":
                raise RuntimeError("mTLS failed")


if __name__ == "__main__":
    main(sys.argv[1])
