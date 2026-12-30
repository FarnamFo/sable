"""Workload API. Only the selected credential enters the calling Python process."""

import json
import os
import socket
import ssl
import struct
import threading
import weakref
from contextlib import contextmanager

from . import _core
from .config import resolve


def remote(work, *, token=None, context=None):
    import cbor2

    host, port = os.environ["SABLE_ADDR"].rsplit(":", 1)
    name = os.environ["SABLE_SERVER_NAME"]
    if context is None:
        if token is None:
            token = os.environ.get("SABLE_SESSION", "")
        context = ssl.create_default_context(cafile=os.environ["SABLE_CA"])
        context.minimum_version = ssl.TLSVersion.TLSv1_3
    if not context.check_hostname or context.verify_mode != ssl.CERT_REQUIRED:
        raise ValueError("verified TLS and server hostname required")
    msg = cbor2.dumps(
        {
            "work": work,
            "token": token or "",
        }
    )
    with (
        socket.create_connection((host.strip("[]"), int(port)), timeout=10) as sock,
        context.wrap_socket(sock, server_hostname=name) as conn,
        conn.makefile("rb") as f,
    ):
        sans = conn.getpeercert().get("subjectAltName", ())
        if (
            conn.version() != "TLSv1.3"
            or len(sans) != 2
            or set(sans) != {("DNS", name), ("URI", f"spiffe://{name}/sabled")}
        ):
            raise ssl.SSLError("unexpected daemon identity")
        conn.sendall(struct.pack(">I", len(msg)) + msg)
        header = f.read(4)
        if len(header) != 4:
            raise RuntimeError("no authenticated response")
        n = int.from_bytes(header, "big")
        if not 0 < n <= 160 * 1024:
            raise RuntimeError("invalid response size")
        result = cbor2.loads(f.read(n))
    if result["status"] == "denied":
        raise RuntimeError("access denied")
    return result


def request(root, action, ttl, *, use_network=None, **options):
    data = {"action": action, "ttl": ttl, **options}
    if use_network is None:
        use_network = bool(os.getenv("SABLE_ADDR"))
    if use_network:
        result = remote(data)
        return result["status"], result["password"]
    status, key = _core.identity(root, "work", json.dumps(data), 0)
    return status, bytes(key)


@contextmanager
def memory_file(data):
    if hasattr(os, "memfd_create"):
        fd = os.memfd_create("sable", os.MFD_CLOEXEC)
        with os.fdopen(fd, "w+b") as f:
            os.fchmod(fd, 0o600)
            f.write(data)
            f.flush()
            f.seek(0)
            yield f"/proc/self/fd/{fd}", fd
    else:
        # Darwin duplicates an open pipe via /dev/fd. No disk fallback.
        r, w = os.pipe()
        with os.fdopen(r, "rb"):
            with os.fdopen(w, "wb") as out:
                if len(data) > 4096:
                    raise ValueError("credential too large for pipe transport")
                out.write(data)
            yield f"/dev/fd/{r}", r


class _WorkloadContext(ssl.SSLContext):
    # OpenSSL only adds anchors to an existing store. Stop new handshakes
    # once renewal observes removal, preserving caller TLS configuration.
    _retired = False

    def _check_bundle(self):
        if self._retired:
            raise ssl.SSLError("CA retired, create a new workload context")

    def wrap_socket(self, *args, **kwargs):
        self._check_bundle()
        return super().wrap_socket(*args, **kwargs)

    def wrap_bio(self, *args, **kwargs):
        self._check_bundle()
        return super().wrap_bio(*args, **kwargs)


def ssl_context(
    spiffe_id: str, ttl: int = 1800, *, profile=None, server=False
) -> ssl.SSLContext:
    """Renew in place. Clients verify DNS names; services must authorize peer URIs."""
    root = resolve(profile)
    use_network = bool(os.getenv("SABLE_ADDR"))
    context = _WorkloadContext(
        ssl.PROTOCOL_TLS_SERVER if server else ssl.PROTOCOL_TLS_CLIENT
    )
    context.minimum_version = ssl.TLSVersion.TLSv1_3
    context.verify_mode = ssl.CERT_REQUIRED

    def refresh(ctx):
        status, key = request(
            root, "sign:x509:" + spiffe_id, ttl, use_network=use_network
        )
        data = json.loads(status)
        anchors = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
        anchors.load_verify_locations(cadata=data["bundle"])
        if not set(ctx.get_ca_certs(True)).issubset(anchors.get_ca_certs(True)):
            ctx._retired = True
            raise ssl.SSLError("CA retired")
        with (
            memory_file(data["cert"].encode()) as (cert, _),
            memory_file(key) as (private, _),
        ):
            ctx.load_cert_chain(cert, private)
        ctx.load_verify_locations(cadata=data["bundle"])
        return data["ttl"]

    lifetime = refresh(context)
    stop = threading.Event()
    ref = weakref.ref(context, lambda _: stop.set())

    def rotate():
        delay = lifetime * 0.6
        while not stop.wait(delay):
            ctx = ref()
            if ctx is None:
                return
            try:
                delay = refresh(ctx) * 0.6
            except (RuntimeError, ValueError, OSError, KeyError):
                if ctx._retired:
                    return
                delay = min(10, max(1, lifetime / 6))
            finally:
                del ctx

    threading.Thread(target=rotate, name="sable-svid", daemon=True).start()
    return context
