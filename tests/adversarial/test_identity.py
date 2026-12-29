import json
import os
import socket
import subprocess
import sys
import tempfile
import time
from datetime import UTC
from pathlib import Path

import pytest
from sable.mtls import remote, request, ssl_context

ROOT = Path(__file__).resolve().parents[2]
CLI = Path(sys.executable).with_name("sable")
COMPOSE = [
    "docker",
    "compose",
    "-p",
    os.getenv("SABLE_ID_PROJECT", "sable-id"),
    "-f",
    str(ROOT / "compose.identity.yaml"),
]
live = pytest.mark.skipif(
    os.getenv("SABLE_ID_TESTS") != "1", reason="requires identity containers"
)
ID = "spiffe://prod.internal/payments/worker"
READ = "read:secrets/payments/TOKEN"


def cli(*args, fail=False, data="testing\n"):
    p = subprocess.run(
        [CLI, *args],
        input=data,
        capture_output=True,
        text=True,
        check=False,
        timeout=20,
    )
    assert bool(p.returncode) == fail, p.stderr
    return p.stdout


def dc(*args, data=None):
    return subprocess.run(
        [*COMPOSE, *args], input=data, capture_output=True, check=True, timeout=12
    ).stdout


def addr(service, port):
    return dc("port", service, str(port)).decode().strip()


def events():
    return [
        json.loads(x)["payload"]
        for x in Path(".sable.audit.jsonl").read_text().splitlines()
    ]


@pytest.fixture
def platform(tmp_path, monkeypatch):
    monkeypatch.chdir(tmp_path)
    with tempfile.TemporaryDirectory(dir="/tmp") as d:
        monkeypatch.setenv("XDG_RUNTIME_DIR", d)
        for key in ("SABLE_ADDR", "SABLE_SESSION", "SABLE_SERVER_NAME", "SABLE_CA"):
            monkeypatch.delenv(key, raising=False)
        with socket.socket() as s:
            s.bind(("127.0.0.1", 0))
            address = "127.0.0.1:" + str(s.getsockname()[1])
        servers = []

        def start():
            p = subprocess.Popen(
                [
                    ROOT / "target/release/sabled",
                    "start",
                    "--foreground",
                    "--listen",
                    address,
                ]
            )
            servers.append(p)
            for _ in range(100):
                if Path(d, "sable/sabled.sock").exists():
                    break
                time.sleep(0.03)
            assert cli("status") == "sealed\n"
            cli("unseal")
            return p

        def network():
            monkeypatch.setenv("SABLE_ADDR", address)
            monkeypatch.setenv("SABLE_CA", str(tmp_path / "ca.pem"))
            monkeypatch.setenv("SABLE_SERVER_NAME", "prod.internal")

        try:
            cli("init")
            cli("set", "payments__TOKEN", data="testing\nonly-payments\n")
            cli("set", "PRIVATE", data="testing\nnever-granted\n")
            if os.getenv("SABLE_LIVE_TESTS") == "1":
                port = int(os.environ["REDIS_TEST_PORT"])
                cli(
                    "set",
                    "SABLE_REDIS_ADMIN_URL",
                    data=f"testing\nredis://default:test-redis-only@127.0.0.1:{port}/0\n",
                )
                cli("set", "SABLE_REDIS_ROLE_app_ro", data="testing\napp\n")
            server = start()
            cli(
                "pki",
                "init",
                "--trust-domain",
                "prod.internal",
                "--alg",
                "mldsa44-ed25519",
            )
            policy = Path("sable-policy.toml")
            text = f'''[[rule]]
id="host"
effect="allow"
principal="uid:{os.geteuid()}"
actions=["sign:x509:spiffe://prod.internal/payments/*","{READ}"]
max_ttl="1m"
[[rule]]
id="ssh"
effect="allow"
principal="uid:{os.geteuid()}"
actions=["sign:ssh:deploy"]
force_command="/bin/echo allowed"
max_ttl="1m"
[[rule]]
id="worker"
effect="allow"
principal="{ID}"
actions=["read:secrets/payments/*"]
max_ttl="30s"
[[rule]]
id="remote-lease"
effect="allow"
principal="{ID}"
actions=["lease:redis:app_ro"]
max_ttl="3s"
[[rule]]
id="block"
effect="deny"
principal="{ID}"
actions=["read:secrets/payments/BLOCK"]
max_ttl="1s"
'''
            if os.getenv("SABLE_ID_TESTS") == "1":
                text += f'''[oidc]
issuer="https://test.invalid"
provider="github"
audience="sable"
jwks_uri="http://{addr("issuer", 8000)}/jwks"
[[rule]]
id="ci"
effect="allow"
principal="oidc:github:repo=org/payments:env=production:ref=refs/heads/main"
actions=["{READ}"]
run_id="42"
run_attempt="1"
check_run_id="99"
max_ttl="20s"
'''
            policy.write_text(text)
            cli("policy", "apply", str(policy))
            yield network, server, start
        finally:
            for p in servers:
                if p.poll() is None:
                    p.terminate()
                    p.wait(timeout=6)


def test_policy(platform):
    def evaluate(a):
        return json.loads(cli("policy", "eval", "--principal", ID, "--action", a))

    assert evaluate(READ) == {"allow": True, "ttl": 30, "rule": "worker"}
    assert not evaluate("read:secrets/payments/BLOCK")["allow"]
    assert not evaluate("read:secrets/payments2/TOKEN")["allow"]
    cli("run", "--", "sh", "-c", 'test -n "$payments__TOKEN" && test -z "$PRIVATE"')
    cli("policy", "apply", "sable-policy.toml", data="bad\n", fail=True)
    path = Path("sable-policy.toml")
    saved = path.read_text()
    path.write_text(saved.replace("1m", "9m", 1))
    cli("pki", "issue-svid", ID, fail=True)
    cli("seal")
    cli("unseal", fail=True)
    assert events()[-1]["action"] == "POLICY_INTEGRITY_FAILURE"
    path.write_text(saved)
    cli("unseal")
    cli("audit", "verify")


def test_svid_rotation(platform):
    from cryptography import x509

    network, _, _ = platform
    status, key = request(Path.cwd(), "sign:x509:" + ID, 300)
    result = json.loads(status)
    assert result["ttl"] == 60
    leaf = x509.load_pem_x509_certificate(result["cert"].encode())
    assert leaf.extensions.get_extension_for_class(
        x509.SubjectAlternativeName
    ).value.get_values_for_type(x509.UniformResourceIdentifier) == [ID]
    assert events()[-1]["daemon"]["decision"]["serial"] == leaf.serial_number
    assert all(key not in f.read_bytes() for f in Path.cwd().iterdir() if f.is_file())
    client = ssl_context(ID)
    cli("pki", "rotate", "stage")
    assert Path("ca.pem").read_text().count("BEGIN CERTIFICATE") == 2
    both = ssl_context(ID)
    network()
    assert (
        remote({"action": READ, "ttl": 10}, context=client)["password"]
        == b"only-payments"
    )
    cli("pki", "rotate", "promote")
    assert (
        remote({"action": READ, "ttl": 10}, context=both)["password"]
        == b"only-payments"
    )
    cli("pki", "rotate", "retire")
    with pytest.raises((OSError, RuntimeError)):
        remote({"action": READ, "ttl": 10}, context=both)
    assert Path("ca.pem").read_text().count("BEGIN CERTIFICATE") == 1


@pytest.fixture
def agent(monkeypatch):
    with tempfile.TemporaryDirectory(dir="/tmp") as d:
        path = d + "/agent"
        monkeypatch.setenv("SSH_AUTH_SOCK", path)
        p = subprocess.Popen(["ssh-agent", "-D", "-a", path], stdout=subprocess.DEVNULL)
        try:
            for _ in range(100):
                if Path(path).exists():
                    break
                time.sleep(0.01)
            yield
        finally:
            p.terminate()
            p.wait(timeout=5)


def test_ssh_agent(platform, agent):
    cert = cli("ssh", "sign", "--principal", "deploy")
    assert cert.split()[1] in subprocess.check_output(["ssh-add", "-L"], text=True)
    assert events()[-1]["action"] == "PKI_SIGN_SSH"
    cli("ssh", "sign", "--principal", "root", fail=True)
    assert events()[-1]["action"] == "POLICY_DENY"


@live
def test_oidc_claims_and_restart(platform):
    import urllib.request

    network, server, start = platform
    network()

    def jwt(kind):
        with urllib.request.urlopen(
            f"http://{addr('issuer', 8000)}/{kind}", timeout=4
        ) as response:
            return response.read().decode()

    def exchange(token):
        return remote({"action": "exchange", "ttl": 60}, token=token)[
            "password"
        ].decode()

    for kind in ("none", "aud", "branch", "job", "future", "expired"):
        with pytest.raises(RuntimeError, match="denied"):
            exchange(jwt(kind))
        assert events()[-1]["action"] == "POLICY_DENY"
    for alg in ("RS256", "ES256"):
        signed = jwt(alg)
        token = exchange(signed)
        assert "check=99" in events()[-1]["daemon"]["decision"]["principal"]
        assert (
            remote({"action": READ, "ttl": 5}, token=token)["password"]
            == b"only-payments"
        )
        with pytest.raises(RuntimeError):
            exchange(signed)
        with pytest.raises(RuntimeError):
            remote({"action": "read:secrets/PRIVATE", "ttl": 1}, token=token)
    server.terminate()
    server.wait(timeout=5)
    start()
    with pytest.raises(RuntimeError):
        exchange(signed)
    with pytest.raises(RuntimeError):
        remote({"action": READ, "ttl": 5}, token=token)
    cli("audit", "verify")


@live
def test_real_ssh_expiry(platform, agent):
    from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
    from cryptography.hazmat.primitives.serialization import (
        Encoding,
        NoEncryption,
        PrivateFormat,
        PublicFormat,
    )

    host, port = addr("sshd", 22).split(":")
    dc(
        "exec",
        "-T",
        "sshd",
        "sh",
        "-c",
        "cat >/identity/ssh_ca.pub",
        data=Path("ssh_ca.pub").read_bytes().splitlines()[0] + b"\n",
    )
    host_key = dc("exec", "-T", "sshd", "cat", "/identity/host.pub").decode()
    Path("hosts").write_text(f"[{host}]:{port} {host_key}")
    key = Ed25519PrivateKey.generate()
    public = key.public_key().public_bytes(Encoding.OpenSSH, PublicFormat.OpenSSH)
    # Retain the key through expiry to verify server-side enforcement independently of the agent timer.
    subprocess.run(
        ["ssh-add", "-"],
        input=key.private_bytes(Encoding.PEM, PrivateFormat.OpenSSH, NoEncryption()),
        check=True,
    )
    status, _ = request(Path.cwd(), "sign:ssh:deploy", 5, public=public.decode())
    Path("test-cert.pub").write_text(json.loads(status)["cert"] + "\n")

    def login():
        return subprocess.run(
            [
                "ssh",
                "-F",
                "/dev/null",
                "-oBatchMode=yes",
                "-oStrictHostKeyChecking=yes",
                "-oUserKnownHostsFile=hosts",
                "-oCertificateFile=test-cert.pub",
                "-p",
                port,
                f"deploy@{host}",
                "false",
            ],
            capture_output=True,
            check=False,
            timeout=5,
        )

    time.sleep(1)
    p = login()
    assert p.returncode == 0 and p.stdout.strip() == b"allowed", p.stderr
    time.sleep(6)
    assert b"Permission denied" in login().stderr


@live
def test_service_to_service(platform):
    for service, name in [("api", "api"), ("worker", "worker")]:
        status, key = request(
            Path.cwd(), "sign:x509:spiffe://prod.internal/payments/" + name, 60
        )
        data = json.loads(status)
        for path, payload in [
            ("ca.pem", data["bundle"].encode()),
            ("leaf.pem", data["cert"].encode() + key),
        ]:
            dc(
                "exec",
                "-T",
                service,
                "sh",
                "-c",
                f"umask 077; cat >/identity/tmp && mv /identity/tmp /identity/{path}",
                data=payload,
            )
    dc("exec", "-T", "worker", "python", "/service.py", "client")


def test_rogue_ca_and_bad_ids(platform):
    import ssl
    from datetime import datetime, timedelta

    from cryptography import x509
    from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
    from cryptography.hazmat.primitives.serialization import (
        Encoding,
        NoEncryption,
        PrivateFormat,
    )
    from sable.mtls import memory_file

    for malformed in [
        "../admin",
        "./x",
        "a/",
        "a//b",
        "%2e%2e/admin",
        "a?b",
        "a#b",
        "a\\b",
    ]:
        with pytest.raises(RuntimeError):
            request(
                Path.cwd(), "sign:x509:spiffe://prod.internal/payments/" + malformed, 10
            )
    for bad in [
        "spiffe://PROD.internal/payments/worker",
        "spiffe://staging.internal/payments/worker",
    ]:
        with pytest.raises(RuntimeError):
            request(Path.cwd(), "sign:x509:" + bad, 10)
    network, _, _ = platform
    network()
    key = Ed25519PrivateKey.generate()
    dn = x509.Name([x509.NameAttribute(x509.oid.NameOID.COMMON_NAME, "rogue")])
    now = datetime.now(UTC)
    cert = (
        x509.CertificateBuilder()
        .subject_name(dn)
        .issuer_name(dn)
        .public_key(key.public_key())
        .serial_number(42)
        .not_valid_before(now - timedelta(seconds=5))
        .not_valid_after(now + timedelta(minutes=2))
        .add_extension(
            x509.SubjectAlternativeName([x509.UniformResourceIdentifier(ID)]),
            critical=False,
        )
        .sign(key, None)
    )
    ctx = ssl.create_default_context(cafile="ca.pem")
    with (
        memory_file(cert.public_bytes(Encoding.PEM)) as (c, _),
        memory_file(
            key.private_bytes(Encoding.PEM, PrivateFormat.PKCS8, NoEncryption())
        ) as (k, _),
    ):
        ctx.load_cert_chain(c, k)
    with pytest.raises((OSError, RuntimeError)):
        remote({"action": READ, "ttl": 10}, context=ctx)


def test_root_rotation_keeps_authorities_and_policy(platform):
    before = [Path(p).read_bytes() for p in ("ca.pem", "ssh_ca.pub")]
    cli("seal")
    shares = cli(
        "rekey", "--threshold", "2", "--shares", "3", "--rotate-root"
    ).splitlines()
    pair = "\n".join(shares[:2]) + "\n"
    cli("unseal", data=pair)
    cli("pki", "bundle")
    assert before == [Path(p).read_bytes() for p in ("ca.pem", "ssh_ca.pub")]
    cli("pki", "issue-svid", ID)
    cli("pki", "rotate", "stage", data=pair)
    cli("audit", "verify", data=pair)


@live
def test_exchange_cli_scopes_session(platform, monkeypatch):
    import urllib.request

    network, _, _ = platform
    network()
    with urllib.request.urlopen(
        f"http://{addr('issuer', 8000)}/RS256", timeout=5
    ) as res:
        jwt = res.read().decode()
    monkeypatch.setenv("TEST_JOB_JWT", jwt)
    output = cli(
        "auth",
        "exchange-oidc",
        "--token-env",
        "TEST_JOB_JWT",
        "--",
        sys.executable,
        "-c",
        "import os; from sable.mtls import remote; assert 'TEST_JOB_JWT' not in os.environ; assert remote({'action':'read:secrets/payments/TOKEN','ttl':1})['password']==b'only-payments'",
    )
    assert not output and jwt not in Path(".sable.audit.jsonl").read_text()


@pytest.mark.skipif(
    os.getenv("SABLE_LIVE_TESTS") != "1", reason="requires disposable Redis"
)
def test_remote_lease_is_scoped_and_expires(platform):
    import redis

    network, _, _ = platform
    client = ssl_context(ID)
    network()
    result = remote({"action": "lease:redis:app_ro", "ttl": 90}, context=client)
    assert set(result["env"]) == {"REDIS_URL"}
    conn = redis.Redis.from_url(
        result["env"]["REDIS_URL"]["value"].decode(), socket_timeout=2
    )
    assert conn.ping()
    time.sleep(4)
    with pytest.raises(redis.exceptions.ConnectionError):
        conn.ping()
    assert events()[-1]["action"] == "LEASE_REVOKE"


def test_short_svid_refreshes(platform):
    ctx = ssl_context(ID, ttl=4)
    before = events()[-1]["daemon"]["decision"]["serial"]
    time.sleep(3.4)
    assert ctx.verify_mode
    assert events()[-1]["action"] == "PKI_SIGN_X509"
    assert events()[-1]["daemon"]["decision"]["serial"] != before
