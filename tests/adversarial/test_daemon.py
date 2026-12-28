"""Isolated daemon, always using disposable profiles and short socket paths."""

import asyncio
import json
import os
import signal
import socket
import stat
import subprocess
import sys
import tempfile
import time
from pathlib import Path

import pytest

BIN = Path(__file__).resolve().parents[2] / "target/release/sabled"
CLI = Path(sys.executable).with_name("sable")
live = pytest.mark.skipif(
    os.getenv("SABLE_LIVE_TESTS") != "1", reason="requires compose services"
)


def cli(*args, data="testing\n", fail=False):
    p = subprocess.run(
        [CLI, *args],
        check=False,
        input=data,
        text=True,
        capture_output=True,
        timeout=20,
    )
    assert bool(p.returncode) == fail, (p.stdout, p.stderr)
    return p.stdout


def until(condition, seconds=3):
    deadline = time.monotonic() + seconds
    while time.monotonic() < deadline:
        if condition():
            return
        time.sleep(0.04)
    pytest.fail("deadline exceeded")


@pytest.fixture
def daemon(tmp_path, monkeypatch):
    monkeypatch.chdir(tmp_path)
    with tempfile.TemporaryDirectory(dir="/tmp") as runtime:
        monkeypatch.setenv("XDG_RUNTIME_DIR", runtime)
        sock = Path(runtime) / "sable/sabled.sock"
        processes = []

        def start(idle="1m"):
            p = subprocess.Popen([BIN, "start", "--foreground", "--seal-after", idle])
            processes.append(p)
            until(lambda: sock.exists() and cli("status") == "sealed\n")
            return p

        try:
            yield start, sock
        finally:
            for p in processes:
                if p.poll() is None:
                    p.terminate()
                    p.wait(timeout=8)


def test_peer_framing_shamir_idle(daemon):
    start, sock = daemon
    shares = cli("init", "--threshold", "2", "--shares", "3").splitlines()
    pair = "\n".join(shares[:2]) + "\n"
    cli("set", "TOKEN", data=pair + "never-show-this\n")
    start("2s")
    assert stat.S_IMODE(sock.stat().st_mode) == 0o600
    assert stat.S_IMODE(sock.parent.stat().st_mode) == 0o700
    for data in [b"\xff" * 4, b"\0\0\0\1\xff"]:
        with socket.socket(socket.AF_UNIX) as s:
            s.settimeout(2)
            s.connect(str(sock))
            s.sendall(data)
            assert b"never-show-this" not in s.recv(2048)
    cli("run", "--", "true", data=pair, fail=True)
    cli("unseal", data=(shares[0] + "\n") * 2, fail=True)
    cli("unseal", data=pair)
    assert "never-show-this" not in cli("run", "--", "printenv", "TOKEN", data="")
    cli("delete", "TOKEN", data=pair, fail=True)
    cli("-p", "other", "run", "--", "true", fail=True)
    until(lambda: cli("status") == "sealed\n", 4)
    cli("run", "--", "true", fail=True)
    cli("audit", "verify", data=pair)


def test_admin_is_never_injected(daemon):
    start, sock = daemon
    cli("init")
    cli("set", "SABLE_PG_ADMIN_URL", data="testing\nadmin-only\n")
    for _ in range(2):
        cli("run", "--", "sh", "-c", 'test -z "$SABLE_PG_ADMIN_URL"')
        assert "SABLE_PG_ADMIN_URL" in cli("list")
    start()
    cli("unseal")
    cli("run", "--", "sh", "-c", 'test -z "$SABLE_PG_ADMIN_URL"')
    cli("run", "--lease", "pg:bad;role", "--", "true", fail=True)
    cli("seal")
    sock.chmod(0o666)
    cli("run", "--", "true", fail=True)


@pytest.fixture
def db(daemon):
    import psycopg

    start, _ = daemon
    url = f"postgresql://postgres:test-postgres-only@127.0.0.1:{int(os.environ['PG_TEST_PORT'])}/app_db?sslmode=disable"
    with psycopg.connect(url, autocommit=True) as c:
        if not c.execute(
            "SELECT 1 FROM pg_roles WHERE rolname='sable_app_owner'"
        ).fetchone():
            c.execute("CREATE ROLE sable_app_owner NOLOGIN")
        c.execute("GRANT CREATE ON SCHEMA public TO sable_app_owner")
        cli("init")
        for key, value in {
            "PG_ADMIN_URL": url,
            "PG_ROLE_app_rw": "sable_app_owner",
            "REDIS_ADMIN_URL": f"redis://default:test-redis-only@127.0.0.1:{int(os.environ['REDIS_TEST_PORT'])}/0",
            "REDIS_ROLE_app_ro": "app",
        }.items():
            cli("set", "SABLE_" + key, data=f"testing\n{value}\n")
        p = start()
        cli("unseal")
        yield c, p


def exists(c, name):
    return (
        c.execute("SELECT 1 FROM pg_roles WHERE rolname=%s", (name,)).fetchone()
        is not None
    )


def events():
    return [
        json.loads(line)["payload"]
        for line in Path(".sable.audit.jsonl").read_text().splitlines()
    ]


@live
def test_active_session_and_owned_objects(db):
    import psycopg
    from sable.leases import postgres_dsn

    c, _ = db
    c.execute("DROP TABLE IF EXISTS temp_test, temp_fallback")

    async def check():
        async with postgres_dsn("app_rw", ttl=6) as dsn:
            with psycopg.connect(dsn, autocommit=True) as conn:
                name = conn.info.user
                conn.execute("CREATE TABLE temp_test (id int)")
                conn.execute("RESET ROLE")
                conn.execute("CREATE TABLE temp_fallback (id int)")
                lease = cli("leases", "ls").splitlines()[1].split()[0]
                assert name == "sbl_tmp_" + lease
                cli("leases", "revoke", lease)
                with pytest.raises(psycopg.OperationalError):
                    conn.execute("SELECT 1")
                assert not exists(c, name)
                assert (
                    c.execute(
                        "SELECT tableowner FROM pg_tables WHERE tablename IN ('temp_test','temp_fallback')"
                    ).fetchall()
                    == [("sable_app_owner",)] * 2
                )

    asyncio.run(check())
    cli("audit", "verify")


@live
def test_renewal(db):
    import psycopg
    from sable.leases import postgres_dsn

    async def check():
        async with postgres_dsn("app_rw", ttl=4) as dsn:
            await asyncio.sleep(5)
            with psycopg.connect(dsn) as conn:
                assert conn.execute("SELECT 1").fetchone() == (1,)
        assert "LEASE_RENEW" in [e["action"] for e in events()]

    asyncio.run(check())


@live
@pytest.mark.parametrize(
    "scenario", ["child", "holder", "restart", "ttl", "seal", "term"]
)
def test_reaper(daemon, db, scenario):
    start, _ = daemon
    c, server = db
    ttl = "3s" if scenario in ("restart", "ttl") else "30s"
    code = """import os,time,pathlib,urllib.parse
url=os.environ['DATABASE_URL']
assert 'SABLE_PG_ADMIN_URL' not in os.environ
print(url,urllib.parse.urlsplit(url).password,flush=True)
pathlib.Path('pid').write_text(str(os.getpid()))
time.sleep(20)"""
    p = subprocess.Popen(
        [
            CLI,
            "run",
            "--lease",
            "pg:app_rw",
            "--ttl",
            ttl,
            "--",
            sys.executable,
            "-c",
            code,
        ],
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
    )
    try:
        until(lambda: Path("pid").exists() or p.poll() is not None)
        assert p.poll() is None, p.communicate()
        child = int(Path("pid").read_text())
        event = events()[-1]["daemon"]
        assert event["peer_pid"] == p.pid
        name = "sbl_tmp_" + event["lease_id"]
        journal = Path(".sable.leases")
        assert exists(c, name) and name.encode() not in journal.read_bytes()
        if scenario == "restart":
            server.kill()
            server.wait()
            time.sleep(3.1)
            start()
            saved = journal.read_bytes()
            journal.write_bytes(saved[:-1] + bytes([saved[-1] ^ 1]))
            cli("unseal", fail=True)
            journal.unlink()
            cli("unseal", fail=True)
            assert cli("status") == "sealed\n"
            journal.touch(mode=0o600)
            journal.write_bytes(saved)
            cli("unseal")
        elif scenario in ("seal", "term"):
            if scenario == "term":
                server.terminate()
                server.wait(timeout=6)
                start()
            else:
                cli("seal")
            assert cli("status") == "sealed\n"
            assert not exists(c, name)
            assert journal.exists()
            cli("delete", "SABLE_PG_ADMIN_URL", fail=True)
            cli("unseal")
        elif scenario == "holder":
            p.kill()
            p.wait()
        elif scenario == "child":
            os.kill(child, signal.SIGKILL)
        until(
            lambda: not exists(c, name) and not journal.exists(),
            5 if scenario == "ttl" else 2,
        )
        assert events()[-1]["action"] == "LEASE_REVOKE"
    finally:
        if Path("pid").exists() and scenario != "child":
            try:
                os.kill(int(Path("pid").read_text()), signal.SIGKILL)
            except ProcessLookupError:
                pass
        out, err = p.communicate(timeout=5)
        assert b"postgresql://" not in out + err
        if scenario == "child":
            assert b"LEASE_PASSWORD" in out


@live
def test_redis_acl_ttl(db):
    code = """import os,redis,time
c=redis.Redis.from_url(os.environ['REDIS_URL'],socket_timeout=1)
assert c.ping()
c.get('app:test')
for fn in [lambda:c.get('other:test'),lambda:c.set('app:test','value')]:
    try:fn()
    except redis.exceptions.NoPermissionError:pass
    else:raise AssertionError()
time.sleep(3.5)
try:c.ping()
except redis.exceptions.ConnectionError:pass
else:raise AssertionError()"""
    cli(
        "run",
        "--lease",
        "redis:app_ro",
        "--ttl",
        "3s",
        "--",
        sys.executable,
        "-c",
        code,
    )
    assert events()[-1]["action"] == "LEASE_REVOKE"


def test_shutdown_preserves_replaced_endpoint(daemon):
    start, sock = daemon
    server = start()
    sock.unlink()
    sock.write_text("replacement")
    cli("status", fail=True)
    server.terminate()
    server.wait(timeout=5)
    assert sock.read_text() == "replacement"


def test_reject_active_session_rollback(daemon):
    start, _ = daemon
    cli("init")
    start()
    cli("unseal")
    vault = Path(".sable.vault")
    audit = Path(".sable.audit.jsonl")
    before = (vault.read_bytes(), audit.read_bytes())
    cli("run", "--", "true")
    vault.write_bytes(before[0])
    audit.write_bytes(before[1])
    cli("run", "--", "touch", "ran", fail=True)
    assert not Path("ran").exists()


@live
def test_failed_revoke_is_retried_without_renewal(db):
    """An independent database dependency blocks DROP ROLE after NOLOGIN."""
    import psycopg
    from psycopg import sql
    from sable import _core

    c, _ = db
    root = Path.cwd()
    lease, _ = _core.daemon(root, "dsn", "pg:app_rw", 60)
    name = "sbl_tmp_" + lease
    with psycopg.connect(
        c.info.dsn, dbname="postgres", password="test-postgres-only", autocommit=True
    ) as other:
        other.execute("CREATE TABLE IF NOT EXISTS public.sable_block_drop (x int)")
        other.execute(
            sql.SQL("GRANT SELECT ON public.sable_block_drop TO {}").format(
                sql.Identifier(name)
            )
        )
        try:
            cli("leases", "revoke", lease, fail=True)
            assert c.execute(
                "SELECT rolcanlogin FROM pg_roles WHERE rolname=%s", (name,)
            ).fetchone() == (False,)
            assert Path(".sable.leases").exists()
            with pytest.raises(RuntimeError):
                _core.daemon(root, "renew", lease, 60)
        finally:
            other.execute("DROP TABLE public.sable_block_drop")
        until(lambda: not exists(c, name) and not Path(".sable.leases").exists())
        assert events()[-1]["action"] == "LEASE_REVOKE"
        cli("audit", "verify")


@live
def test_journal_change_blocks_access_but_allows_cleanup(db):
    from sable import _core

    c, _ = db
    root = Path.cwd()
    lease, _ = _core.daemon(root, "dsn", "pg:app_rw", 60)
    journal = Path(".sable.leases")
    journal.write_bytes(b"damaged journal")
    try:
        cli("run", "--", "true", fail=True)
        for op, arg in [("renew", lease), ("dsn", "pg:app_rw")]:
            with pytest.raises(RuntimeError):
                _core.daemon(root, op, arg, 60)
        assert journal.read_bytes() == b"damaged journal"
    finally:
        cli("leases", "revoke", lease)
    assert not exists(c, "sbl_tmp_" + lease)
    assert not journal.exists()


@live
def test_authenticated_cleanup_with_broken_audit(daemon, db):
    from sable import _core

    start, _ = daemon
    c, server = db
    lease, _ = _core.daemon(Path.cwd(), "dsn", "pg:app_rw", 60)
    server.kill()
    server.wait()
    audit = Path(".sable.audit.jsonl")
    good = audit.read_bytes()
    audit.write_bytes(good[:-1])
    start()
    cli("unseal", fail=True)
    assert cli("status") == "sealed\n"
    assert not exists(c, "sbl_tmp_" + lease)
    assert Path(".sable.leases").exists()
    assert audit.read_bytes() == good[:-1]
    audit.write_bytes(good)
    cli("unseal")
    assert not Path(".sable.leases").exists()
    cli("audit", "verify")


@live
def test_renewal_belongs_to_original_process(db):
    from sable import _core

    root = Path.cwd()
    lease, _ = _core.daemon(root, "dsn", "pg:app_rw", 60)
    try:
        denied = subprocess.run(
            [
                sys.executable,
                "-c",
                "import sys,pathlib; from sable import _core; _core.daemon(pathlib.Path.cwd(),'renew',sys.argv[1],60)",
                lease,
            ],
            capture_output=True,
            check=False,
            timeout=5,
        )
        assert denied.returncode and b"daemon rejected" in denied.stderr
        assert _core.daemon(root, "renew", lease, 60)[0] == "renewed"
    finally:
        cli("leases", "revoke", lease)


@live
def test_seal_revokes_when_vault_unavailable(db):
    from sable import _core

    c, _ = db
    lease, _ = _core.daemon(Path.cwd(), "dsn", "pg:app_rw", 60)
    vault = Path(".sable.vault")
    saved = vault.rename("offline")
    try:
        cli("run", "--", "true", fail=True)
        cli("seal")
        assert not exists(c, "sbl_tmp_" + lease)
        assert Path(".sable.leases").exists()
    finally:
        saved.rename(vault)
    cli("unseal")
    assert not Path(".sable.leases").exists()
    cli("audit", "verify")
