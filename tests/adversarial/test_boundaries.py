import os
import stat
import sys
from concurrent.futures import ThreadPoolExecutor

import pytest

VAULT = ".sable.vault"
LOG = ".sable.audit.jsonl"
LOCK = ".sable.lock"


@pytest.mark.parametrize("name", [VAULT, LOG, LOCK])
def test_only_private_regular_files(cli, tmp_path, name):
    path = tmp_path / name
    assert stat.S_IMODE(path.stat().st_mode) == 0o600
    saved = path.rename(tmp_path / "saved")
    original = saved.read_bytes()
    path.symlink_to(saved)
    cli("delete", "TOKEN", code=1)
    path.unlink()
    os.link(saved, path)
    cli("delete", "TOKEN", code=1)
    path.unlink()
    os.mkfifo(path, 0o600)
    cli("list", code=1)
    path.unlink()
    assert saved.read_bytes() == original
    saved.rename(path)
    path.chmod(0o644)
    cli("list", code=1)
    path.chmod(0o600)
    assert b"TOKEN" in cli("list")


def test_profiles_cannot_escape(cli, tmp_path):
    outside = tmp_path / "other"
    outside.mkdir()
    profiles = tmp_path / ".sable"
    profiles.symlink_to(outside)
    cli("-p", "dev", "init", code=1)
    profiles.unlink()
    profiles.mkdir()
    (profiles / "dev").symlink_to(outside)
    cli("-p", "dev", "init", code=1)
    cli("-p", "../other", "init", code=1)
    assert not list(outside.iterdir())
    config = tmp_path / "sable.toml"
    config.symlink_to(tmp_path / VAULT)
    cli("list", code=1)
    config.unlink()
    config.write_bytes(b"#" * 65537)
    cli("list", code=1)
    tmp_path.chmod(0o777)
    try:
        cli("-p", "fresh", "init", code=1)
    finally:
        tmp_path.chmod(0o700)


def test_bad_log_prevents_launch_and_mutation(cli, tmp_path):
    log = tmp_path / LOG
    vault = tmp_path / VAULT
    before = vault.read_bytes()
    original = log.read_bytes()
    for damage in (original[:-1], original + b"{}\n", b"x" * 65537, b"\xff\n", b""):
        log.write_bytes(damage)
        cli("run", "--", sys.executable, "-c", "open('ran','w').close()", code=1)
        assert not (tmp_path / "ran").exists()
        assert vault.read_bytes() == before
        assert log.read_bytes() == damage


def test_failed_inputs_do_not_change_state(cli, tmp_path):
    def snapshot():
        return [(tmp_path / name).read_bytes() for name in (VAULT, LOG)]

    before = snapshot()
    cli("init", code=1)
    cli("set", "9BAD", data=b"testing\nnew\n", code=1)
    for data in [
        b"wrong\nnew\n",
        b"testing\n",
        b"testing\n\n",
        b"testing\na\0b\n",
        b"testing\n" + b"x" * 4097,
    ]:
        cli("set", "TOKEN", data=data, code=1)
    assert snapshot() == before
    assert not (tmp_path / ".sable.vault.tmp").exists()


def test_concurrent_writers(cli, tmp_path):
    def store(i):
        cli("set", f"KEY_{i}", data=b"testing\nprivate\n")

    with ThreadPoolExecutor(max_workers=3) as pool:
        list(pool.map(store, range(3)))
    assert set(cli("list").splitlines()) == {b"KEY_0", b"KEY_1", b"KEY_2", b"TOKEN"}
    cli("audit", "verify")
    assert len((tmp_path / LOG).read_bytes().splitlines()) == 5


def test_common_encodings_and_streams(cli, tmp_path):
    cli("set", "TOKEN", data=b"testing\n? +/abcd\n")
    output = cli(
        "run",
        "--",
        sys.executable,
        "-c",
        """
import os, base64, urllib.parse, sys
value=os.environ['TOKEN']
for stream in [sys.stdout,sys.stderr]:
    for item in [urllib.parse.quote(value),urllib.parse.quote_plus(value),
                 urllib.parse.quote(value,safe='').replace('%2F','%2f').replace('%3F','%3f').replace('%2B','%2b'),
                 base64.urlsafe_b64encode(value.encode()).decode().rstrip('=')]:
        print(item,file=stream)
""",
        "public-but-not-logged",
    )
    assert output.splitlines() == [b"[REDACTED:TOKEN]"] * 8
    for name in (LOG, VAULT):
        data = (tmp_path / name).read_bytes()
        assert b"public-but-not-logged" not in data
        assert b"? +/abcd" not in data


def test_rejected_extra_argument_is_not_echoed(cli):
    marker = "dummy-accidental-argument"
    assert marker.encode() not in cli("set", "TOKEN", marker, code=2)
    assert marker.encode() not in cli("set", "TOKEN", "--" + marker, code=2)
