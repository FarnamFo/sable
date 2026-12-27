"""All credentials here are disposable. Never use real shares in tests."""

import itertools
import json
import subprocess
import sys
from pathlib import Path

import pytest

SABLE = Path(sys.executable).with_name("sable")
VAULT = ".sable.vault"
LOG = ".sable.audit.jsonl"


@pytest.fixture
def invoke(tmp_path):
    def run(*args, lines=(), fail=False):
        p = subprocess.run(
            [SABLE, *args],
            input=b"".join(v + b"\n" for v in lines),
            cwd=tmp_path,
            capture_output=True,
            check=False,
            timeout=20,
        )
        assert (p.returncode != 0) == fail, p.stderr
        assert b"sblsh1" not in p.stderr.lower()
        if fail:
            assert not p.stdout
        return p.stderr if fail else p.stdout

    return run


def issue(invoke, k=2, n=3, previous=(), profile=None):
    prefix = ["-p", profile] if profile else []
    result = invoke(
        *prefix,
        "rekey" if previous else "init",
        "--threshold",
        str(k),
        "--shares",
        str(n),
        lines=previous,
    )
    shares = result.splitlines()
    assert len(set(shares)) == len(shares) == n
    assert all(s.startswith(b"sblsh1") and len(s) == 76 for s in shares)
    return shares


def test_invalid_policy(invoke, tmp_path):
    for args in [
        ("--threshold", "2"),
        ("--shares", "2"),
        ("--threshold", "1", "--shares", "3"),
        ("--threshold", "3", "--shares", "2"),
        ("--threshold", "2", "--shares", "256"),
    ]:
        invoke("init", *args, fail=True)
    assert not (tmp_path / VAULT).exists()


def test_bad_shares(invoke, tmp_path):
    a, b, c = issue(invoke)
    foreign = issue(invoke, profile="other")[0]
    original = (tmp_path / VAULT).read_bytes()
    typo = a[:-1] + (b"q" if a[-1:] != b"q" else b"p")
    for lines, msg in [
        ([typo], b"checksum"),
        ([a, a], b"duplicate"),
        ([foreign], b"vault ID"),
        ([a], b"empty input"),
    ]:
        err = invoke(
            "run",
            "--",
            sys.executable,
            "-c",
            "open('ran','w').close()",
            lines=lines,
            fail=True,
        )
        assert msg in err
        assert not (tmp_path / "ran").exists()
        assert (tmp_path / VAULT).read_bytes() == original
    invoke("audit", "verify", lines=[c.upper(), b])


def test_rotation_and_audit(invoke, tmp_path):
    old = issue(invoke)
    invoke("set", "TOKEN", lines=[old[2], old[0], b"dummy-v2"])
    log = tmp_path / LOG
    original = log.read_bytes()
    renewed = issue(invoke, previous=old[:2])
    for pair in itertools.combinations(old, 2):
        assert b"authentication failed" in invoke("list", lines=pair, fail=True)
    invoke("list", lines=[renewed[0], old[1]], fail=True)
    for pair in itertools.combinations(renewed, 2):
        assert invoke("list", lines=pair) == b"TOKEN\n"
    current = issue(invoke, 3, 5, previous=renewed[1:])
    assert (
        invoke("run", "--", "printenv", "TOKEN", lines=current[::2])
        == b"[REDACTED:TOKEN]\n"
    )
    invoke("audit", "verify", lines=current[:3])
    assert log.read_bytes().startswith(original)
    events = [json.loads(line)["payload"] for line in log.read_bytes().splitlines()]
    assert [e["action"] for e in events] == [
        "INIT_SHAMIR",
        "SET",
        "REKEY",
        "REKEY",
        "RUN",
    ]
    assert events[3]["unsealed_by"] == [2, 3]
    assert (events[3]["threshold"], events[3]["shares"]) == (3, 5)
    assert events[-1]["unsealed_by"] == [1, 3, 5]
    data = log.read_bytes() + (tmp_path / VAULT).read_bytes()
    assert all(v not in data for v in [*old, *renewed, *current, b"dummy-v2"])
    log.write_bytes(
        log.read_bytes().replace(b'"unsealed_by":[1,3,5]', b'"unsealed_by":[1,2,5]')
    )
    assert b"line 5" in invoke("audit", "verify", lines=current[:3], fail=True)


def test_envelope_tampering(invoke, tmp_path):
    shares = issue(invoke)
    path = tmp_path / VAULT
    original = path.read_bytes()
    assert original[:4] == b"SBL2"
    for offset in (0, 4, 11, 12, 13, 14, 15, 41, 65, 97, 113, 137, -1):
        modified = bytearray(original)
        modified[offset] ^= 1
        path.write_bytes(modified)
        invoke("list", lines=shares[:2], fail=True)


def legacy_pair(tmp_path):
    fixtures = Path(__file__).parents[1] / "fixtures"
    vault = tmp_path / VAULT
    log = tmp_path / LOG
    for dest, src in [(vault, "v1.bin"), (log, "v1.jsonl")]:
        dest.write_bytes((fixtures / src).read_bytes())
        dest.chmod(0o600)
    return vault, log


def test_migrate_and_rekey(invoke, tmp_path):
    vault, log = legacy_pair(tmp_path)
    history = log.read_bytes()
    original = vault.read_bytes()
    assert b"migrate" in invoke("list", lines=[b"legacy"], fail=True)
    invoke("migrate", lines=[b"wrong"], fail=True)
    assert vault.read_bytes() == original and log.read_bytes() == history
    invoke("migrate", lines=[b"legacy"])
    assert vault.read_bytes()[:4] == b"SBL2"
    invoke("migrate", lines=[b"legacy"], fail=True)
    assert invoke("list", lines=[b"legacy"]) == b"TOKEN\n"
    shares = issue(invoke, previous=[b"legacy"])
    invoke("audit", "verify", lines=shares[:2])
    assert (
        invoke(
            "run",
            "--",
            sys.executable,
            "-c",
            "import os;assert os.environ['TOKEN']=='old-dummy'",
            lines=shares[:2],
        )
        == b""
    )
    assert log.read_bytes().startswith(history) and b"MIGRATE" in log.read_bytes()
    log.write_bytes(log.read_bytes().replace(b"INIT", b"EDIT", 1))
    assert b"line 1" in invoke("audit", "verify", lines=shares[:2], fail=True)


def test_output_failure_preserves_previous_quorum(invoke, tmp_path):
    shares = issue(invoke)
    before = [(tmp_path / name).read_bytes() for name in (VAULT, LOG)]
    target = tmp_path / "output"
    with target.open("wb") as out:
        p = subprocess.run(
            [SABLE, "rekey", "--threshold", "2", "--shares", "3"],
            cwd=tmp_path,
            input=b"\n".join(shares[:2]) + b"\n",
            stdout=out,
            stderr=subprocess.PIPE,
            timeout=20,
            check=False,
        )
    assert p.returncode != 0 and not target.read_bytes()
    assert before == [(tmp_path / name).read_bytes() for name in (VAULT, LOG)]
    assert not (tmp_path / ".sable.vault.tmp").exists()
    invoke("audit", "verify", lines=shares[:2])


def test_tty_masks_each_share_and_restores_echo(invoke, tmp_path):
    import os
    import pty
    import select
    import termios

    shares = issue(invoke)
    master, slave = pty.openpty()
    try:
        original = termios.tcgetattr(slave)
        with subprocess.Popen(
            [SABLE, "audit", "verify"],
            cwd=tmp_path,
            stdin=slave,
            stderr=slave,
            stdout=subprocess.PIPE,
        ) as child:
            try:
                for i, share in enumerate(shares[:2], 1):
                    prompt = f"Share {i} of 2: ".encode()
                    seen = b""
                    while prompt not in seen:
                        assert select.select([master], [], [], 5)[0]
                        seen += os.read(master, 512)
                    assert b"sblsh1" not in seen
                    assert not termios.tcgetattr(slave)[3] & termios.ECHO
                    os.write(master, share + b"\n")
                out, _ = child.communicate(timeout=10)
                assert child.returncode == 0 and b"verified" in out
                assert termios.tcgetattr(slave) == original
            finally:
                if child.poll() is None:
                    child.kill()
    finally:
        os.close(master)
        os.close(slave)


ROTATE = ("rekey", "--threshold", "2", "--shares", "3", "--rotate-root")


def test_migration_failure_is_read_only(invoke, tmp_path):
    vault, log = legacy_pair(tmp_path)
    initial, history = vault.read_bytes(), log.read_bytes()
    for data, audit in [
        (initial, history.splitlines(True)[0]),
        (initial, history + history),
        (initial, history.replace(b"TOKEN", b"OTHER")),
        (initial[:-1], history),
        (initial[:58] + bytes(len(initial) - 58), history),
    ]:
        vault.write_bytes(data)
        log.write_bytes(audit)
        invoke("migrate", lines=[b"legacy"], fail=True)
        assert (vault.read_bytes(), log.read_bytes()) == (data, audit)
        assert not (tmp_path / ".sable.vault.tmp").exists()
    vault.write_bytes(initial)
    log.write_bytes(history)
    candidate = tmp_path / ".sable.vault.tmp"
    candidate.write_bytes(b"existing recovery data")
    invoke("migrate", lines=[b"legacy"], fail=True)
    assert candidate.read_bytes() == b"existing recovery data"
    assert (vault.read_bytes(), log.read_bytes()) == (initial, history)


def test_root_rotation_preserves_migrated_history(invoke, tmp_path):
    vault, log = legacy_pair(tmp_path)
    invoke("migrate", lines=[b"legacy"])
    first_id = vault.read_bytes()[4:12]
    old = invoke(*ROTATE, lines=[b"legacy"]).splitlines()
    assert len(old) == 3 and first_id != vault.read_bytes()[4:12]
    invoke("set", "SECOND", lines=[*old[:2], b"second-value"])
    history = log.read_bytes()
    current = invoke(*ROTATE, lines=old[1:]).splitlines()
    assert len(current) == 3 and log.read_bytes().startswith(history)
    for pair in itertools.combinations(old, 2):
        invoke("list", lines=pair, fail=True)
    invoke("list", lines=[b"legacy"], fail=True)
    assert invoke("list", lines=current[:2]) == b"SECOND\nTOKEN\n"
    invoke("audit", "verify", lines=current[:2])
    latest = issue(invoke, previous=current[:2])
    invoke("audit", "verify", lines=latest[:2])
    lines = log.read_bytes().splitlines(True)
    assert [json.loads(line)["payload"]["action"] for line in lines] == [
        "INIT",
        "SET",
        "MIGRATE",
        "ROTATE_ROOT",
        "SET",
        "ROTATE_ROOT",
        "REKEY",
    ]
    for i, line in enumerate(lines):
        damaged = lines.copy()
        damaged[i] = line.replace(b'"actor":', b'"actor":1', 1)
        log.write_bytes(b"".join(damaged))
        assert f"line {i + 1}".encode() in invoke(
            "audit", "verify", lines=latest[:2], fail=True
        )


def test_credential_stream_never_reaches_child(invoke, tmp_path):
    shares = issue(invoke)
    invoke(
        "run",
        "--",
        sys.executable,
        "-c",
        "import os; assert os.read(0, 4096) == b''",
        lines=shares,
    )
    before = (tmp_path / LOG).read_bytes()
    invoke("set", "TOKEN", lines=shares, fail=True)
    assert before == (tmp_path / LOG).read_bytes()
    assert not invoke("list", lines=shares[:2])


def test_bad_rekey_never_issues_credentials(invoke, tmp_path):
    a, b, _ = issue(invoke)
    vault, log = tmp_path / VAULT, tmp_path / LOG
    before = vault.read_bytes()
    history = log.read_bytes()
    for lines in [[a], [a, a.upper()], [b, a[:-1]]]:
        invoke(*ROTATE, lines=lines, fail=True)
        assert (vault.read_bytes(), log.read_bytes()) == (before, history)
    log.write_bytes(history[:-1])
    invoke(*ROTATE, lines=[a, b], fail=True)
    assert vault.read_bytes() == before and log.read_bytes() == history[:-1]


def test_closed_share_pipe_aborts_rotation(invoke, tmp_path):
    import os

    shares = issue(invoke)
    before = [(tmp_path / name).read_bytes() for name in (VAULT, LOG)]
    reader, writer = os.pipe()
    os.close(reader)
    with os.fdopen(writer, "wb") as output:
        p = subprocess.run(
            [SABLE, *ROTATE],
            input=b"\n".join(shares[:2]) + b"\n",
            stdout=output,
            stderr=subprocess.PIPE,
            cwd=tmp_path,
            timeout=15,
            check=False,
        )
    assert p.returncode != 0 and b"sblsh1" not in p.stderr
    assert before == [(tmp_path / name).read_bytes() for name in (VAULT, LOG)]
    assert not (tmp_path / ".sable.vault.tmp").exists()
    invoke("audit", "verify", lines=shares[1:])


def test_concurrent_rotations_only_one_wins(invoke, tmp_path):
    from concurrent.futures import ThreadPoolExecutor

    shares = issue(invoke)

    def rotate():
        return subprocess.run(
            [SABLE, *ROTATE],
            input=b"\n".join(shares[:2]) + b"\n",
            cwd=tmp_path,
            capture_output=True,
            timeout=20,
            check=False,
        )

    with ThreadPoolExecutor(max_workers=2) as pool:
        jobs = [pool.submit(rotate) for _ in range(2)]
        results = sorted([job.result() for job in jobs], key=lambda p: p.returncode)
    winner, loser = results
    assert winner.returncode == 0 and loser.returncode != 0 and not loser.stdout
    invoke("audit", "verify", lines=winner.stdout.splitlines()[:2])
    assert len((tmp_path / LOG).read_bytes().splitlines()) == 2


@pytest.mark.parametrize("replace", [VAULT, LOG, None])
def test_aborted_ceremony_restores_terminal(invoke, tmp_path, replace):
    import os
    import pty
    import select
    import termios

    shares = issue(invoke)
    master, slave = pty.openpty()
    try:
        settings = termios.tcgetattr(slave)
        with subprocess.Popen(
            [SABLE, *ROTATE],
            cwd=tmp_path,
            stdin=slave,
            stderr=slave,
            stdout=subprocess.PIPE,
        ) as child:
            try:
                seen = b""
                while b"Share 1 of 2: " not in seen:
                    assert select.select([master], [], [], 5)[0]
                    seen += os.read(master, 512)
                if replace:
                    target = tmp_path / replace
                    target.rename(tmp_path / "previous")
                    target.write_bytes(b"external change")
                    target.chmod(0o600)
                before = [(tmp_path / name).read_bytes() for name in (VAULT, LOG)]
                pair = shares[:2] if replace else [shares[0], shares[0]]
                os.write(master, b"\n".join(pair) + b"\n")
                out, _ = child.communicate(timeout=10)
                assert child.returncode != 0 and not out
                assert termios.tcgetattr(slave) == settings
                assert [
                    (tmp_path / name).read_bytes() for name in (VAULT, LOG)
                ] == before
                assert not (tmp_path / ".sable.vault.tmp").exists()
            finally:
                if child.poll() is None:
                    child.kill()
    finally:
        os.close(master)
        os.close(slave)
