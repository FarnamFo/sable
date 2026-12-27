import json
import subprocess
import sys
from pathlib import Path

import pytest

INVENTORY = ".sable.inventory.json"
VAULT = ".sable.vault"
AUDIT = ".sable.audit.jsonl"


def policy(path, required, key=None):
    text = "[policy]\nrequired = " + json.dumps(required) + "\n"
    if key:
        text += f'public_key = "{key}"\n'
    (path / "sable.toml").write_text(text)


def test_ci_read_only(cli, tmp_path):
    inventory = tmp_path / INVENTORY
    assert b"demo+a/b=42" not in inventory.read_bytes()
    assert inventory.stat().st_mode & 0o077 == 0
    policy(tmp_path, ["TOKEN"])
    cli("check", data=b"", code=2)
    assert b"unpinned" in cli("check", "--allow-unpinned", data=b"")
    cli("check", "--require-pin", data=b"", code=2)
    cli("check", "--inventory-only", data=b"", code=2)
    inventory.unlink()
    assert b"inventory" in cli("check", "--allow-unpinned", data=b"", code=2)
    key = cli("inventory").decode().strip()
    assert len(key) == 64
    policy(tmp_path, ["TOKEN"], key)
    before = {
        p.name: (p.stat().st_mtime_ns, p.read_bytes()) for p in tmp_path.iterdir()
    }
    out = cli("check", "--require-pin", "--json", data=b"")
    assert json.loads(out) == {
        "status": "ok",
        "profile": None,
        "required": 1,
        "pinned": True,
        "missing": [],
        "vault_checked": True,
    }
    assert before == {
        p.name: (p.stat().st_mtime_ns, p.read_bytes()) for p in tmp_path.iterdir()
    }
    for name in (VAULT, AUDIT, ".sable.lock"):
        (tmp_path / name).unlink()
    cli("check", data=b"", code=2)
    assert not json.loads(cli("check", "--json", "--inventory-only", data=b""))[
        "vault_checked"
    ]
    assert {p.name for p in tmp_path.iterdir()} == {INVENTORY, "sable.toml"}


def test_drift(cli, tmp_path):
    key = cli("inventory").decode().strip()
    policy(tmp_path, ["ZETA", "ALPHA", "TOKEN"], key)
    result = json.loads(cli("check", "--json", data=b"", code=1))
    assert result["missing"] == ["ALPHA", "ZETA"]
    cli("set", "ZETA", data=b"testing\nsecret-value\n")
    cli("delete", "TOKEN")
    out = cli("check", "--json", data=b"", code=1)
    assert json.loads(out)["missing"] == ["ALPHA", "TOKEN"]
    assert b"secret-value" not in out and b"ZETA" not in out


def test_bad_signatures_and_replay(cli, tmp_path):
    inventory = tmp_path / INVENTORY
    key = cli("inventory").decode().strip()
    policy(tmp_path, ["TOKEN"], key)
    old = inventory.read_bytes()
    for field, value in [
        ("keys", ["FAKE", "TOKEN"]),
        ("vault_blake3", "0" * 64),
        ("public_key", "f" * 64),
        ("version", 1),
    ]:
        doc = json.loads(old)
        doc["manifest"][field] = value
        inventory.write_text(json.dumps(doc, separators=(",", ":")) + "\n")
        cli("check", "--inventory-only", data=b"", code=2)
    doc = json.loads(old)
    doc["signature"] = "00" * 64
    inventory.write_text(json.dumps(doc, separators=(",", ":")) + "\n")
    cli("check", data=b"", code=2)
    cli("delete", "TOKEN")
    inventory.write_bytes(old)
    assert b"does not match" in cli("check", data=b"", code=2)
    inventory.unlink()
    inventory.symlink_to(tmp_path / AUDIT)
    cli("check", data=b"", code=2)
    inventory.unlink()
    inventory.write_bytes(b"x" * 32769)
    cli("check", data=b"", code=2)


def test_profile_threshold_and_rotation(cli, tmp_path):
    args = ["-p", "prod"]
    shares = cli(
        *args, "init", "--threshold", "2", "--shares", "3", data=b""
    ).splitlines()[:2]
    auth = b"\n".join(shares) + b"\n"
    cli(*args, "set", "TOKEN", data=auth + b"private\n")
    pin = cli(*args, "inventory", data=auth).decode().strip()
    config = tmp_path / "sable.toml"
    config.write_text(
        f'default_profile="prod"\n[policy]\nrequired=["TOKEN"]\n[profiles.prod]\nrequired=["EXTRA"]\npublic_key="{pin}"\n'
    )
    result = json.loads(cli("check", "--require-pin", "--json", data=b"", code=1))
    assert result["profile"] == "prod" and result["missing"] == ["EXTRA"]
    cli("-p", "unknown", "check", data=b"", code=2)
    cli("set", "EXTRA", data=auth + b"another\n")
    cli("check", data=b"")
    rotated = cli("rekey", "--threshold", "2", "--shares", "3", data=auth).splitlines()[
        :2
    ]
    cli("check", data=b"")
    cli(
        "rekey",
        "--threshold",
        "2",
        "--shares",
        "3",
        "--rotate-root",
        data=b"\n".join(rotated) + b"\n",
    )
    assert b"public key mismatch" in cli("check", data=b"", code=2)


@pytest.mark.parametrize(
    "text",
    [
        "",
        "[policy]\nrequired=[]",
        '[policy]\nrequired="TOKEN"',
        '[policy]\nrequired=["TOKEN","TOKEN"]',
        '[policy]\nrequired=["1invalid"]',
        '[policy]\nrequired=["TOKEN"]\nrequire=["Y"]',
        '[policy]\nrequired=["TOKEN"]\npublic_key="bad"',
        "profiles=42",
        '[policy]\nrequired=["incomplete"',
    ],
)
def test_invalid_config_never_passes(tmp_path, text):
    (tmp_path / "sable.toml").write_text(text)
    p = subprocess.run(
        [Path(sys.executable).with_name("sable"), "check", "--json"],
        stdin=subprocess.DEVNULL,
        capture_output=True,
        cwd=tmp_path,
        check=False,
        timeout=5,
    )
    assert p.returncode == 2 and json.loads(p.stdout)["status"] == "error"
    assert not p.stderr


def test_unsafe_output_cannot_partially_commit(cli, tmp_path):
    old = [(tmp_path / name).read_bytes() for name in (VAULT, AUDIT)]
    inventory = tmp_path / INVENTORY
    inventory.unlink()
    inventory.mkdir()
    cli("delete", "TOKEN", code=1)
    assert [(tmp_path / name).read_bytes() for name in (VAULT, AUDIT)] == old
    assert not (tmp_path / ".sable.vault.tmp").exists()


def test_no_unseal_or_mutation_on_bad_policy(cli, tmp_path):
    before = (tmp_path / AUDIT).read_bytes()
    cli("check", data=b"", code=2)
    policy(tmp_path, ["TOKEN"])
    (tmp_path / "sable.toml").chmod(0o666)
    cli("check", data=b"", code=2)
    assert (tmp_path / AUDIT).read_bytes() == before


def test_wrong_vault_and_corrupt_ciphertext(cli, tmp_path):
    key = cli("inventory").decode().strip()
    policy(tmp_path, ["TOKEN"], key)
    cli("-p", "other", "init")
    other = tmp_path / ".sable" / "other"
    cli("-p", "other", "check", "--inventory-only", data=b"", code=2)
    (other / INVENTORY).write_bytes((tmp_path / INVENTORY).read_bytes())
    cli("-p", "other", "check", data=b"", code=2)
    path = tmp_path / VAULT
    raw = bytearray(path.read_bytes())
    raw[-1] ^= 1
    path.write_bytes(raw)
    cli("check", data=b"", code=2)
