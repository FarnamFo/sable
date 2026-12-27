"""Trust decisions for the read-only policy checker. Disposable fixtures only."""

import hashlib
import json
import os
import shutil
from pathlib import Path

import pytest
from sable import _core
from sable.config import policy_for

INDEX = ".sable.inventory.json"
VAULT = ".sable.vault"


def digest(path):
    return hashlib.sha256(path.read_bytes()).hexdigest()


def wire(value):
    return json.dumps(value, separators=(",", ":")).encode() + b"\n"


@pytest.fixture
def pinned(cli, tmp_path):
    pin = cli("inventory").decode().strip()
    config = tmp_path / "sable.toml"
    config.write_text(f'[policy]\nrequired=["TOKEN"]\npublic_key="{pin}"\n')
    return config, tmp_path / INDEX, pin


def test_profile_is_authenticated_even_with_shared_policy_pin(cli, tmp_path, pinned):
    config, index, pin = pinned
    config.write_text(
        f'[policy]\nrequired=["TOKEN"]\npublic_key="{pin}"\n[profiles.prod]\nrequired=[]\n'
    )
    target = tmp_path / ".sable" / "prod"
    target.mkdir(parents=True)
    shutil.copy2(index, target / INDEX)
    shutil.copy2(tmp_path / VAULT, target / VAULT)
    for flags in [[], ["--inventory-only"]]:
        cli("-p", "prod", "check", *flags, data=b"", code=2)
    changed = json.loads(index.read_bytes())
    changed["manifest"]["profile"] = "prod"
    (target / INDEX).write_bytes(wire(changed))
    assert b"signature" in cli(
        "-p", "prod", "check", "--inventory-only", data=b"", code=2
    )


def test_release_digest_detects_rollback_even_with_matching_vault(
    cli, tmp_path, pinned
):
    config, index, _ = pinned
    vault = tmp_path / VAULT
    old = (index.read_bytes(), vault.read_bytes())
    cli("delete", "TOKEN")
    args = [
        "--json",
        "--policy-sha256",
        digest(config),
        "--inventory-sha256",
        digest(index),
    ]
    result = json.loads(cli("check", *args, data=b"", code=1))
    assert result["missing"] == ["TOKEN"]
    index.write_bytes(old[0])
    vault.write_bytes(old[1])
    for flags in [[], ["--inventory-only"]]:
        result = json.loads(cli("check", *args, *flags, data=b"", code=2))
        assert result["status"] == "error" and "SHA-256" in result["error"]


def test_protected_policy_digest_prevents_requirement_and_pin_replacement(cli, pinned):
    config, index, pin = pinned
    expected = digest(config)
    args = [
        "check",
        "--inventory-only",
        "--json",
        "--policy-sha256",
        expected,
        "--inventory-sha256",
        digest(index),
    ]
    cli(*args, data=b"")
    original = config.read_text()
    for text in [
        original.replace("TOKEN", "OTHER"),
        original.replace(pin, "0" * 64),
        original + "\n",
    ]:
        config.write_text(text)
        error = json.loads(cli(*args, data=b"", code=2))
        assert "Policy SHA-256 mismatch" in error["error"]


def test_fail_closed_flags_and_native_boundary(cli, tmp_path, pinned):
    config, _, pin = pinned
    for opt in ["--inventory-sha256", "--policy-sha256"]:
        for invalid in ["", "a" * 63, "NOT_A_DIGEST"]:
            cli("check", opt, invalid, data=b"", code=2)
    config.write_text('[policy]\nrequired=["TOKEN"]\n')
    for flags in [[], ["--json"], ["--require-pin"], ["--inventory-only"]]:
        cli("check", *flags, data=b"", code=2)
        if flags:
            cli("check", "--allow-unpinned", *flags, data=b"", code=2)
    with pytest.raises(RuntimeError):
        _core.check_policy(tmp_path, ["TOKEN"], None, False)
    with pytest.raises(RuntimeError):
        _core.check_policy(tmp_path, ["TOKEN"], None, True, allow_unpinned=True)
    for keys in [[], ["TOKEN", "TOKEN"], ["9bad"], ["a\n"]]:
        with pytest.raises(RuntimeError):
            _core.check_policy(tmp_path, keys, pin, False)


def test_parser_rejects_ambiguous_inventory_encodings(cli, pinned):
    _, index, _ = pinned
    valid = index.read_bytes()
    doc = json.loads(valid)
    manifest = doc["manifest"]
    bad = [
        valid.rstrip(),
        valid + b"\n",
        valid + valid,
        valid.replace(b'"version":2', b'"version":2,"version":2'),
        wire([manifest, doc["signature"]]),
        wire({**doc, "manifest": list(manifest.values())}),
        wire({**doc, "signature": doc["signature"].upper()}),
        wire({**doc, "unknown": True}),
        wire({**doc, "manifest": {**manifest, "keys": ["TOKEN", "TOKEN"]}}),
        wire({**doc, "manifest": {**manifest, "version": 1}}),
    ]
    for payload in bad:
        index.write_bytes(payload)
        result = json.loads(
            cli("check", "--json", "--inventory-only", data=b"", code=2)
        )
        assert result["status"] == "error" and "TOKEN" not in result["error"]


@pytest.mark.parametrize("name", ["sable.toml", INDEX])
def test_ci_refuses_unsafe_input_files(cli, tmp_path, pinned, name):
    target = tmp_path / name
    backup = target.rename(tmp_path / "backup")
    target.symlink_to(backup)
    cli("check", "--inventory-only", data=b"", code=2)
    target.unlink()
    os.link(backup, target)
    cli("check", "--inventory-only", data=b"", code=2)
    target.unlink()
    os.mkfifo(target, 0o600)
    cli("check", "--inventory-only", data=b"", code=2)
    target.unlink()
    backup.rename(target)
    target.chmod(0o666)
    cli("check", "--inventory-only", data=b"", code=2)


def test_validate_all_profiles_not_only_selected(tmp_path, monkeypatch):
    monkeypatch.chdir(tmp_path)
    config = Path("sable.toml")
    full = json.dumps([f"K{i}" for i in range(128)])
    for text in [
        f'[policy]\nrequired={full}\n[profiles.other]\nrequired=["EXTRA"]',
        'default_profile="typo"\n[policy]\nrequired=["TOKEN"]\n[profiles.prod]\nrequired=[]',
        '[policy]\nrequired=["TOKEN"]\n[profiles.dev]\nrequire=["SILENT_TYPO"]',
        '[profiles.prod]\nrequired=["TOKEN"]\n[profiles.dev]\nrequired=[]',
        '[policy]\nrequired=["sblsh1' + "a" * 70 + '"]',
    ]:
        config.write_text(text)
        with pytest.raises(ValueError):
            policy_for("prod" if "prod" in text else None)
    config.write_text(f'[policy]\nrequired={full}\n[profiles.prod]\nrequired=["K0"]')
    assert len(policy_for("prod")[2]) == 128


def test_ci_needs_no_unlock_and_rejects_mid_check_policy_change(
    pinned, monkeypatch, tmp_path
):
    from sable.cli import app
    from typer.testing import CliRunner

    config, _, _ = pinned
    monkeypatch.chdir(tmp_path)
    original = _core.check_policy

    def change(*args, **kwargs):
        result = original(*args, **kwargs)
        config.write_text(config.read_text() + "\n")
        return result

    monkeypatch.setattr(_core, "check_policy", change)
    result = CliRunner().invoke(app, ["check", "--json"])
    assert result.exit_code == 2 and "changed" in json.loads(result.stdout)["error"]
