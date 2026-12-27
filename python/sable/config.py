import hashlib
import os
import re
import stat
import tomllib
from pathlib import Path


def _check_directory(path: Path) -> None:
    try:
        info = path.lstat()
    except FileNotFoundError:
        return
    if (
        not stat.S_ISDIR(info.st_mode)
        or info.st_uid != os.geteuid()
        or info.st_mode & 0o022
    ):
        raise ValueError("Unsafe vault directory or profile link")


def _stamp(info: os.stat_result) -> tuple[int, ...]:
    return (info.st_dev, info.st_ino, info.st_size, info.st_mtime_ns, info.st_ctime_ns)


def policy_stamp() -> tuple[int, ...]:
    return _stamp(Path("sable.toml").lstat())


def _config(expected_sha256: str | None = None) -> dict:
    try:
        fd = os.open("sable.toml", os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK)
    except FileNotFoundError:
        return {}
    with os.fdopen(fd, "rb") as file:
        info = os.fstat(fd)
        if (
            not stat.S_ISREG(info.st_mode)
            or info.st_nlink != 1
            or info.st_uid != os.geteuid()
            or info.st_mode & 0o022
        ):
            raise ValueError("Unsafe sable.toml")
        data = file.read(65537)
    if _stamp(info) != policy_stamp():
        raise ValueError("Policy changed during read")
    if (
        expected_sha256 is not None
        and hashlib.sha256(data).hexdigest() != expected_sha256
    ):
        raise ValueError("Policy SHA-256 mismatch")
    if len(data) > 65536:
        raise ValueError("sable.toml exceeds 64 KiB")
    try:
        return tomllib.loads(data.decode())
    except (ValueError, RecursionError):
        raise ValueError("Invalid sable.toml") from None


def resolve(profile: str | None) -> Path:
    return _directory(
        profile if profile is not None else _config().get("default_profile")
    )


def _directory(profile: str | None) -> Path:
    root = Path.cwd()
    _check_directory(root)
    if profile is None:
        return root
    if not isinstance(profile, str) or not re.fullmatch("[a-z0-9_-]{1,48}", profile):
        raise ValueError("Invalid profile name")
    parent = root / ".sable"
    _check_directory(parent)
    _check_directory(parent / profile)
    return parent / profile


def _rule(table: object) -> tuple[set[str], str | None]:
    if not isinstance(table, dict) or table.keys() - {"required", "public_key"}:
        raise ValueError("Expected a policy table with required or public_key")
    names = table.get("required", [])
    if not isinstance(names, list) or any(
        not isinstance(name, str)
        or not re.fullmatch("[A-Za-z_][A-Za-z0-9_]{0,127}", name)
        or re.fullmatch("(?i)sblsh1[a-z0-9]{70}", name)
        for name in names
    ):
        raise ValueError("required must be an array of environment key names")
    if len(names) > 128 or len(names) != len(set(names)):
        raise ValueError("Specify up to 128 unique keys per policy")
    pin = table.get("public_key")
    if pin is not None and (
        not isinstance(pin, str) or not re.fullmatch("[0-9a-f]{64}", pin)
    ):
        raise ValueError("public_key must be 64 lowercase hex characters")
    return set(names), pin


def policy_for(
    profile: str | None, expected_sha256: str | None = None
) -> tuple[Path, str | None, list[str], str | None]:
    config = _config(expected_sha256)
    if not config:
        raise ValueError("Missing or empty sable.toml")
    if config.keys() - {"default_profile", "policy", "profiles"}:
        raise ValueError("Unknown field in sable.toml")
    default = config.get("default_profile")
    if default is not None and (
        not isinstance(default, str) or not re.fullmatch("[a-z0-9_-]{1,48}", default)
    ):
        raise ValueError("Invalid default_profile")
    selected = default if profile is None else profile
    root = _directory(selected)
    common, pin = _rule(config.get("policy", {}))
    required = common
    profiles = config.get("profiles", {})
    if not isinstance(profiles, dict):
        raise TypeError("profiles must be a table")
    if default is not None and profiles and default not in profiles:
        raise ValueError("No policy for default_profile")
    for name, table in profiles.items():
        if not re.fullmatch("[a-z0-9_-]{1,48}", name):
            raise ValueError("Invalid policy profile name")
        extra, profile_pin = _rule(table)
        merged = common | extra
        if not 1 <= len(merged) <= 128:
            raise ValueError("Each profile must require 1 to 128 keys after merging")
        if name == selected:
            required = merged
            if profile_pin is not None:
                pin = profile_pin
    if selected is not None and profiles and selected not in profiles:
        raise ValueError("No policy for the selected profile")
    if not 1 <= len(required) <= 128:
        raise ValueError("The selected policy must require 1 to 128 keys")
    return root, selected, sorted(required), pin
