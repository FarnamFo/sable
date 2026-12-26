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


def _default_profile():
    try:
        fd = os.open("sable.toml", os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK)
    except FileNotFoundError:
        return None
    with os.fdopen(fd, "rb") as file:
        info = os.fstat(fd)
        if (
            not stat.S_ISREG(info.st_mode)
            or info.st_uid != os.geteuid()
            or info.st_mode & 0o022
        ):
            raise ValueError("Unsafe sable.toml")
        data = file.read(65537)
    if len(data) > 65536:
        raise ValueError("sable.toml exceeds 64 KiB")
    try:
        return tomllib.loads(data.decode()).get("default_profile")
    except (ValueError, RecursionError):
        raise ValueError("Invalid sable.toml") from None


def resolve(profile: str | None) -> Path:
    root = Path.cwd()
    _check_directory(root)
    if profile is None:
        profile = _default_profile()
    if profile is None:
        return root
    if not isinstance(profile, str) or not re.fullmatch("[a-z0-9_-]{1,48}", profile):
        raise ValueError("Invalid profile name")
    parent = root / ".sable"
    _check_directory(parent)
    _check_directory(parent / profile)
    return parent / profile
