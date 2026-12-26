import sys


def test_profiles(cli, tmp_path):
    assert b"TOKEN" in cli("list")
    cli("list", data=b"wrong\n", code=1)
    cli("-p", "dev", "init")
    (tmp_path / "sable.toml").write_text('default_profile="dev"')
    assert not cli("list")
    (tmp_path / "sable.toml").unlink()
    cli("delete", "TOKEN")
    assert not cli("list")
    cli("run", "--", sys.executable, "-c", "raise SystemExit(7)", code=7)
    cli("audit", "verify")
