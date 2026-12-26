import base64
import sys
from urllib.parse import quote


def test_vault(cli, tmp_path):
    path = tmp_path / ".sable.vault"
    original = path.read_bytes()
    assert b"demo+a/b=42" not in original
    for offset in [10, 18, 34, 58, -1]:
        buf = bytearray(original)
        buf[offset] ^= 1
        path.write_bytes(buf)
        cli("list", code=1)


def test_log(cli, tmp_path):
    cli("set", "OTHER", data=b"testing\nsecond\n")
    p = tmp_path / ".sable.audit.jsonl"
    a, b, c = p.read_bytes().splitlines(True)
    assert b"demo+a/b=42" not in a + b + c
    for data, n in [
        (a + c, 2),
        (a + b, 3),
        (b + a + c, 1),
        (a + b.replace(b"SET", b"GET") + c, 2),
    ]:
        p.write_bytes(data)
        assert f"line {n}".encode() in cli("audit", "verify", code=1)


def test_noisy_child(cli):
    output = cli(
        "run",
        "--",
        sys.executable,
        "-c",
        """
import os,base64,time,urllib.parse
s=os.environ['TOKEN']
os.write(1,b'x'*8190+s[:3].encode())
time.sleep(.05)
print(s[3:],base64.b64encode(s.encode()).decode(),urllib.parse.quote(s,safe=''))
raise RuntimeError(s)
""",
        code=1,
    )
    secret = b"demo+a/b=42"
    for value in (secret, base64.b64encode(secret), quote(secret, safe="").encode()):
        assert value not in output
    assert output.count(b"[REDACTED:TOKEN]") == 4
    cli("audit", "verify")


def test_blocked_write_preserves_chain(cli, tmp_path):
    tmp = tmp_path / ".sable.vault.tmp"
    tmp.touch()
    cli("delete", "TOKEN", code=1)
    assert b"TOKEN" in cli("list")
    cli("audit", "verify")
