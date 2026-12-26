import subprocess
import sys
from pathlib import Path

import pytest


@pytest.fixture
def cli(tmp_path):
    def invoke(*args, data=b"testing\n", code=0):
        p = subprocess.run(
            [Path(sys.executable).with_name("sable"), *args],
            check=False,
            cwd=tmp_path,
            input=data,
            capture_output=True,
            timeout=20,
        )
        assert p.returncode == code, (p.stdout, p.stderr)
        return p.stdout + p.stderr

    invoke("init")
    invoke("set", "TOKEN", data=b"testing\ndemo+a/b=42\n")
    return invoke
