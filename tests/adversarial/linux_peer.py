"""Run as root inside a disposable Linux container with the sabled binary."""

import os
import socket
import subprocess
import sys
import tempfile
import time
from pathlib import Path


def main():
    assert sys.platform == "linux" and os.getuid() == 0
    with tempfile.TemporaryDirectory(dir="/tmp") as runtime:
        sock = Path(runtime) / "sable/sabled.sock"
        with subprocess.Popen(
            [sys.argv[1], "start", "--foreground"],
            env={**os.environ, "XDG_RUNTIME_DIR": runtime},
        ) as server:
            try:
                for _ in range(200):
                    if sock.exists():
                        break
                    assert server.poll() is None
                    time.sleep(0.02)
                # Deliberately bypass the filesystem gate in this empty test
                # namespace. The kernel credential check must still reject.
                Path(runtime).chmod(0o711)
                sock.parent.chmod(0o711)
                sock.chmod(0o666)
                with socket.socket(socket.AF_UNIX) as client:
                    client.connect(str(sock))
                    client.settimeout(0.25)
                    try:
                        client.recv(1)
                    except TimeoutError:
                        pass
                    else:
                        raise AssertionError("same-uid client dropped")
                subprocess.run(
                    [
                        sys.executable,
                        "-c",
                        (
                            "import socket,sys,os; assert os.getuid()==65534; "
                            "s=socket.socket(socket.AF_UNIX); s.settimeout(1); "
                            "s.connect(sys.argv[1]); assert s.recv(1)==b''"
                        ),
                        str(sock),
                    ],
                    user=65534,
                    group=65534,
                    extra_groups=[],
                    check=True,
                    timeout=4,
                )
                print("Foreign UID disconnected before frame input")
            finally:
                server.terminate()
                server.wait(timeout=5)


if __name__ == "__main__":
    main()
