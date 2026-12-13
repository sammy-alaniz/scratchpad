"""A local test double. It executes only commands from the test suite."""
import hashlib
import json
import os
import pty
import signal
import subprocess
import sys
import time
from pathlib import Path

host, command = sys.argv[-2:]
directory = Path(os.environ["TEST_WORK"])
helper = os.environ.get("SSH_ASKPASS")


def prompt(message):
    return subprocess.run([helper, message], stdout=subprocess.PIPE,
                          stderr=subprocess.PIPE, timeout=4)


def authenticate():
    path = Path(helper)
    root = path.parent
    if host == "missing-helper":
        path.unlink()
        sys.exit(0)
    if host == "auth":
        for message in ("Enter passphrase for key:", "Continue connecting?", "Password:"):
            result = prompt(message)
            assert result.returncode and not result.stdout
        assert root.stat().st_mode & 0o777 == 0o700
        assert path.stat().st_mode & 0o777 == 0o700
        for name in ("reply", "request"):
            assert (root / name).stat().st_mode & 0o777 == 0o600
    answer = prompt("tester@localhost's password: ")
    if answer.returncode:
        sys.exit(255)
    secret = answer.stdout.rstrip(b"\n")
    assert secret and secret not in path.read_bytes()
    assert all(secret not in os.fsencode(item) for item in sys.argv)
    assert all(secret not in os.fsencode(item) for item in os.environ.values())
    if host == "auth":
        repeat = prompt("tester@localhost's password: ")
        assert repeat.returncode and not repeat.stdout
        print(json.dumps([hashlib.sha256(secret).hexdigest(), sys.argv[1:-2],
                          os.environ["SSH_ASKPASS_REQUIRE"], str(root)]))
        sys.exit(0)


if helper:
    authenticate()
else:
    assert os.environ["SSH_ASKPASS_REQUIRE"] == "never"

if host == "options":
    print(json.dumps(sys.argv[1:-2]))
    sys.exit(0)
if host == "status255":
    print("transport or remote", file=sys.stderr)
    sys.exit(255)
if host == "signalled":
    os.kill(os.getpid(), signal.SIGTERM)
if host == "hang":
    print("started", flush=True)
    (directory / "started").touch()
    time.sleep(15)
if host == "tree":
    child = subprocess.Popen([sys.executable, "-c", """
import signal
import time
signal.signal(signal.SIGTERM, signal.SIG_IGN)
print("ready", flush=True)
time.sleep(10)
"""])
    (directory / "pid").write_text(str(child.pid))
    time.sleep(15)
if host == "early":
    os.read(0, 1)
if host == "partial":
    sys.stdout.buffer.write(b"partial")
    sys.exit(1)
if host == "limited":
    # Each line fits in a single O_APPEND write.
    with (directory / "events").open("a") as events:
        print("+", file=events, flush=True)
        time.sleep(0.1)
        print("-", file=events, flush=True)
if host == "missing":
    sys.exit(42)
if host == "binary":
    assert "-T" in sys.argv and "-tt" not in sys.argv
if host == "tty":
    assert "-tt" in sys.argv and "-T" not in sys.argv
    status = pty.spawn(["/bin/sh", "-c", command])
    sys.exit(os.WEXITSTATUS(status))
os.execv("/bin/sh", ["sh", "-c", command])
