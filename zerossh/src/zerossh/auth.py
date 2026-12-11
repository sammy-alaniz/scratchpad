import os
import shlex
import sys
import tempfile
from contextlib import ExitStack, contextmanager
from pathlib import Path

from .models import AuthenticationError, ConfigError


class _AuthSecret:
    """Keep the credential out of settings, repr and serialization."""

    def __init__(self, value):
        if not isinstance(value, str) or not value or any(c in value for c in "\0\r\n"):
            raise ConfigError("invalid SSH password")
        try:
            self._data = value.encode("utf-8")
        except UnicodeError:
            raise ConfigError("invalid SSH password encoding") from None
        if len(self._data) > 1022:
            raise ConfigError("SSH password exceeds 1022 UTF-8 bytes")

    def __reduce__(self):
        raise TypeError("cannot serialize SSH credentials")

    def send(self, pipe):
        # A credential fits in one atomic Linux pipe write.
        if os.write(pipe, self._data) != len(self._data):
            raise AuthenticationError("incomplete password delivery")


_auth_script = r"""
import os
import re
import sys

directory, prompt = sys.argv[1:]
if os.getenv("SSH_ASKPASS_PROMPT") or not re.fullmatch(r"[^\s@]+@[^\s]+'s password: ?", prompt):
    sys.exit(1)
try:
    source = os.open(directory + "/reply", os.O_RDONLY | os.O_NONBLOCK)
    os.set_blocking(source, True)
    request = os.open(directory + "/request", os.O_WRONLY | os.O_NONBLOCK)
    os.write(request, str(os.getppid()).encode("ascii"))
    os.close(request)
    secret = os.read(source, 1023)
    os.close(source)
    if not secret:
        sys.exit(1)
    sys.stdout.buffer.write(secret + b"\n")
except OSError:
    sys.exit(1)
"""


class _AuthHelper:
    def __init__(self, root, stack, secret):
        self.secret = secret
        self.root = root
        self.path = root / "askpass"
        for name in ("request", "reply"):
            os.mkfifo(root / name, 0o600)
            os.chmod(root / name, 0o600)
        self.listener = os.open(root / "request", os.O_RDWR | os.O_NONBLOCK)
        stack.callback(os.close, self.listener)
        self.reply = os.open(root / "reply", os.O_RDWR | os.O_NONBLOCK)
        stack.callback(os.close, self.reply)
        # A shell launcher also supports Python installations with spaces in the path.
        launcher = "#!/bin/sh\nexec " + shlex.quote(sys.executable)
        launcher += " -ISB - " + shlex.quote(str(root)) + ' "$@" <<\'PYTHON\'\n'
        self.path.write_bytes((launcher + _auth_script + "PYTHON\n").encode("utf-8"))
        self.path.chmod(0o700)
        if not os.access(self.path, os.X_OK):
            raise AuthenticationError("the temporary askpass helper is not executable")

    def deliver(self, ssh_pid):
        try:
            # Reject requests from a separate SSH process, such as a jump host.
            if os.read(self.listener, 32) != str(ssh_pid).encode("ascii"):
                raise AuthenticationError("unexpected askpass parent process")
            # Remove both names before sending the single response.
            (self.root / "request").unlink()
            (self.root / "reply").unlink()
            self.secret.send(self.reply)
            self.secret = None
        except OSError as exc:
            raise AuthenticationError("password delivery failed") from exc

    def verify(self, returncode):
        if self.secret is not None and not self.path.is_file():
            raise AuthenticationError("the temporary askpass helper is missing")
        if self.secret is not None and 0 <= returncode < 255:
            raise AuthenticationError("SSH completed without requesting the account password")


@contextmanager
def _auth_environment(client):
    env = os.environ.copy()
    env.pop("SSH_ASKPASS", None)
    env.pop("SSH_ASKPASS_PROMPT", None)
    env["SSH_ASKPASS_REQUIRE"] = "never"
    if client._password is None:
        yield env, None
        return
    try:
        directory = tempfile.TemporaryDirectory(prefix="zssh-")
    except OSError as exc:
        raise AuthenticationError("cannot create a private askpass directory") from exc
    with directory, ExitStack() as stack:
        root = Path(directory.name).resolve()
        try:
            root.chmod(0o700)
            helper = _AuthHelper(root, stack, client._password)
        except OSError as exc:
            raise AuthenticationError("cannot prepare the private askpass channel") from exc
        env.update(SSH_ASKPASS=str(helper.path), SSH_ASKPASS_REQUIRE="force",
                   DISPLAY="zerossh:0")
        yield env, helper
