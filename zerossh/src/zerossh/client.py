from __future__ import annotations

import os
from dataclasses import InitVar, dataclass
from typing import Optional

from .arguments import (
    _arg_destination, _arg_number, _arg_path, _arg_sequence, _arg_string,
)
from .auth import _AuthSecret
from .models import ConfigError, ProcessError
from .process import _process_run
from .transfers import _transfer_get, _transfer_put


@dataclass(frozen=True, eq=False)
class Client:
    """Immutable settings. Set request_tty for hosts whose sudo policy requires a terminal."""

    host: str
    username: Optional[str] = None
    port: Optional[int] = None
    identity_file: Optional[str] = None
    config_file: Optional[str] = None
    known_hosts_file: Optional[str] = None
    password: InitVar[Optional[str]] = None
    connect_timeout: int = 10
    output_limit: int = 10 * 1024 * 1024

    accept_new_host_keys: bool = False
    request_tty: bool = False

    def __post_init__(self, password):
        if not isinstance(self.accept_new_host_keys, bool):
            raise ConfigError("accept_new_host_keys must be a boolean")
        if not isinstance(self.request_tty, bool):
            raise ConfigError("request_tty must be a boolean")
        _arg_destination(self.host, self.username, self.port)
        _arg_number(self.connect_timeout, "connect_timeout", integer=True)
        _arg_number(self.output_limit, "output_limit", integer=True)
        for field in ("config_file", "identity_file", "known_hosts_file"):
            value = getattr(self, field)
            if value is not None:
                path = os.path.abspath(os.path.expanduser(_arg_path(value)))
                if any(char in path for char in '\r\n"\\') or "${" in path:
                    raise ConfigError("unsupported SSH settings path")
                object.__setattr__(self, field, path)
        secret = None if password is None else _AuthSecret(password)
        object.__setattr__(self, "_password", secret)

    def run(self, command, *, input=None, cwd=None, env=None, timeout=60,
            check=False, text=True, encoding="utf-8", errors="strict",
            stdout=None, stderr=None, cancel=None):
        """Run a sequence of literal arguments. TTY mode merges remote streams and normalizes captured CRLF."""
        return _process_run(
            self, _arg_sequence(command), input=input, cwd=cwd, env=env, timeout=timeout,
            check=check, text=text, encoding=encoding, errors=errors,
            stdout=stdout, stderr=stderr, cancel=cancel,
        )

    def run_shell(self, command, *, input=None, cwd=None, env=None, timeout=60,
                  check=False, text=True, encoding="utf-8", errors="strict",
                  stdout=None, stderr=None, cancel=None):
        """Execute shell code. TTY input waits for echo to be disabled before transmission."""
        return _process_run(
            self, _arg_string(command, "shell command"), input=input, cwd=cwd,
            env=env, timeout=timeout, check=check, text=text, encoding=encoding,
            errors=errors, stdout=stdout, stderr=stderr, cancel=cancel, operation="shell",
        )

    def run_script(self, path, args=(), *, interpreter=("/bin/sh", "-s", "--"),
                   cwd=None, env=None, timeout=60, check=False, text=True,
                   encoding="utf-8", errors="strict", stdout=None, stderr=None, cancel=None):
        """Send local script bytes on stdin. In TTY mode, interpreters waiting for EOF may time out."""
        command = _arg_sequence(interpreter) + _arg_sequence(args, optional=True)
        try:
            with open(_arg_path(path), "rb") as script:
                return _process_run(
                    self, command, input=script, cwd=cwd, env=env, timeout=timeout,
                    check=check, text=text, encoding=encoding, errors=errors,
                    stdout=stdout, stderr=stderr, cancel=cancel, operation="script",
                )
        except OSError as exc:
            raise ProcessError("cannot read the local script") from exc

    def put(self, local, remote, *, timeout=60, cancel=None):
        """Upload one file. Success replaces an existing regular remote file."""
        return _transfer_put(self, local, remote, timeout, cancel)

    def get(self, remote, local, *, timeout=60, cancel=None):
        """Download one file. Success replaces an existing regular local file."""
        return _transfer_get(self, remote, local, timeout, cancel)
