import os
import shlex
import stat
import tempfile
import time
from contextlib import contextmanager

from .arguments import _arg_path, _arg_timeout
from .models import ConfigError, TransferError, TransferResult, ZeroSSHError
from .process import _process_run


def _transfer_remote(path):
    path = _arg_path(path)
    if not path.startswith("/") or os.path.basename(path) in {"", ".", ".."}:
        raise ConfigError("expected an absolute remote file path")
    return path


@contextmanager
def _transfer_source(path):
    # Opening a FIFO for reading must not block before the regular-file check.
    descriptor = os.open(path, os.O_RDONLY | os.O_NONBLOCK)
    with os.fdopen(descriptor, "rb") as stream:
        info = os.fstat(stream.fileno())
        if not stat.S_ISREG(info.st_mode):
            raise TransferError("expected a regular source file")
        yield stream, info.st_size


_transfer_writer = """set -eu
umask 077
if [ -L "$dst" ] || { [ -e "$dst" ] && [ ! -f "$dst" ]; }; then
    exit 1
fi
tmp=$(mktemp -- "$dir/.zerossh.XXXXXXXXXX")
trap 'rm -f -- "$tmp"' EXIT
trap 'exit 1' HUP INT TERM
cat > "$tmp"
actual=$(wc -c < "$tmp")
[ "$actual" -eq "$expected" ]
mv -fT -- "$tmp" "$dst"
trap - EXIT
"""


def _transfer_put(client, local, remote, timeout, cancel):
    started = time.monotonic()
    _arg_timeout(timeout)
    local = _arg_path(local)
    remote = _transfer_remote(remote)
    try:
        with _transfer_source(local) as (source, size):
            command = "dst=" + shlex.quote(remote) + "\n"
            command += "dir=" + shlex.quote(os.path.dirname(remote)) + "\n"
            command += "expected=%d\n" % size + _transfer_writer
            try:
                result = _process_run(client, command, input=source, timeout=timeout,
                                      cancel=cancel, text=False, force_no_tty=True, operation="put")
            except ZeroSSHError as exc:
                if exc.result is not None:
                    exc.outcome_unknown = True
                    exc.args = (str(exc) + ", remote upload outcome unknown",)
                raise
    except OSError as exc:
        raise TransferError("cannot read the local file") from exc
    if result.returncode == 255 or result.returncode < 0:
        raise TransferError("SSH failed, remote upload outcome unknown", result,
                            outcome_unknown=True)
    if result.returncode:
        raise TransferError("remote upload failed", result)
    return TransferResult(client.host, "put", local, remote, size, time.monotonic() - started)


def _transfer_get(client, remote, local, timeout, cancel):
    started = time.monotonic()
    _arg_timeout(timeout)
    remote = _transfer_remote(remote)
    local = _arg_path(local)
    command = "src=" + shlex.quote(remote) + '\n[ -f "$src" ] && cat -- "$src"'
    parent = os.path.dirname(os.path.abspath(local))
    temporary = None
    try:
        if os.path.lexists(local) and not stat.S_ISREG(os.lstat(local).st_mode):
            raise TransferError("expected a regular destination file")
        with tempfile.NamedTemporaryFile(dir=parent, prefix=".zerossh.", delete=False) as target:
            temporary = target.name
            result = _process_run(client, command, stdout=target, timeout=timeout,
                                  cancel=cancel, text=False, force_no_tty=True, operation="get")
            if result.returncode:
                raise TransferError("download failed", result)
            size = os.fstat(target.fileno()).st_size
        os.replace(temporary, local)
        temporary = None
    except OSError as exc:
        raise TransferError("cannot write the local file") from exc
    finally:
        if temporary is not None:
            try:
                os.unlink(temporary)
            except OSError:
                pass
    return TransferResult(client.host, "get", remote, local, size, time.monotonic() - started)
