import codecs
import logging
import os
import selectors
import shutil
import signal
import subprocess
import sys
import time
from contextlib import ExitStack
from dataclasses import replace

from .arguments import _arg_command, _arg_ssh, _arg_timeout
from .auth import _auth_environment
from .models import (
    CommandError, CommandResult, ConfigError, DecodeError, OperationCancelled,
    OperationTimeout, OutputLimitError, PrerequisiteError, ProcessError, ZeroSSHError,
)

_process_logger = logging.getLogger("zerossh")


def _process_stop(process):
    # Keep the leader unreaped until its group has received the signal.
    try:
        os.killpg(process.pid, signal.SIGTERM)
    except ProcessLookupError:
        process.wait()
        return
    grace = time.monotonic() + 2
    while time.monotonic() < grace:
        process.poll()
        try:
            os.killpg(process.pid, 0)
        except ProcessLookupError:
            break
        time.sleep(0.02)
    else:
        try:
            os.killpg(process.pid, signal.SIGKILL)
        except ProcessLookupError:
            pass
    process.wait()


def _process_capture(process, data, buffers, limit, deadline, cancel, helper):
    with selectors.DefaultSelector() as selector:
        for name in ("stdout", "stderr"):
            pipe = getattr(process, name)
            if pipe is not None:
                selector.register(pipe, selectors.EVENT_READ, name)
        if process.stdin is not None:
            if data:
                pending = memoryview(data)
                os.set_blocking(process.stdin.fileno(), False)
                selector.register(process.stdin, selectors.EVENT_WRITE, "stdin")
            else:
                process.stdin.close()
        if helper is not None:
            selector.register(helper.listener, selectors.EVENT_READ, "askpass")
        while True:
            if cancel is not None and cancel.is_set():
                raise OperationCancelled("operation cancelled")
            wait = 0.05
            if deadline is not None:
                wait = min(wait, deadline - time.monotonic())
                if wait <= 0:
                    raise OperationTimeout("operation timed out")
            if all(pipe is None or pipe.closed for pipe in (process.stdout, process.stderr)):
                if process.poll() is not None:
                    break
            for key, _ in selector.select(wait):
                pipe = key.fileobj
                if key.data == "askpass":
                    selector.unregister(pipe)
                    helper.deliver(process.pid)
                elif key.data == "stdin":
                    try:
                        count = os.write(key.fd, pending[:65536])
                        pending = pending[count:]
                    except BrokenPipeError:
                        pending = None
                    if not pending:
                        selector.unregister(pipe)
                        pipe.close()
                else:
                    block = os.read(key.fd, 65536)
                    if not block:
                        selector.unregister(pipe)
                        pipe.close()
                        continue
                    buffer = buffers[key.data]
                    available = limit - len(buffer)
                    buffer.extend(block[:available])
                    if len(block) > available:
                        raise OutputLimitError(key.data + " exceeded the capture limit")
        if helper is not None:
            helper.verify(process.returncode)


def _process_run(client, command, *, input=None, cwd=None, env=None,
                 timeout=60, check=False, text=True, encoding="utf-8",
                 errors="strict", stdout=None, stderr=None, cancel=None,
                 operation="run"):
    started = time.monotonic()
    _arg_timeout(timeout)
    deadline = None if timeout is None else started + timeout
    if cancel is not None and cancel.is_set():
        raise OperationCancelled("operation cancelled")
    if text or isinstance(input, str):
        try:
            codecs.lookup(encoding)
            codecs.lookup_error(errors)
        except (LookupError, TypeError) as exc:
            raise ConfigError("invalid codec or error policy") from exc
    if isinstance(input, str):
        try:
            input = input.encode(encoding, errors)
        except (UnicodeError, LookupError) as exc:
            raise ConfigError("cannot encode input") from exc
    if input is None:
        source = subprocess.DEVNULL
    elif isinstance(input, bytes):
        source = subprocess.PIPE
    elif hasattr(input, "fileno"):
        source = input
    else:
        raise ConfigError("expected text, bytes or an open input file")
    for stream in (stdout, stderr):
        if stream is not None and not hasattr(stream, "fileno"):
            raise ConfigError("redirect to an open file")
    remote = _arg_command(command, cwd, env)
    if not sys.platform.startswith("linux"):
        raise PrerequisiteError("ZeroSSH requires Linux")
    executable = shutil.which("ssh")
    if executable is None:
        raise PrerequisiteError("OpenSSH ssh is missing from PATH")
    argv = _arg_ssh(client, executable, remote)
    buffers = {"stdout": bytearray(), "stderr": bytearray()}
    with ExitStack() as stack:
        child_env, helper = stack.enter_context(_auth_environment(client))
        if deadline is not None and time.monotonic() >= deadline:
            raise OperationTimeout("deadline expired before starting SSH")
        if cancel is not None and cancel.is_set():
            raise OperationCancelled("operation cancelled before starting SSH")
        try:
            process = subprocess.Popen(
                argv, env=child_env, stdin=source, shell=False, start_new_session=True,
                stdout=subprocess.PIPE if stdout is None else stdout,
                stderr=subprocess.PIPE if stderr is None else stderr,
            )
        except (OSError, ValueError) as exc:
            raise ProcessError("could not start ssh") from exc
        stack.enter_context(process)

        def snapshot():
            return CommandResult(
                client.host, command, process.returncode,
                bytes(buffers["stdout"]) if stdout is None else None,
                bytes(buffers["stderr"]) if stderr is None else None,
                time.monotonic() - started,
            )

        try:
            _process_capture(process, input, buffers, client.output_limit, deadline, cancel, helper)
        except BaseException as exc:
            if process.returncode is None:
                _process_stop(process)
            if isinstance(exc, ZeroSSHError):
                exc.result = snapshot()
            elif isinstance(exc, OSError):
                raise ProcessError("local SSH I/O failed", snapshot()) from exc
            raise
        result = snapshot()
    _process_logger.debug("%s %s %.3fs status %d", client.host, operation,
                          result.elapsed, result.returncode)
    if text:
        try:
            result = replace(
                result,
                stdout=None if stdout is not None else result.stdout.decode(encoding, errors),
                stderr=None if stderr is not None else result.stderr.decode(encoding, errors),
            )
        except (UnicodeError, LookupError) as exc:
            raise DecodeError("cannot decode SSH output", result) from exc
    if check and result.returncode:
        raise CommandError(result)
    return result
