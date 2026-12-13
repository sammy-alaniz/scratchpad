import argparse
import getpass
import sys
import warnings

from .client import Client
from .models import (
    __version__, AuthenticationError, ConfigError, OperationCancelled,
    OperationTimeout, PrerequisiteError, ZeroSSHError,
)


def _cli_prompt():
    with warnings.catch_warnings():
        warnings.simplefilter("error", getpass.GetPassWarning)
        try:
            return getpass.getpass("SSH password: ")
        except (EOFError, OSError, getpass.GetPassWarning) as exc:
            raise AuthenticationError("a secure terminal is required for --ask-password") from exc


def _cli_parser():
    parser = argparse.ArgumentParser(prog="zerossh", allow_abbrev=False)
    parser.add_argument("--version", action="version", version="%(prog)s " + __version__)
    actions = parser.add_subparsers(dest="action", required=True)
    common = argparse.ArgumentParser(add_help=False, allow_abbrev=False)
    common.add_argument("host")
    common.add_argument("-l", "--username")
    common.add_argument("-p", "--port", type=int)
    common.add_argument("-i", "--identity-file")
    common.add_argument("-F", "--config-file")
    common.add_argument("--known-hosts-file")
    common.add_argument("--accept-new-host-keys", action="store_true",
                        help="trust and save a host key on first connection")
    common.add_argument("--ask-password", action="store_true")
    common.add_argument("--connect-timeout", type=int, default=10)
    common.add_argument("--timeout", type=float, default=60)
    for name, description in (
        ("run", "run a command after --"),
        ("script", "send a local script with optional arguments after --"),
        ("put", "upload a file"),
        ("get", "download a file"),
    ):
        sub = actions.add_parser(name, parents=[common], help=description,
                                 description=description, allow_abbrev=False)
        if name in ("run", "script"):
            sub.add_argument("--tty", action="store_true", help="request a remote terminal")
        if name == "run":
            sub.add_argument("--shell", action="store_true", help="execute one shell string")
        elif name == "script":
            sub.add_argument("path")
            sub.add_argument("--interpreter", choices=["sh", "bash", "python3"], default="sh")
        else:
            sub.add_argument("source")
            sub.add_argument("destination")
    return parser


def _cli_execute(args, remote):
    client = Client(
        args.host, request_tty=getattr(args, "tty", False), username=args.username, port=args.port, identity_file=args.identity_file,
        config_file=args.config_file, known_hosts_file=args.known_hosts_file,
        password=_cli_prompt() if args.ask_password else None,
        connect_timeout=args.connect_timeout, accept_new_host_keys=args.accept_new_host_keys,
    )
    if args.action in ("put", "get"):
        transfer = getattr(client, args.action)
        transfer(args.source, args.destination, timeout=args.timeout)
        return 0
    options = dict(timeout=args.timeout, text=False, stdout=sys.stdout.buffer,
                   stderr=sys.stderr.buffer)
    if args.action == "script":
        interpreters = {"sh": ("/bin/sh", "-s", "--"), "bash": ("bash", "-s", "--"),
                        "python3": ("python3", "-")}
        result = client.run_script(args.path, remote, interpreter=interpreters[args.interpreter],
                                   **options)
    elif args.shell:
        result = client.run_shell(remote[0], input=sys.stdin.buffer, **options)
    else:
        result = client.run(remote, input=sys.stdin.buffer, **options)
    if result.returncode < 0:
        return 128 - result.returncode
    return result.returncode


def main(argv=None):
    parser = _cli_parser()
    argv = sys.argv[1:] if argv is None else argv
    remote = []
    if "--" in argv:
        boundary = argv.index("--")
        remote = argv[boundary + 1:]
        argv = argv[:boundary]
    if any(arg.split("=", 1)[0] == "--password" for arg in argv):
        parser.error("use --ask-password to prompt securely")
    args = parser.parse_args(argv)
    if args.action == "run" and (not remote or (args.shell and len(remote) != 1)):
        parser.error("use -- followed by a command, or one string with --shell")
    if args.action in ("put", "get") and remote:
        parser.error("transfers take two paths and no command")
    try:
        return _cli_execute(args, remote)
    except ConfigError as exc:
        parser.error(str(exc))
    except KeyboardInterrupt:
        return 130
    except ZeroSSHError as exc:
        if exc.result is not None and exc.result.stderr:
            sys.stderr.buffer.write(exc.result.stderr)
        print("zerossh:", exc, file=sys.stderr)
        if isinstance(exc, PrerequisiteError):
            return 127
        if isinstance(exc, OperationTimeout):
            return 124
        if isinstance(exc, OperationCancelled):
            return 130
        return 1
