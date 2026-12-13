import ipaddress
import math
import os
import re
import shlex
from collections.abc import Mapping, Sequence

from .models import ConfigError


def _arg_string(value, field, *, empty=False):
    if not isinstance(value, str) or "\0" in value or (not value and not empty):
        raise ConfigError("invalid " + field)
    return value


def _arg_path(value):
    try:
        return _arg_string(os.fspath(value), "file path")
    except TypeError as exc:
        raise ConfigError("expected a file path") from exc


def _arg_number(value, field, *, integer=False):
    types = (int,) if integer else (int, float)
    if isinstance(value, bool) or not isinstance(value, types):
        raise ConfigError("invalid " + field)
    if not 0 < value <= 2147483647 or not math.isfinite(value):
        raise ConfigError("invalid " + field)


def _arg_timeout(timeout):
    if timeout is not None:
        _arg_number(timeout, "timeout")


def _arg_destination(host, username, port):
    _arg_string(host, "host")
    if ":" in host:
        address, _, scope = host.partition("%")
        try:
            ipaddress.IPv6Address(address)
        except ValueError as exc:
            raise ConfigError("invalid IPv6 address") from exc
        if "%" in host and not re.fullmatch(r"[A-Za-z0-9_.-]+", scope):
            raise ConfigError("invalid IPv6 scope")
    elif not re.fullmatch(r"[A-Za-z0-9_][A-Za-z0-9_.-]*", host):
        raise ConfigError("invalid host or alias")
    if username is not None:
        _arg_string(username, "username")
        if not re.fullmatch(r"[A-Za-z0-9_][A-Za-z0-9_.-]*\$?", username):
            raise ConfigError("invalid username")
    if port is not None:
        _arg_number(port, "port", integer=True)
        if port > 65535:
            raise ConfigError("invalid port")


def _arg_sequence(values, *, optional=False):
    if isinstance(values, (str, bytes, bytearray)) or not isinstance(values, Sequence):
        raise ConfigError("expected a sequence of strings")
    args = tuple(_arg_string(item, "argument", empty=True) for item in values)
    if not optional and (not args or not args[0]):
        raise ConfigError("expected a nonempty command")
    return args


def _arg_command(command, cwd, env):
    prefix = []
    if cwd is not None:
        directory = _arg_string(cwd, "working directory")
        if directory.startswith("-"):
            directory = "./" + directory
        prefix.append("CDPATH='' cd " + shlex.quote(directory))
    if env is not None:
        if not isinstance(env, Mapping):
            raise ConfigError("expected an environment mapping")
        for name, value in env.items():
            if not isinstance(name, str) or not re.fullmatch(r"[A-Za-z_][A-Za-z0-9_]*", name):
                raise ConfigError("invalid environment variable name")
            value = _arg_string(value, "environment value", empty=True)
            prefix.append("export " + name + "=" + shlex.quote(value))
    if isinstance(command, str):
        script = _arg_string(command, "shell command")
        if not prefix:
            return script
        # Keep a failed cd from falling through to a later shell statement.
        prefix.append("(\n" + script + "\n)")
    else:
        # Expansion keeps words such as 'if' and 'X=value' out of shell syntax.
        prefix.append("set -- " + shlex.join(command))
        prefix.append('"$@"')
    return " && ".join(prefix)


def _arg_ssh(client, executable, remote, *, force_no_tty=False):
    password_mode = client._password is not None
    host_key_policy = "accept-new" if client.accept_new_host_keys else "yes"
    options = [
        "StrictHostKeyChecking=" + host_key_policy, "UpdateHostKeys=no", "CheckHostIP=no",
        "VerifyHostKeyDNS=no", "NoHostAuthenticationForLocalhost=no",
        "ForwardAgent=no", "ForwardX11=no", "ClearAllForwardings=yes", "Tunnel=no",
        "ControlMaster=no", "ControlPath=none", "ControlPersist=no",
        "PermitLocalCommand=no", "ConnectionAttempts=1",
        "HostbasedAuthentication=no", "GSSAPIAuthentication=no",
        "KbdInteractiveAuthentication=no", "NumberOfPasswordPrompts=1",
        "ConnectTimeout=%d" % client.connect_timeout,
        "IgnoreUnknown=StdinNull,ForkAfterAuthentication,SessionType",
        "StdinNull=no", "ForkAfterAuthentication=no", "SessionType=default",
    ]
    if password_mode:
        options.extend(["BatchMode=no", "PasswordAuthentication=yes",
                        "PreferredAuthentications=password", "PubkeyAuthentication=no"])
    else:
        options.extend(["BatchMode=yes", "PasswordAuthentication=no",
                        "PreferredAuthentications=publickey", "PubkeyAuthentication=yes"])
    if client.known_hosts_file is not None:
        # This option takes a list of paths in ssh_config syntax.
        path = client.known_hosts_file.replace("%", "%%")
        options.extend(['UserKnownHostsFile="' + path + '"', "GlobalKnownHostsFile=/dev/null"])
    tty_flag = "-tt" if client.request_tty and not force_no_tty else "-T"
    if tty_flag == "-tt":
        options.append("LogLevel=ERROR")
    argv = [executable, tty_flag]
    for setting in options:
        argv.extend(["-o", setting])
    if client.config_file is not None:
        argv.extend(["-F", client.config_file])
    if client.username is not None:
        argv.extend(["-l", client.username])
    if client.port is not None:
        argv.extend(["-p", str(client.port)])
    if client.identity_file is not None and not password_mode:
        argv.extend(["-i", client.identity_file, "-o", "IdentitiesOnly=yes"])
    return argv + ["--", client.host, remote]
