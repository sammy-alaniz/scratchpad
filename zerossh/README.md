# ZeroSSH

Run commands, send scripts, and copy files between Linux machines with OpenSSH.
Copy [dist/zerossh.py](dist/zerossh.py) next to your application. The module uses the
Python standard library. You can run it without pip or root access.

```bash
cp dist/zerossh.py /path/to/application/
```

```python
from zerossh import Client

client = Client("lab")
result = client.run(["uname", "-r"], timeout=15, check=True)
print(result.stdout, end="")
```

## Requirements

The client needs Linux, CPython 3.8 or later, and `ssh` in `PATH`.
The remote Linux account needs a POSIX-compatible shell. ZeroSSH uses that
shell's quoting rules to preserve individual arguments.

Password mode also uses local `/bin/sh` and a private temporary directory
that permits executable files and named pipes. Transfers need remote `cat`,
`mktemp`, `wc`, `mv`, and `rm`. The utilities must support the Linux options
used here, including `mv -T` for an exact destination. A remote Python script
needs its own Python interpreter. See [tested versions](#verification).

## Connect

Use a host alias from your trusted `~/.ssh/config` or supply connection
settings directly. Obtain the server's host key from a trusted source.
Verify its fingerprint with the server administrator. Put the verified
public host key in `~/.ssh/known_hosts` or in a dedicated file. For a
nonstandard port, use `[hostname]:port` in that file.

```python
from zerossh import Client

client = Client(
    "lab.example.org",
    username="deploy",
    port=2222,
    identity_file="~/.ssh/id_ed25519",
    known_hosts_file="~/.ssh/lab_known_hosts",
    connect_timeout=10,
)
```

The client stores immutable settings. It starts a new SSH process for each
operation. Omit the username, port, or identity to use SSH configuration
and agent defaults. Set `config_file` to select a different configuration.
An explicit identity enables `IdentitiesOnly`. A dedicated known-hosts file
replaces the default user and system key lists for this connection.

By default, both modes require a verified host key. Set `accept_new_host_keys=True`
on the client or pass `--accept-new-host-keys` on the CLI to trust the first key
OpenSSH receives. Use a writable known-hosts file to retain it. Later connections
reject a changed key. The first connection trusts the responding server without
independent verification. ZeroSSH disables automatic key updates,
connection sharing and forwarding. By default, commands run without a terminal. SSH configuration
can run local programs. Use only trusted configuration files.

### Account passwords

```python
import getpass
import warnings

from zerossh import Client

with warnings.catch_warnings():
    warnings.simplefilter("error", getpass.GetPassWarning)
    password = getpass.getpass("SSH password: ")

client = Client("lab", password=password)
result = client.run(["cat"], input="sample\n", check=True)
print(result.stdout, end="")
```

The default mode uses keys or an existing agent in batch mode. An explicit
password selects one password attempt. The server must allow SSH account
passwords. ZeroSSH accepts 1 to 1,022 UTF-8 bytes and rejects NUL, CR, and LF.
Private key passphrase automation, keyboard-interactive login, and multifactor
prompts are outside this interface.

OpenSSH calls a temporary helper for the account password. Each operation
uses its own directory (0700), helper (0700), and two named pipes (0600).
The helper checks the prompt. The parent checks the requesting process and
removes both pipe names before it sends one response. The password travels
in memory. SSH standard input remains available for the application.
The helper uses `SSH_ASKPASS_REQUIRE=force`, a child-only `DISPLAY` value,
and a new session without a controlling terminal. A graphical session is
unnecessary.

Keep passwords out of remote commands, environment values, and application
output. Python can retain strings in memory. A privileged process or another
process with access to your memory can read them. The `zerossh` logger emits
only host, operation, duration, and status at debug level. The library leaves
logging configuration to your application.

## Run commands and scripts

Pass a sequence of strings to `run`. Each argument is literal. Use `run_shell`
only for trusted shell code. The `cwd` and `env` options apply on the remote host.

```python
result = client.run(
    ["printf", "%s\n", "literal $HOME; *"],
    cwd="/tmp",
    env={"LANG": "C"},
    check=True,
)
summary = client.run_shell("df -h | head -5", check=True)
script = client.run_script("examples/disk_usage.sh", args=["/var/log"], check=True)
```

Scripts use standard input for source bytes. Pass arguments with `args`.
The default interpreter is `["/bin/sh", "-s", "--"]`. Set `interpreter` to
`["bash", "-s", "--"]` for Bash or `["python3", "-"]` for Python. The remote
host receives only the selected file. Put any required sibling files there first.

Each result includes `host`, `command`, `returncode`, `stdout`, `stderr`, and
`elapsed` in seconds. Standard error can contain both OpenSSH diagnostics
and remote output. The default `check=False` returns the local SSH status.
With `check=True`, a nonzero status raises `CommandError` with `.result`.
Status 255 can indicate an SSH failure or a remote exit of 255. A negative
status identifies a local signal.

Text defaults to strict UTF-8. Select `encoding` and `errors` to change the
policy. A `DecodeError` keeps the raw streams in `.result`. Use `text=False`
for bytes. The default `output_limit` is 10 MiB per captured stream.
An `OutputLimitError` preserves bounded partial bytes. To stream large output
directly to disk, use an open binary file. The redirected result field is `None`.

```python
with open("report.bin", "wb") as output:
    result = client.run(["cat", "/srv/report.bin"], stdout=output, check=True)
```

### Commands that need a terminal

Set `request_tty=True` on the client, or pass `--tty` to the CLI's `run` or
`script` command. This supports hosts such as Synology DSM where PAM can
reject sudo without a terminal. Both remote output streams appear in stdout.
Captured stdout converts CRLF to LF. Local SSH errors can still appear in stderr.

When you supply input, ZeroSSH disables remote terminal echo with `stty` and
waits for a unique readiness line before sending any bytes. It removes that
line from output. This prevents the terminal from echoing passwords. A command
can still print its own input. Commands and script interpreters that read until
EOF can block in terminal mode. Use a timeout. Transfers always disable the
terminal so binary data remains intact.

## Transfer one file

```python
sent = client.put("report.bin", "/srv/inbox/report.bin")
received = client.get("/srv/inbox/report.bin", "copy.bin")
print(received.bytes_transferred)
```

Both methods replace an existing regular destination on success. Use an
absolute remote path. Both parent directories must exist and be under your
control. Keep the source stable and remote startup files quiet on stdout.
Transfer paths are literal. ZeroSSH streams bytes and uses a temporary file
in the destination directory. Uploads check the byte count before the final
rename. Downloads replace the destination after SSH succeeds.

The new file has private permissions. File metadata, directory copies,
resume, and protection against concurrent path changes are outside this
interface. A disconnect can interrupt remote cleanup. An upload can finish
before the connection fails. If `exc.outcome_unknown` is true, check the
destination before you decide whether to retry.

## Run on several hosts

```python
from zerossh import Client, run_many

clients = [Client("lab-a"), Client("lab-b"), Client("lab-a")]
outcomes = run_many(clients, ["hostname"], max_workers=2, check=True)
for item in outcomes:
    if item.error:
        print(item.host, item.error)
    else:
        print(item.host, item.result.stdout.strip())
```

The default pool has eight workers. Each `HostOutcome` contains the input
index and host, plus a result or an error. The list preserves input order and
duplicates. Pass a `threading.Event` as `cancel` and set it to cancel queued
and active work. Each worker starts its own deadline when it starts work.

The connection timeout defaults to 10 seconds. The operation timeout defaults
to 60 seconds. Use `timeout=None` to remove the operation deadline. On timeout
or cancellation, ZeroSSH signals the local process group, allows two seconds
for cleanup, then kills remaining group members. A local process that leaves
the group can survive. Remote processes can continue after a disconnect.
ZeroSSH makes no automatic retries. Catch `ZeroSSHError` for library failures.
The original exception is available through `__cause__` for wrapped errors.

## Command line

Run the copied file directly with Python or use `python3 -m zerossh` from
its directory. Use `--` before remote arguments. The CLI streams command
output to the terminal or to your shell's redirections.

```bash
python3 zerossh.py --help
python3 -m zerossh --version
python3 zerossh.py run lab -- uname -r
python3 zerossh.py run --ask-password lab -- hostname
python3 zerossh.py run --shell lab -- 'df -h | head -5'
python3 zerossh.py script lab disk_usage.sh -- /var/log
python3 zerossh.py put lab report.bin /srv/inbox/report.bin
python3 zerossh.py get lab /srv/inbox/report.bin copy.bin
```

Use `--ask-password` with any connection operation to prompt on a secure
local terminal. The CLI rejects a visible prompt or a password argument.
Use `--identity-file`, `--config-file`, and `--known-hosts-file` to select
files. Use `--interpreter bash` or `--interpreter python3` with `script`.

Completed commands return the SSH status. Local signals use 128 plus the
signal number. Local errors use 1 for a general failure, 2 for usage,
124 for timeout, 127 for a missing prerequisite, and 130 for interruption.
Remote programs can return these same numbers. Check stderr for context.

## Build design

```bash
bash scripts/build.sh
python3 -ISB tests/run.py
sha256sum dist/zerossh.py
```

The build uses Bash, Python, and ordinary Linux file utilities. Edit the
modules in `src/zerossh/`. List each runtime file once in dependency order
in `scripts/build_manifest.txt`. Use top-level named relative imports.
Keep module-private names unique across files. The development entry point
is `__main__.py`.

The build helper parses Python syntax, checks dependencies and global names,
and removes validated internal imports. Bash concatenates the sections in
manifest order with a shared header and one CLI guard. The build verifies an
isolated import before it replaces `dist/zerossh.py`. The test runner compares
both interfaces and runs the standalone copy in a temporary directory with
site packages disabled. See [examples](examples/) for runnable programs.

## Verification

The TTY change passed three build tests and 21 shared tests on each form
with CPython 3.12.16. A local pseudo-terminal test exercised password delivery
through askpass and a separate sudo password on standard input. It used
a test double for sudo. Live Synology DSM verification is pending.

Tested on Debian 13.7, Linux 6.18.64 x86-64, with OpenSSH 10.0p2.
Each CPython version (3.12.16 and 3.13.5) passed three build tests and
18 shared tests on each form. Two clean builds matched the checked-in bytes.

Live loopback tests used CPython 3.12.16 with the OpenSSH client. On each
form, five key tests passed against OpenSSH sshd 10.0p2. Seven password
tests passed against a disposable libssh 0.11.5 server with two temporary
accounts. The server recorded one rejected attempt per wrong-password
test. Both modes covered configuration aliases, unknown and changed host
keys, input, scripts, and binary transfers. The password tests also passed
with `SSH_ASKPASS_REQUIRE` removed on the same client.

CPython 3.8 and 3.9, older OpenSSH clients, and a live SSH agent remain
unverified. The test environment blocked Unix-domain sockets for the agent.

SHA-256 of `dist/zerossh.py`

```text
2e9648621df6380b051a04d3f1e19fe15b7fe439de920dce83c960c5631a09d8
```

### Repeat the live tests

Use a disposable SSH server bound to `127.0.0.1`. The test directory must
contain `host.known` with the verified key for `[127.0.0.1]:port` and
`other.known` with a different key for that same endpoint. For key tests,
put the disposable account's authorized private test key in `userkey`.
The remote accounts need a writable `/tmp` and `rmdir`. Replace the sample
settings with the values for your local fixture.

```bash
export ZSSH_TEST_DIR=/path/to/test-fixture
export ZSSH_TEST_PORT=2222
export ZSSH_TEST_USER=tester
export ZSSH_TEST_MODE=key
python3 -ISB tests/run.py --integration
```

For password tests, configure two disposable accounts that accept SSH
account passwords. The tests prompt separately for each form. They include
one deliberate wrong-password check per form.

```bash
export ZSSH_TEST_MODE=password
export ZSSH_TEST_SECOND_USER=second
python3 -ISB tests/run.py --integration
```
