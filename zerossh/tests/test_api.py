"""The same behavioral checks run against either import path."""
import dataclasses
import hashlib
import inspect
import json
import logging
import os
import pickle
import pty
import secrets
import select
import signal
import subprocess
import sys
import tempfile
import threading
import time
import unittest
from pathlib import Path
from unittest import mock

TARGET = Path(sys.argv.pop(1))
WORK = Path(sys.argv.pop(1))
sys.path.insert(0, str(TARGET))
with mock.patch("subprocess.Popen", side_effect=AssertionError("process on import")), \
        mock.patch("socket.socket", side_effect=AssertionError("socket on import")), \
        mock.patch("logging.basicConfig", side_effect=AssertionError("logging on import")):
    import zerossh as z


def interface():
    signatures = {}
    for name in z.__all__:
        value = getattr(z, name)
        if callable(value):
            signatures[name] = str(inspect.signature(value))
        else:
            signatures[name] = value
        if dataclasses.is_dataclass(value):
            signatures[name + ".fields"] = [item.name for item in dataclasses.fields(value)]
    for name in ("run", "run_shell", "run_script", "get", "put"):
        signatures["Client." + name] = str(inspect.signature(getattr(z.Client, name)))
    return signatures


class ApiTests(unittest.TestCase):
    def setUp(self):
        temp = tempfile.TemporaryDirectory(dir=WORK)
        self.addCleanup(temp.cleanup)
        self.root = Path(temp.name)
        self.bin = self.root / "bin"
        self.bin.mkdir()
        self.ssh = self.bin / "ssh"
        self.ssh.write_bytes(b"#!" + os.fsencode(sys.executable) + b" -ISB\n" +
                             (WORK / "fake_ssh.py").read_bytes())
        self.ssh.chmod(0o700)
        self.environment = mock.patch.dict(
            os.environ, PATH=str(self.bin) + os.pathsep + os.environ["PATH"],
            TEST_WORK=str(self.root), SSH_ASKPASS="/invalid/inherited", TMPDIR=str(self.root),
        )
        self.environment.start()
        self.addCleanup(self.environment.stop)
        patch = mock.patch.object(tempfile, "tempdir", str(self.root))
        patch.start()
        self.addCleanup(patch.stop)
        self.client = z.Client("local")

    def tearDown(self):
        self.assertEqual(list(self.root.glob("zssh-*")), [])

    def cli(self, *args, data=b"", direct=False):
        entry = [str(TARGET / "zerossh.py")] if direct else ["-m", "zerossh"]
        return subprocess.run([sys.executable, "-SB"] + entry + list(args), input=data,
                              cwd=TARGET, capture_output=True, start_new_session=True, timeout=8)

    def test_validation(self):
        for host in ("-o", "host -p 22", "", "user@host", "::bad::", "a\0b", "host;id"):
            with self.assertRaises(z.ConfigError):
                z.Client(host)
        for options in (dict(port=0), dict(port=65536), dict(port=True), dict(port=1.5),
                        dict(username="-x"), dict(username="x@y"), dict(output_limit=-1),
                        dict(connect_timeout=0), dict(known_hosts_file='file" bad')):
            with self.assertRaises(z.ConfigError):
                z.Client("h", **options)
        for host in ("fe80::1%eth0", "::1", "host-alias", "127.0.0.1"):
            z.Client(host)
        for args in ("ls", [], ["x", 1], ["x", "\0"], [""], b"echo"):
            with self.assertRaises(z.ConfigError):
                self.client.run(args)
        for options in (dict(timeout=0), dict(timeout=float("nan")), dict(env={"A;": "v"}),
                        dict(cwd="\0"), dict(errors="invalid_policy")):
            with self.assertRaises(z.ConfigError):
                self.client.run(["true"], **options)
        with self.assertRaises(dataclasses.FrozenInstanceError):
            self.client.host = "changed"

    def test_command(self):
        values = ["", "a b", "x'y", '"', "$x", ";", "*", "a\nb", "--", "λ"]
        folder = self.root / "dir $';[]"
        folder.mkdir()
        script = "import os,sys,json\nprint(json.dumps([os.getcwd(),os.getenv('X'),sys.argv[1:]]))"
        result = self.client.run([sys.executable, "-c", script] + values,
                                 cwd=str(folder), env={"X": "we'ird $x\n;"}, check=True)
        self.assertEqual(json.loads(result.stdout), [str(folder), "we'ird $x\n;", values])
        self.assertEqual(result.command[-1], "λ")
        self.assertGreater(result.elapsed, 0)
        self.assertEqual(self.client.run_shell("printf a | cat").stdout, "a")
        self.assertNotEqual(self.client.run_shell("true; true", cwd="/missing/somewhere").returncode, 0)
        self.assertEqual(self.client.run(["cat"], input="αβ").stdout, "αβ")

    def test_status(self):
        result = z.Client("status255").run(["true"])
        self.assertEqual(result.returncode, 255)
        self.assertIn("transport", result.stderr)
        self.assertEqual(z.Client("signalled").run(["true"]).returncode, -signal.SIGTERM)
        with self.assertRaises(z.CommandError) as caught:
            self.client.run_shell("exit 4", check=True)
        self.assertEqual(caught.exception.result.returncode, 4)
        with mock.patch.dict(os.environ, PATH=""):
            with self.assertRaises(z.PrerequisiteError):
                self.client.run(["ls"])
        self.ssh.write_bytes(b"not an executable")
        with self.assertRaises(z.ProcessError) as caught:
            self.client.run(["ls"])
        self.assertIsInstance(caught.exception.__cause__, OSError)

    def test_output(self):
        command = [sys.executable, "-c",
                   "import sys\nsys.stdout.buffer.write(b'a'*200000)\n"
                   "sys.stderr.buffer.write(b'b'*200000)\nsys.stdout.buffer.write(sys.stdin.buffer.read())"]
        result = self.client.run(command, text=False, input=b"c" * 150000, check=True)
        self.assertEqual(result.stderr, b"b" * 200000)
        self.assertEqual(result.stdout, b"a" * 200000 + b"c" * 150000)
        small = z.Client("local", output_limit=20)
        with self.assertRaises(z.OutputLimitError) as caught:
            small.run(command)
        self.assertEqual(caught.exception.result.stdout, b"a" * 20)
        with tempfile.TemporaryFile() as out, tempfile.TemporaryFile() as err:
            result = small.run(command, stdout=out, stderr=err)
            self.assertIsNone(result.stdout)
            self.assertIsNone(result.stderr)
            self.assertEqual(out.tell(), 200000)
            self.assertEqual(err.tell(), 200000)
        with self.assertRaises(z.DecodeError) as caught:
            self.client.run(["cat"], input=b"\xff\0")
        self.assertEqual(caught.exception.result.stdout, b"\xff\0")
        self.assertEqual(self.client.run(["cat"], input=b"\xff", encoding="latin1").stdout, "ÿ")
        self.assertEqual(self.client.run(["cat"], input=b"\xff", errors="replace").stdout, "\ufffd")

    def test_timeout(self):
        with self.assertRaises(z.OperationTimeout) as caught:
            z.Client("hang").run(["true"], timeout=0.35)
        self.assertEqual(caught.exception.result.stdout, b"started\n")

    def test_process_group(self):
        with self.assertRaises(z.OperationTimeout) as caught:
            z.Client("tree").run(["true"], timeout=0.5)
        self.assertIn(b"ready", caught.exception.result.stdout)
        pid = (self.root / "pid").read_text()
        state = Path("/proc") / pid / "stat"
        for _ in range(50):
            if not state.exists() or state.read_text().split()[2] == "Z":
                return
            time.sleep(0.02)
        self.fail("descendant still running")

    def test_first_connection_policy(self):
        client = z.Client("options", accept_new_host_keys=True)
        self.assertIn("StrictHostKeyChecking=accept-new", json.loads(client.run(["true"]).stdout))
        result = self.cli("run", "--accept-new-host-keys", "options", "--", "true")
        self.assertIn("StrictHostKeyChecking=accept-new", json.loads(result.stdout))
        with self.assertRaises(z.ConfigError):
            z.Client("options", accept_new_host_keys="false")

    def test_tty(self):
        with self.assertRaises(z.ConfigError):
            z.Client("tty", request_tty=1)
        client = z.Client("tty", password="test-login-secret", request_tty=True)
        command = "IFS= read -r answer && test -n \"$answer\" && echo ok && echo diagnostic >&2"
        for use_file in (False, True):
            with tempfile.TemporaryFile() as stream:
                stream.write(b"test-sudo-secret\n")
                stream.seek(0)
                source = stream if use_file else b"test-sudo-secret\n"
                result = client.run_shell(command, input=source, text=False, check=True, timeout=4)
                self.assertEqual(result.stdout, b"ok\ndiagnostic\n")
                self.assertEqual(result.stderr, b"")
        # An unprivileged sudo stand-in checks the line on a real echoing pty.
        sudo = self.bin / "sudo"
        sudo.write_text(
            "#!/bin/sh\n"
            "test -t 0 || exit 1\n"
            "IFS= read -r pw || exit 2\n"
            "test \"$pw\" = sudopw || exit 3\n"
            "shift 4\n"
            "test \"$1\" = ls && test \"$2\" = /tmp || exit 4\n"
            "printf 'sample.tgz\\n'\n"
        )
        sudo.chmod(0o700)
        result = client.run_shell("sudo -k -S -p '' ls /tmp", input="sudopw\n", check=True)
        self.assertEqual(result.stdout, "sample.tgz\n")
        self.assertEqual(result.stderr, "")
        with self.assertRaises(z.OperationTimeout):
            z.Client("hang", request_tty=True).run(["true"], input=b"secret", timeout=0.3)

    def test_tty_transfers_and_cli(self):
        client = z.Client("binary", request_tty=True)
        src = self.root / "input"
        remote = self.root / "remote"
        dst = self.root / "download"
        data = bytes(range(256))
        src.write_bytes(data)
        client.put(src, remote)
        client.get(remote, dst)
        self.assertEqual(dst.read_bytes(), data)
        for action in ("put", "get"):
            self.assertEqual(self.cli(action, "local", "--tty", "a", "b").returncode, 2)
        result = self.cli("run", "tty", "--tty", "--shell", "--", "read word && echo done",
                          data=b"secret\n")
        self.assertEqual(result.stdout.splitlines(), [b"done"], result.stderr)

    def test_key_options(self):
        argv = json.loads(z.Client("options").run(["true"]).stdout)
        self.assertIn("BatchMode=yes", argv)
        self.assertIn("PreferredAuthentications=publickey", argv)
        for flag in ("-i", "-l", "-p", "-F"):
            self.assertNotIn(flag, argv)
        common = ("StrictHostKeyChecking=yes", "UpdateHostKeys=no", "ControlPath=none",
                  "ClearAllForwardings=yes", "ForwardAgent=no", "ForwardX11=no", "-T")
        for setting in common:
            self.assertIn(setting, argv)
        argv = json.loads(z.Client("options", port=2200, username="alice", identity_file="key",
                                   config_file="cfg", known_hosts_file="file x").run(["true"]).stdout)
        self.assertEqual(argv[argv.index("-p") + 1], "2200")
        self.assertIn("alice", argv)
        self.assertIn(str(WORK / "key"), argv)
        self.assertIn(str(WORK / "cfg"), argv)
        self.assertIn('UserKnownHostsFile="' + str(WORK / "file x") + '"', argv)

    def test_password(self):
        secret = "sample-føø-bar-55"
        original = os.environ.copy()
        client = z.Client("auth", password=secret)
        with self.assertLogs("zerossh", level=logging.DEBUG) as logs:
            result = client.run(["true"], check=True)
        digest, argv, requirement, root = json.loads(result.stdout)
        self.assertEqual(digest, hashlib.sha256(secret.encode()).hexdigest())
        self.assertEqual(requirement, "force")
        self.assertFalse(Path(root).exists())
        self.assertEqual(os.environ, original)
        for setting in ("BatchMode=no", "PreferredAuthentications=password",
                        "PasswordAuthentication=yes", "PubkeyAuthentication=no",
                        "KbdInteractiveAuthentication=no", "NumberOfPasswordPrompts=1",
                        "GSSAPIAuthentication=no", "HostbasedAuthentication=no",
                        "StrictHostKeyChecking=yes"):
            self.assertIn(setting, argv)
        for value in (client, vars(client), dataclasses.asdict(client), logs.output, result):
            self.assertNotIn(secret, repr(value))
        with self.assertRaises(TypeError):
            pickle.dumps(client)
        data = bytes(range(256)) * 500
        local = z.Client("local", password=secret)
        self.assertEqual(local.run(["cat"], input=data, text=False).stdout, data)

    def test_password_failures(self):
        for value in ("", b"abc", "a\r", "b\n", "a\0", "x" * 1023, "\udfff"):
            with self.assertRaises(z.ConfigError):
                z.Client("local", password=value)
        secret = "random-test-value"
        with self.assertRaises(z.AuthenticationError):
            z.Client("missing-helper", password=secret).run(["true"])
        with mock.patch("os.mkfifo", side_effect=OSError("unsupported")):
            with self.assertRaises(z.AuthenticationError):
                z.Client("local", password=secret).run(["true"])
        with self.assertRaises(z.CommandError) as caught:
            z.Client("status255", password=secret).run(["true"], check=True)
        self.assertNotIn(secret, repr(caught.exception))
        with self.assertRaises(z.OperationTimeout):
            z.Client("hang", password=secret).run(["true"], timeout=0.4)
        with self.assertRaises(z.OutputLimitError):
            z.Client("local", password=secret, output_limit=1).run(["printf", "abc"])

    def test_concurrent_passwords(self):
        secrets = ["test-value-" + str(index) for index in range(6)]
        outcomes = z.run_many([z.Client("auth", password=p) for p in secrets], ["true"])
        roots = set()
        for secret, outcome in zip(secrets, outcomes):
            digest, _, _, root = json.loads(outcome.result.stdout)
            self.assertEqual(digest, hashlib.sha256(secret.encode()).hexdigest())
            roots.add(root)
        self.assertEqual(len(roots), len(secrets))

    def test_scripts(self):
        script = self.root / "run.sh"
        script.write_text('printf "%s|%s" "$1" "$TEST"\n')
        result = self.client.run_script(script, ["-$1 ;"], env={"TEST": "$2"})
        self.assertEqual(result.stdout, "-$1 ;|$2")
        script.write_text("import sys\nprint(sys.argv[1])\n")
        result = self.client.run_script(script, ["x ' y"], interpreter=[sys.executable, "-"])
        self.assertEqual(result.stdout, "x ' y\n")
        with self.assertRaises(z.CommandError):
            self.client.run_script(script, interpreter=["no-such-interpreter"], check=True)
        with self.assertRaises(z.ProcessError):
            self.client.run_script(self.root / "missing.sh")
        script.write_text("exec sleep 10\n")
        with self.assertRaises(z.OperationTimeout):
            self.client.run_script(script, timeout=0.2)

    def test_transfers(self):
        src = self.root / "source"
        target = self.root / "file * '$;\n"
        dest = self.root / "new"
        for data in (b"", bytes(range(256)) * 8192):
            src.write_bytes(data)
            target.write_text("old")
            dest.write_text("old")
            uploaded = self.client.put(src, target)
            self.assertEqual(uploaded.bytes_transferred, len(data))
            self.assertEqual(target.stat().st_mode & 0o777, 0o600)
            self.assertEqual(target.read_bytes(), data)
            downloaded = self.client.get(target, dest)
            self.assertEqual(downloaded.bytes_transferred, len(data))
            self.assertEqual(dest.read_bytes(), data)
        with self.assertRaises(z.ConfigError):
            self.client.put(src, "relative")
        with self.assertRaises(z.TransferError):
            self.client.put(src, self.root)
        with self.assertRaises(z.TransferError):
            self.client.get(target, self.root)

    def test_failed_transfers(self):
        src = self.root / "source"
        src.write_bytes(b"123456")
        dest = self.root / "old"
        dest.write_bytes(b"unchanged")
        with self.assertRaises(z.TransferError):
            z.Client("early").put(src, dest)
        with self.assertRaises(z.TransferError) as caught:
            z.Client("status255").put(src, dest)
        self.assertTrue(caught.exception.outcome_unknown)
        with self.assertRaises(z.OperationTimeout) as caught:
            z.Client("hang").put(src, dest, timeout=0.3)
        self.assertTrue(caught.exception.outcome_unknown)
        with self.assertRaises(z.TransferError):
            z.Client("partial").get(src, dest)
        with self.assertRaises(z.TransferError):
            self.client.get(self.root / "absent", dest)
        self.assertEqual(dest.read_bytes(), b"unchanged")
        self.assertFalse(list(self.root.glob(".zerossh.*")))

    def test_parallel(self):
        limited = z.Client("limited")
        clients = [limited, limited, limited, limited, z.Client("missing")]
        outcomes = z.run_many(clients, ["true"], max_workers=2, check=True)
        self.assertEqual([o.index for o in outcomes], list(range(5)))
        self.assertEqual([o.host for o in outcomes], [c.host for c in clients])
        self.assertIsInstance(outcomes[-1].error, z.CommandError)
        self.assertTrue(all(item.result.returncode == 0 for item in outcomes[:-1]))
        active = peak = 0
        for event in (self.root / "events").read_text().splitlines():
            active += 1 if event == "+" else -1
            peak = max(peak, active)
        self.assertEqual(peak, 2)
        with self.assertRaises(z.ConfigError):
            z.run_many(clients, ["true"], max_workers=0)

    def test_cancel(self):
        stop = threading.Event()
        timer = threading.Timer(0.4, stop.set)
        timer.start()
        self.addCleanup(timer.cancel)
        clients = [z.Client("hang", password="temporary-value"), z.Client("limited")]
        outcomes = z.run_many(clients, ["true"], max_workers=1, timeout=None, cancel=stop)
        self.assertTrue((self.root / "started").exists())
        self.assertFalse((self.root / "events").exists())
        self.assertTrue(all(isinstance(o.error, z.OperationCancelled) for o in outcomes))

    def test_cli(self):
        result = self.cli("run", "local", "--", "cat", data=b"\xff\n")
        self.assertEqual(result.stdout, b"\xff\n", result.stderr)
        self.assertEqual(self.cli("run", "local", "ls").returncode, 2)
        self.assertEqual(self.cli("run", "local", "--shell", "--", "exit 23").returncode, 23)
        self.assertEqual(self.cli("run", "hang", "--timeout", ".2", "--", "true").returncode, 124)
        unsafe = self.cli("run", "local", "--password", "ignored", "--", "true")
        self.assertEqual(unsafe.returncode, 2)
        self.assertNotIn(b"ignored", unsafe.stderr)
        result = self.cli("run", "--ask-password", "local", "--", "true", data=b"secret\n")
        self.assertEqual(result.returncode, 1)
        self.assertIn(b"secure terminal", result.stderr)
        self.assertNotIn(b"secret", result.stderr)
        source = self.root / "cli-script"
        source.write_text('printf "%s" "$1"\n')
        result = self.cli("script", "local", str(source), "--", "hello")
        self.assertEqual(result.stdout, b"hello", result.stderr)
        target = self.root / "uploaded"
        self.assertEqual(self.cli("put", "local", str(source), str(target)).returncode, 0)
        self.assertEqual(self.cli("get", "local", str(target), str(source)).returncode, 0)
        self.assertEqual(source.read_bytes(), target.read_bytes())

    def test_isolation(self):
        self.ssh.write_text("#!/bin/sh\ntouch \"$TEST_WORK/started\"\n")
        self.assertEqual(self.cli("--help").returncode, 0)
        self.assertEqual(self.cli("--version").stdout.strip(), ("zerossh " + z.__version__).encode())
        if TARGET == WORK:
            self.assertEqual(self.cli("--help", direct=True).returncode, 0)
        self.assertFalse((self.root / "started").exists())
        self.assertTrue(sys.flags.no_site)

    def test_secure_cli_prompt(self):
        password = secrets.token_hex(16).encode()
        pid, terminal = pty.fork()
        if pid == 0:
            os.chdir(TARGET)
            os.execv(sys.executable, [sys.executable, "-SB", "-m", "zerossh", "run",
                                      "--ask-password", "local", "--", "printf", "ok"])
        output = b""
        sent = False
        try:
            while select.select([terminal], [], [], 4)[0]:
                try:
                    chunk = os.read(terminal, 4096)
                except OSError:
                    break
                if not chunk:
                    break
                output += chunk
                if not sent and b"SSH password:" in output:
                    os.write(terminal, password + b"\n")
                    sent = True
        finally:
            os.close(terminal)
            _, status = os.waitpid(pid, 0)
        self.assertEqual(status, 0)
        self.assertTrue(sent)
        self.assertFalse(password in output)
        self.assertTrue(output.endswith(b"ok"))


if __name__ == "__main__":
    print(json.dumps(interface(), sort_keys=True))
    unittest.main()
