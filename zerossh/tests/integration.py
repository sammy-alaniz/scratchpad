"""Opt-in tests against disposable accounts on a loopback SSH server."""
import getpass
import os
import secrets
import shutil
import sys
import tempfile
import unittest
import warnings
from pathlib import Path

target = Path(sys.argv.pop(1))
work = Path(sys.argv.pop(1))
sys.path.insert(0, str(target))
import zerossh as z

root = Path(os.environ["ZSSH_TEST_DIR"]).resolve()
port = int(os.environ["ZSSH_TEST_PORT"])
user = os.environ["ZSSH_TEST_USER"]
mode = os.environ.get("ZSSH_TEST_MODE", "key")
if mode not in ("key", "password"):
    sys.exit("set ZSSH_TEST_MODE to key or password")
os.environ.pop("DISPLAY", None)
os.environ.pop("WAYLAND_DISPLAY", None)
warnings.simplefilter("error", getpass.GetPassWarning)


def connect(username, password=None, known="host.known"):
    return z.Client("127.0.0.1", port=port, username=username, config_file="/dev/null",
                    known_hosts_file=root / known, password=password,
                    identity_file=root / "userkey" if mode == "key" else None)


class LiveTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.secret = None
        if mode == "password":
            cls.secret = getpass.getpass("Disposable test password: ")
        cls.client = connect(user, cls.secret)

    @unittest.skipUnless(shutil.which("sshd"), "local OpenSSH server unavailable")
    def test_tty_input(self):
        client = z.Client("127.0.0.1", username=user, port=port, config_file="/dev/null",
                          known_hosts_file=root / "host.known", password=self.secret,
                          identity_file=root / "userkey" if mode == "key" else None,
                          request_tty=True)
        result = client.run_shell("test -t 0 && read secret && echo ready >&2",
                                  input="disposable-input\n", check=True, timeout=5)
        self.assertEqual(result.stdout, "ready\n")
        self.assertEqual(result.stderr, "")

    def test_commands(self):
        data = b"a\0b\xff\n" * 1000
        result = self.client.run(["cat"], input=data, text=False, check=True)
        self.assertEqual(result.stdout, data)
        values = ["", "a b", "$';*\n", "--"]
        result = self.client.run(["printf", "%s\\0"] + values, check=True)
        self.assertEqual(result.stdout, "\0".join(values) + "\0")

    def test_config_alias(self):
        config = work / "config"
        config.write_text(
            "Host local-test\n"
            "    HostName 127.0.0.1\n"
            "    User " + user + "\n"
            "    Port " + str(port) + "\n"
            "    ForwardAgent yes\n"
            "    RequestTTY force\n"
        )
        alias = z.Client("local-test", config_file=config, known_hosts_file=root / "host.known",
                         identity_file=root / "userkey" if mode == "key" else None,
                         password=self.secret)
        data = b"input\r\n\x00"
        result = alias.run(["cat"], input=data, text=False, check=True)
        self.assertEqual(result.stdout, data)

    def test_refuse_unknown_and_changed_keys(self):
        for known in ("/dev/null", "other.known"):
            with self.subTest(known=known):
                result = connect(user, self.secret, known).run(["true"])
                self.assertEqual(result.returncode, 255)
                self.assertIn("host key verification failed", result.stderr.lower())

    def test_script(self):
        script = work / "local.sh"
        script.write_text('printf "%s" "$1"\n')
        result = self.client.run_script(script, ["$x 'quoted'"], check=True)
        self.assertEqual(result.stdout, "$x 'quoted'")

    def test_files(self):
        directory = self.client.run(["mktemp", "-d", "/tmp/zerossh.XXXXXXXX"], check=True)
        folder = directory.stdout.rstrip("\n")
        self.assertRegex(folder, r"^/tmp/zerossh\.[A-Za-z0-9]{8}$")
        path = folder + "/test '$* ;\n"
        try:
            with tempfile.TemporaryDirectory(dir=work) as tmp:
                local = Path(tmp) / "input"
                output = Path(tmp) / "output"
                for data in (b"", bytes(range(256)) * 512):
                    local.write_bytes(data)
                    self.assertEqual(self.client.put(local, path).bytes_transferred, len(data))
                    self.assertEqual(self.client.get(path, output).bytes_transferred, len(data))
                    self.assertEqual(output.read_bytes(), data)
        finally:
            self.client.run(["rm", "-f", "--", path], check=True)
            self.client.run(["rmdir", "--", folder], check=True)

    @unittest.skipUnless(mode == "password", "password server only")
    def test_wrong_password(self):
        result = connect(user, secrets.token_hex(24)).run(["true"])
        self.assertEqual(result.returncode, 255)
        self.assertIn("permission denied", result.stderr.lower())

    @unittest.skipUnless(mode == "password", "password server only")
    def test_two_accounts(self):
        second = os.environ["ZSSH_TEST_SECOND_USER"]
        other = connect(second, getpass.getpass("Second disposable test password: "))
        outcomes = z.run_many([self.client, other], ["printf", "ok"], check=True)
        for item in outcomes:
            self.assertIsNone(item.error, str(item.error))
            self.assertEqual(item.result.stdout, "ok")


if __name__ == "__main__":
    unittest.main()
