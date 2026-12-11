import shutil
import subprocess
import tempfile
import unittest
from pathlib import Path


ROOT = Path(__file__).resolve().parents[1]


class BuildTests(unittest.TestCase):
    def setUp(self):
        temp = tempfile.TemporaryDirectory(prefix="build test ")
        self.addCleanup(temp.cleanup)
        self.root = Path(temp.name) / "repo with spaces"
        for folder in ("src", "scripts", "dist"):
            shutil.copytree(ROOT / folder, self.root / folder)
        self.output = self.root / "dist/zerossh.py"
        self.original = self.output.read_bytes()
        self.manifest = self.root / "scripts/build_manifest.txt"

    def build(self):
        return subprocess.run(["bash", str(self.root / "scripts/build.sh")],
                              cwd=self.root.parent, capture_output=True)

    def test_reproducible(self):
        for attempt in range(2):
            result = self.build()
            self.assertEqual(result.returncode, 0, result.stderr)
            self.assertEqual(self.output.read_bytes(), self.original)
        self.assertNotIn(b"\r", self.original)
        self.assertEqual(self.original.count(b'if __name__ == "__main__":'), 1)
        self.assertEqual(self.original.count(b"from __future__ import annotations"), 1)

    def test_invalid_sources_preserve_release(self):
        source = self.root / "src/zerossh/arguments.py"
        original = source.read_text()
        for code in (
            "from .models import *", "from .models import ConfigError as Alias",
            "from .client import Client", "from zerossh.models import ConfigError",
            "if True:\n    from .models import ConfigError",
            "__import__('zerossh')", "import importlib", "import nonexistent_dependency",
            "Client = 1", "import sys as os", "if __name__ == '__main__':\n    pass",
            "from .models import ConfigError; lost = 1", "invalid syntax !",
            "from .models import DoesNotExist", "raise RuntimeError('bad import')",
        ):
            with self.subTest(code=code):
                source.write_text(original + "\n" + code + "\n")
                self.assertNotEqual(self.build().returncode, 0)
                self.assertEqual(self.original, self.output.read_bytes())

    def test_invalid_manifests(self):
        original = self.manifest.read_text()
        for contents in (original + "client.py\n", original.replace("auth.py\n", ""),
                         original + "other.py\n", original.replace("models.py", "../x.py")):
            self.manifest.write_text(contents)
            self.assertNotEqual(self.build().returncode, 0)
            self.assertEqual(self.original, self.output.read_bytes())


if __name__ == "__main__":
    unittest.main()
