"""Run shared tests in fresh interpreters with site packages disabled."""
import json
import shutil
import subprocess
import sys
import tempfile
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
TESTS = ROOT / "tests"


def run(path, suite, work):
    return subprocess.run(
        [sys.executable, "-ISB", str(suite), str(path), str(work)],
        cwd=work, check=True, stdout=subprocess.PIPE, text=True,
    ).stdout


def main():
    if sys.argv[1:] == ["--integration"]:
        suite = "integration.py"
    elif not sys.argv[1:]:
        suite = "test_api.py"
        subprocess.run([sys.executable, "-ISB", str(TESTS / "test_build.py")], check=True)
    else:
        sys.exit("usage: python3 tests/run.py [--integration]")
    with tempfile.TemporaryDirectory(prefix="zero ssh ") as directory:
        work = Path(directory)
        shutil.copy2(ROOT / "dist/zerossh.py", work)
        shutil.copy2(TESTS / suite, work)
        shutil.copy2(TESTS / "fake_ssh.py", work)
        print("Source package", file=sys.stderr)
        source = run(ROOT / "src", work / suite, work)
        print("Standalone module", file=sys.stderr)
        release = run(work, work / suite, work)
        if source != release:
            raise AssertionError("interface differs:\n" + source + "\n" + release)
        if suite == "test_api.py":
            print("Matched %d public interface entries." % len(json.loads(source)))


if __name__ == "__main__":
    main()
