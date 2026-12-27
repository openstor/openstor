"""Execute the E2E image-build workflow step without a Docker daemon."""
import os
from pathlib import Path
import shutil
import subprocess
import sys
import tempfile
import unittest

ROOT = Path(__file__).resolve().parents[1]
WORKFLOW = ROOT / ".github/workflows/e2e.yml"
BUILD_STEP = "Build E2E image with reusable Mint harnesses"


def workflow_shell(name):
    lines = WORKFLOW.read_text(encoding="utf-8").splitlines()
    start = lines.index("      - name: " + name) + 1
    while start < len(lines) and lines[start] != "        run: |":
        if lines[start].startswith("      - "):
            raise AssertionError("named step has no shell block")
        start += 1
    result = []
    for line in lines[start + 1:]:
        if line and not line.startswith("          "):
            break
        result.append(line[10:] if line else "")
    if not result:
        raise AssertionError("empty workflow shell")
    return "\n".join(result)


DOCKER = r'''
import os
import sys

arguments = sys.argv[1:]
expected = "OPENSTOR_BUILD_COMMIT=" + os.environ["GITHUB_SHA"]
build_args = [arguments[index + 1] for index, argument in enumerate(arguments[:-1])
              if argument == "--build-arg"]
if arguments[:1] != ["build"] or expected not in build_args:
    print("missing exact OpenStor commit build arg; expected " + expected, file=sys.stderr)
    sys.exit(64)
'''


@unittest.skipUnless(os.name == "posix" and shutil.which("bash"), "POSIX workflow shell")
class E2EWorkflowTests(unittest.TestCase):
    def test_image_build_passes_exact_workflow_commit_to_docker(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            docker = root / "docker"
            docker.write_text("#!" + sys.executable + "\n" + DOCKER, encoding="utf-8")
            docker.chmod(0o755)
            env = dict(os.environ,
                       PATH=str(root) + os.pathsep + os.environ.get("PATH", ""),
                       GITHUB_SHA="0123456789abcdef0123456789abcdef01234567")
            result = subprocess.run(["bash", "-c", workflow_shell(BUILD_STEP)], cwd=ROOT, env=env,
                                    capture_output=True, text=True, timeout=10)
            self.assertEqual(result.returncode, 0, result.stdout + result.stderr)


if __name__ == "__main__":
    unittest.main()
