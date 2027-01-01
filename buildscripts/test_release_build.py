"""Exercise release packaging through a fake compiler and a real clean Git tree."""
import hashlib
import importlib.util
import io
import json
import os
from pathlib import Path
import subprocess
import sys
import tempfile
import unittest
import zipfile

ROOT = Path(__file__).resolve().parents[1]
ASSET_SPEC = importlib.util.spec_from_file_location(
    "release_build_console_asset", ROOT / "buildscripts/fetch-console-asset.py"
)
console_asset = importlib.util.module_from_spec(ASSET_SPEC)
ASSET_SPEC.loader.exec_module(console_asset)
SCRIPT = ROOT / "buildscripts/build-release.py"
TAG = "RELEASE.2026-10-13T01-00-00Z"
NAMES = {
    "openstor-linux-amd64", "openstor-linux-arm64",
    "openstor-darwin-arm64", "openstor-windows-amd64.exe",
}
SUPPORT_NAMES = {
    "LICENSE", "NOTICE", "CREDITS",
    "openstor-" + TAG + "-sbom.spdx.json",
    "openstor-" + TAG + "-provenance.json",
}
CONSOLE_ENTRIES = {
    "index.html": b"<html>release</html>",
    "assets/app.js": b"console js",
    "LICENSE": b"console license",
    "NOTICE": b"console notice",
    "CREDITS": b"console credits",
    "provenance.json": b'{"schemaVersion": 1}',
    "sbom.json": b'{"bomFormat": "CycloneDX"}',
    "THIRD_PARTY_NOTICES.txt": b"notices",
    "licenses/Archivo-OFL.txt": b"ofl",
    "licenses/Geist-OFL.txt": b"ofl",
    "licenses/Geist-Mono-OFL.txt": b"ofl",
}


def console_zip(entries=CONSOLE_ENTRIES):
    buffer = io.BytesIO()
    with zipfile.ZipFile(buffer, "w") as archive:
        for name, data in entries.items():
            archive.writestr(name, data)
    return buffer.getvalue()


STUB = r'''
import json, os, pathlib, sys
args = sys.argv[1:]
env = {k: os.environ.get(k) for k in (
    "GOOS", "GOARCH", "CGO_ENABLED", "GO111MODULE", "OPENSTOR_RELEASE",
    "OPENSTOR_BUILD_COMMIT", "OPENSTOR_HOTFIX")}
with open(os.environ["GO_CALLS"], "a") as stream:
    stream.write(json.dumps(dict(args=args, env=env, cwd=os.getcwd())) + "\n")
if args[:2] == ["run", "buildscripts/gen-ldflags.go"]:
    print("-s -w -X fixture.Version=" + args[2])
elif args[0] == "build":
    if os.environ.get("FAIL_TARGET") == env["GOOS"] + "/" + env["GOARCH"]:
        sys.exit(23)
    path = pathlib.Path(args[args.index("-o") + 1])
    path.write_text(json.dumps(env) + "\n")
    if os.environ.get("MUTATE_SOURCE"):
        pathlib.Path("untracked-during-build").write_text("changed")
else:
    sys.exit("unexpected compiler invocation")
'''


class ReleaseBuildTests(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory()
        self.addCleanup(self.temp.cleanup)
        self.root = Path(self.temp.name).resolve()
        self.source = self.root / "source"
        self.source.mkdir()
        (self.source / "go.mod").write_text(
            "module releasefixture\n\ngo 1.27.5\n\nrequire (\n"
            "\tgithub.com/openstor/openstor-kits v1.0.0\n"
            "\tgithub.com/openstor/openstor-sdk/v8 v8.0.2-0.20261227005821-16355978ebdf\n)\n"
        )
        (self.source / "main.go").write_text("package main\nfunc main() {}\n")
        for name in ("LICENSE", "NOTICE", "CREDITS"):
            (self.source / name).write_text("release fixture " + name + "\n", encoding="utf-8")
        (self.source / "buildscripts").mkdir()
        archive_data = console_zip()
        self.archive = self.root / "console.zip"
        self.archive.write_bytes(archive_data)
        self.console_pin = {
            "schema_version": 1, "version": "v0.1.52-openstor.1",
            "url": "https://github.com/openstor/console/releases/download/v0.1.52-openstor.1/openstor-console-v0.1.52-openstor.1.zip",
            "sha256": hashlib.sha256(archive_data).hexdigest(),
            "source_repository": "rustfs/console",
            "source_tag": "v0.1.52", "source_commit": "d" * 40,
            "console_repository": "openstor/console",
            "console_tag": "v0.1.52-openstor.1", "console_commit": "c" * 40,
            "archive_name": "openstor-console-v0.1.52-openstor.1.zip",
        }
        (self.source / "buildscripts/console-asset.json").write_text(json.dumps(self.console_pin))
        console_asset.extract_archive(
            archive_data, self.source / "internal/console/web/static",
            self.source / "internal/console/web/asset_identity.go", self.console_pin,
        )
        for args in (("init", "-q"), ("config", "user.email", "fixture@example.invalid"),
                     ("config", "user.name", "Release fixture"), ("add", "."),
                     ("-c", "commit.gpgsign=false", "commit", "-qm", "fixture")):
            subprocess.run(["git", *args], cwd=self.source, check=True,
                           capture_output=True, text=True)
        self.sha = subprocess.check_output(["git", "rev-parse", "HEAD"],
                                           cwd=self.source, text=True).strip()
        self.output = self.root / "output"
        tools = self.root / "tools"
        tools.mkdir()
        go = tools / "go"
        go.write_text("#!" + sys.executable + "\n" + STUB)
        go.chmod(0o755)
        self.log = self.root / "go-calls.jsonl"
        self.env = dict(os.environ, PATH=str(tools) + os.pathsep + os.environ["PATH"],
                        GO_CALLS=str(self.log), PYTHONDONTWRITEBYTECODE="1",
                        GOOS="windows", GOARCH="arm64", OPENSTOR_HOTFIX="unwanted",
                        OPENSTOR_BUILD_COMMIT="f" * 40)

    def run_build(self, tag=TAG, output=None, local_asset=True, **settings):
        command = [sys.executable, str(SCRIPT), tag, "--output", str(output or self.output),
                   "--source-dir", str(self.source)]
        if local_asset:
            command.extend(["--console-asset", str(self.archive)])
        return subprocess.run(
            command,
            env=dict(self.env, **settings), text=True, capture_output=True, timeout=20,
        )

    def calls(self):
        return [json.loads(line) for line in self.log.read_text().splitlines()] if self.log.exists() else []

    def test_six_original_targets_and_flags_have_exact_checksums_including_manifest(self):
        result = self.run_build()
        self.assertEqual(result.returncode, 0, result.stderr)
        checksum = f"openstor-{TAG}-checksums.txt"
        self.assertEqual(
            {p.name for p in self.output.iterdir()},
            NAMES | SUPPORT_NAMES | {checksum, "release-manifest.json"},
        )
        entries = dict((name, digest) for digest, name in
                       (line.split("  ") for line in (self.output / checksum).read_text().splitlines()))
        self.assertEqual(set(entries), NAMES | SUPPORT_NAMES | {"release-manifest.json"})
        for name, digest in entries.items():
            self.assertEqual(hashlib.sha256((self.output / name).read_bytes()).hexdigest(), digest)
        manifest = json.loads((self.output / "release-manifest.json").read_text())
        self.assertEqual(manifest, {
            "schema_version": 1, "tag": TAG, "source_sha": self.sha,
            "tested_dependencies": {
                "sdk": {"module": "github.com/openstor/openstor-sdk/v8",
                        "version": "v8.0.2-0.20261227005821-16355978ebdf",
                        "commit": "16355978ebdf6dc246b4b45ba6206b07b2634b2d"},
                "kits": {"module": "github.com/openstor/openstor-kits",
                         "version": "v1.0.0",
                         "commit": "7ea2b7e3d320b0caaed9daa60c69ad4b38cf967f"},
            },
            "console_asset": {
                "version": "v0.1.52-openstor.1",
                "sha256": self.console_pin["sha256"],
                "source_repository": "rustfs/console",
                "source_tag": "v0.1.52",
                "source_commit": "d" * 40,
                "console_repository": "openstor/console",
                "console_tag": "v0.1.52-openstor.1",
                "console_commit": "c" * 40,
            },
            "images": [],
        })
        calls = self.calls()
        self.assertEqual(len(calls), 5)
        self.assertEqual(calls[0]["args"], ["run", "buildscripts/gen-ldflags.go", "2026-10-13T01:00:00Z"])
        self.assertIsNone(calls[0]["env"]["GOOS"])
        self.assertIsNone(calls[0]["env"]["GOARCH"])
        self.assertEqual({(c["env"]["GOOS"], c["env"]["GOARCH"]) for c in calls[1:]},
                         {("linux", "amd64"), ("linux", "arm64"),
                          ("darwin", "arm64"), ("windows", "amd64")})
        for call in calls:
            self.assertEqual(call["cwd"], str(self.source))
            self.assertEqual(call["env"]["OPENSTOR_BUILD_COMMIT"], self.sha)
            self.assertEqual(call["env"]["OPENSTOR_RELEASE"], "RELEASE")
            self.assertIsNone(call["env"]["OPENSTOR_HOTFIX"])
        for call in calls[1:]:
            self.assertEqual(call["args"][:6], ["build", "-tags", "kqueue", "-trimpath", "-ldflags",
                                               "-s -w -X fixture.Version=2026-10-13T01:00:00Z"])
            self.assertEqual(call["env"]["CGO_ENABLED"], "0")
            self.assertEqual(call["env"]["GO111MODULE"], "on")
        self.assertEqual(subprocess.check_output(["git", "status", "--porcelain"], cwd=self.source), b"")

    def test_legal_sbom_and_provenance_describe_the_built_candidate(self):
        result = self.run_build()
        self.assertEqual(result.returncode, 0, result.stderr)
        for name in ("LICENSE", "NOTICE", "CREDITS"):
            self.assertEqual((self.output / name).read_bytes(), (self.source / name).read_bytes())
        sbom = json.loads((self.output / ("openstor-" + TAG + "-sbom.spdx.json")).read_text())
        self.assertEqual(sbom["spdxVersion"], "SPDX-2.3")
        self.assertEqual(sbom["name"], "openstor-" + TAG)
        self.assertEqual({row["fileName"].removeprefix("./") for row in sbom["files"]}, NAMES)
        for row in sbom["files"]:
            name = row["fileName"].removeprefix("./")
            checksum = next(item for item in row["checksums"] if item["algorithm"] == "SHA256")
            self.assertEqual(checksum["checksumValue"], hashlib.sha256((self.output / name).read_bytes()).hexdigest())
        packages = {row["name"]: row for row in sbom["packages"]}
        self.assertEqual(
            packages["openstor-console"]["externalRefs"][0]["referenceLocator"],
            "git+https://github.com/openstor/console@" + "c" * 40,
        )
        provenance = json.loads((self.output / ("openstor-" + TAG + "-provenance.json")).read_text())
        self.assertEqual(provenance["_type"], "https://in-toto.io/Statement/v1")
        self.assertEqual(provenance["predicateType"], "https://slsa.dev/provenance/v1")
        definition = provenance["predicate"]["buildDefinition"]
        self.assertEqual(definition["externalParameters"]["tag"], TAG)
        dependencies = definition["resolvedDependencies"]
        self.assertEqual(dependencies[0]["digest"]["gitCommit"], self.sha)
        self.assertEqual(dependencies[1]["uri"], self.console_pin["url"])
        self.assertEqual(dependencies[1]["digest"]["sha256"], self.console_pin["sha256"])
        subjects = {row["name"]: row["digest"]["sha256"] for row in provenance["subject"]}
        for name in NAMES | SUPPORT_NAMES:
            if name.endswith("-provenance.json"):
                continue
            self.assertEqual(subjects[name], hashlib.sha256((self.output / name).read_bytes()).hexdigest())
        self.assertNotIn("release-manifest.json", subjects)

    def test_invalid_tag_is_rejected_before_compilation_or_output(self):
        result = self.run_build("RELEASE.invalid")
        self.assertNotEqual(result.returncode, 0)
        self.assertEqual(self.calls(), [])
        self.assertFalse(self.output.exists())

    def test_dirty_source_is_rejected_before_compilation(self):
        (self.source / "untracked").write_text("dirty")
        result = self.run_build()
        self.assertNotEqual(result.returncode, 0)
        self.assertEqual(self.calls(), [])
        self.assertFalse(self.output.exists())

    def test_repository_output_cannot_dirty_later_binary_vcs_metadata(self):
        result = self.run_build(output=self.source / "dist")
        self.assertNotEqual(result.returncode, 0)
        self.assertEqual(self.calls(), [])
        self.assertFalse((self.source / "dist").exists())

    def test_existing_assets_are_never_mixed_with_new_binaries(self):
        self.output.mkdir()
        stale = self.output / "stale"
        stale.write_bytes(b"retained")
        result = self.run_build()
        self.assertNotEqual(result.returncode, 0)
        self.assertEqual(self.calls(), [])
        self.assertEqual(stale.read_bytes(), b"retained")

    def commit_source_change(self):
        subprocess.run(["git", "add", "."], cwd=self.source, check=True, capture_output=True)
        subprocess.run(["git", "-c", "commit.gpgsign=false", "commit", "-qm", "console change"],
                       cwd=self.source, check=True, capture_output=True)
        self.sha = subprocess.check_output(["git", "rev-parse", "HEAD"], cwd=self.source, text=True).strip()

    def test_stale_embedded_static_file_fails_before_compilation(self):
        (self.source / "internal/console/web/static/index.html").write_bytes(b"stale")
        self.commit_source_change()
        result = self.run_build()
        self.assertNotEqual(result.returncode, 0)
        self.assertIn("differs from the pinned archive", result.stderr)
        self.assertEqual(self.calls(), [])
        self.assertFalse(self.output.exists())

    def test_extra_embedded_static_file_fails_before_compilation(self):
        (self.source / "internal/console/web/static/stale.js").write_bytes(b"stale")
        self.commit_source_change()
        result = self.run_build()
        self.assertNotEqual(result.returncode, 0)
        self.assertIn("inventory", result.stderr)
        self.assertEqual(self.calls(), [])

    def test_stale_embedded_identity_fails_before_compilation(self):
        (self.source / "internal/console/web/asset_identity.go").write_text("stale identity")
        self.commit_source_change()
        result = self.run_build()
        self.assertNotEqual(result.returncode, 0)
        self.assertIn("identity", result.stderr)
        self.assertEqual(self.calls(), [])

    def test_mismatched_local_archive_fails_before_compilation(self):
        self.archive.write_bytes(self.archive.read_bytes() + b"stale")
        result = self.run_build()
        self.assertNotEqual(result.returncode, 0)
        self.assertIn("SHA-256 mismatch", result.stderr)
        self.assertEqual(self.calls(), [])

    def test_failed_compile_does_not_emit_a_complete_inventory(self):
        result = self.run_build(FAIL_TARGET="linux/arm64")
        self.assertNotEqual(result.returncode, 0)
        self.assertFalse((self.output / "release-manifest.json").exists())
        self.assertFalse((self.output / f"openstor-{TAG}-checksums.txt").exists())

    def test_changed_source_during_build_does_not_emit_a_complete_inventory(self):
        result = self.run_build(MUTATE_SOURCE="1")
        self.assertNotEqual(result.returncode, 0)
        self.assertFalse((self.output / "release-manifest.json").exists())
        self.assertFalse((self.output / f"openstor-{TAG}-checksums.txt").exists())


if __name__ == "__main__":
    unittest.main()
