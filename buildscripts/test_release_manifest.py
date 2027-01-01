"""Manifest and real workflow-step regressions; no network or credentials."""
import copy
import hashlib
import importlib.util
import json
import os
from pathlib import Path
import re
import shutil
import subprocess
import sys
import tempfile
import textwrap
import unittest

ROOT = Path(__file__).resolve().parents[1]
SCRIPT = ROOT / "buildscripts/release-promotion.py"
WORKFLOW = ROOT / ".github/workflows/release.yml"
SPEC = importlib.util.spec_from_file_location("release_manifest", SCRIPT)
promotion = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(promotion)
TAG = "RELEASE.2026-10-04T18-48-37Z"
SHA = "a" * 40
DIGEST = "sha256:" + "b" * 64
TESTED = {
    "sdk": {"module": "github.com/openstor/openstor-sdk/v8",
            "version": "v8.0.2-0.20261227005821-16355978ebdf",
            "commit": "16355978ebdf6dc246b4b45ba6206b07b2634b2d"},
    "kits": {"module": "github.com/openstor/openstor-kits",
             "version": "v1.0.0",
             "commit": "7ea2b7e3d320b0caaed9daa60c69ad4b38cf967f"},
}
CONSOLE = {
    "version": "v0.1.52-openstor.4",
    "sha256": "b" * 64,
    "source_repository": "rustfs/console",
    "source_tag": "v0.1.52",
    "source_commit": "dea797f2e4e38a1295a9612aef96d7b9d3dacda7",
    "console_repository": "openstor/console",
    "console_tag": "v0.1.52-openstor.4",
    "console_commit": "5ca742483863fcd11f806659152a427e410649fb",
}


def step_script(name):
    """Extract one checked-in literal run block without a YAML dependency."""
    matches = re.findall(
        rf"(?ms)^      - name: {re.escape(name)}\n(.*?)(?=^      - |\Z)",
        WORKFLOW.read_text(encoding="utf-8"),
    )
    if len(matches) != 1:
        raise AssertionError("expected one workflow step: " + name)
    run = re.search(r"(?m)^        run: \|\n((?:^          .*\n|^\n)+)", matches[0])
    if run is None:
        raise AssertionError("expected a literal run block: " + name)
    return textwrap.dedent(run[1])


class ManifestTests(unittest.TestCase):
    def build(self, **kwargs):
        args = dict(tag=TAG, source_sha=SHA, repository="openstor/openstor",
                    digest=DIGEST, tested_dependencies=TESTED, console_asset=CONSOLE)
        args.update(kwargs)
        return promotion.build_manifest(**args)

    def test_ghcr_only(self):
        self.assertEqual(self.build(), {
            "schema_version": 1, "tag": TAG, "source_sha": SHA,
            "tested_dependencies": TESTED, "console_asset": CONSOLE,
            "images": [{"repository": "ghcr.io/openstor/openstor", "digest": DIGEST}],
        })

    def test_tested_library_commits_are_required_and_validated(self):
        for value in (None, {}, {"sdk": TESTED["sdk"]},
                      {"sdk": dict(TESTED["sdk"], commit="short"), "kits": TESTED["kits"]},
                      {"sdk": dict(TESTED["sdk"], module="bad"), "kits": TESTED["kits"]},
                      {"sdk": dict(TESTED["sdk"], commit="b" * 40), "kits": TESTED["kits"]}):
            with self.subTest(value=value), self.assertRaises(ValueError):
                self.build(tested_dependencies=value)

    def test_console_evidence_is_required_and_validated(self):
        for value in (None, {}, dict(CONSOLE, console_commit="bad"),
                      dict(CONSOLE, console_repository="rustfs/console")):
            with self.subTest(value=value), self.assertRaisesRegex(ValueError, "console"):
                self.build(console_asset=value)

    def test_repository_is_lowercase_ghcr_identity(self):
        manifest = self.build(repository="GitHub-Owner/OpenStor")
        self.assertEqual([image["repository"] for image in manifest["images"]],
                         ["ghcr.io/github-owner/openstor"])

    def test_missing_or_malformed_build_digest_is_rejected(self):
        for value in (None, "", "latest", "sha256:abc", DIGEST + "\n", "sha256:" + "z" * 64):
            with self.subTest(value=value), self.assertRaisesRegex(ValueError, "image digest"):
                self.build(digest=value)

    def test_invalid_release_identity_is_rejected_before_writing(self):
        for key, values in {
            "tag": ("", "main", TAG + "\n"),
            "source_sha": (None, "", "a" * 39, SHA + "\n"),
            "repository": (None, "", "owner", "ghcr.io/owner/repo", "owner/repo\n"),
        }.items():
            for value in values:
                with self.subTest(key=key, value=value), self.assertRaises(ValueError):
                    self.build(**{key: value})

    def test_generated_manifests_pass_unchanged_promotion_policy(self):
        manifest = self.build()
        before = copy.deepcopy(manifest)
        plan = promotion.promotion_plan(
            TAG, manifest, [[dict(tag_name=TAG, draft=False, prerelease=False)]],
            SHA, "openstor/openstor",
        )
        self.assertTrue(plan["promote"])
        self.assertEqual(plan["images"], manifest["images"])
        self.assertEqual(manifest, before)

    def test_empty_or_masked_legacy_repository_is_still_rejected(self):
        for value in ("", "ghcr.io/***/openstor", None):
            manifest = self.build()
            manifest["images"][0]["repository"] = value
            with self.subTest(value=value), self.assertRaisesRegex(ValueError, "unexpected"):
                promotion.validate_manifest(TAG, manifest, SHA, "openstor/openstor")

    def test_cli_writes_only_after_validation_and_preserves_schema(self):
        with tempfile.TemporaryDirectory() as directory:
            output = Path(directory) / "release-manifest.json"
            output.write_text(json.dumps({"tested_dependencies": TESTED, "console_asset": CONSOLE}))
            command = [sys.executable, str(SCRIPT), TAG, "--write-manifest", str(output),
                       "--source-sha", SHA, "--repository", "openstor/openstor", "--digest"]
            result = subprocess.run(command + [DIGEST], capture_output=True, text=True, timeout=10)
            self.assertEqual(result.returncode, 0, result.stderr)
            self.assertEqual(json.loads(output.read_text()), self.build())
            self.assertTrue(output.read_bytes().endswith(b"\n"))
            original = output.read_bytes()
            result = subprocess.run(command + [""], capture_output=True, text=True, timeout=10)
            self.assertNotEqual(result.returncode, 0)
            self.assertEqual(output.read_bytes(), original)
            output.unlink()
            result = subprocess.run(command + [""], capture_output=True, text=True, timeout=10)
            self.assertNotEqual(result.returncode, 0)
            self.assertFalse(output.exists())


class WorkflowManifestTests(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory()
        self.addCleanup(self.temp.cleanup)
        self.root = Path(self.temp.name)
        helpers = self.root / "buildscripts"
        helpers.mkdir()
        shutil.copyfile(SCRIPT, helpers / SCRIPT.name)
        shutil.copyfile(ROOT / "buildscripts/release-candidate.py", helpers / "release-candidate.py")
        # The tag-selection step still runs its guard, but no registry is queried.
        (helpers / "check-new-image-tags.sh").write_text(
            '#!/bin/sh\nprintf "%s\\n" "$@" > "$MOCK_REFERENCES"\n'
        )
        dist = self.root / "dist"
        dist.mkdir()
        names = ("openstor-linux-amd64", "openstor-linux-arm64",
                 "openstor-darwin-arm64", "openstor-windows-amd64.exe")
        for name in names:
            (dist / name).write_bytes(("offline release fixture: " + name + "\n").encode())
        (dist / "release-manifest.json").write_text(json.dumps({
            "schema_version": 1, "tag": TAG, "source_sha": SHA,
            "tested_dependencies": TESTED, "console_asset": CONSOLE, "images": [],
        }))
        for name in ("LICENSE", "NOTICE", "CREDITS"):
            (dist / name).write_text(name + " fixture\n", encoding="utf-8")
        (dist / ("openstor-" + TAG + "-sbom.spdx.json")).write_text(json.dumps({
            "spdxVersion": "SPDX-2.3", "SPDXID": "SPDXRef-DOCUMENT", "packages": [], "files": [],
        }), encoding="utf-8")
        (dist / ("openstor-" + TAG + "-provenance.json")).write_text(json.dumps({
            "_type": "https://in-toto.io/Statement/v1",
            "subject": [{"name": names[0], "digest": {"sha256": "a" * 64}}],
            "predicateType": "https://slsa.dev/provenance/v1", "predicate": {},
        }), encoding="utf-8")
        payload = set(names) | {
            "release-manifest.json", "LICENSE", "NOTICE", "CREDITS",
            "openstor-" + TAG + "-sbom.spdx.json", "openstor-" + TAG + "-provenance.json",
        }
        (dist / ("openstor-" + TAG + "-checksums.txt")).write_text("".join(
            hashlib.sha256((dist / name).read_bytes()).hexdigest() + "  " + name + "\n"
            for name in sorted(payload)
        ))
        self.output = self.root / "outputs"
        self.env = dict(os.environ, GITHUB_REPOSITORY="openstor/openstor",
                        RELEASE_TAG=TAG, RELEASE_SHA=SHA, IMAGE_DIGEST=DIGEST,
                        GITHUB_OUTPUT=str(self.output), MOCK_REFERENCES=str(self.root / "references"))

    def run_step(self, name):
        return subprocess.run(["bash", "-e", "-c", step_script(name)], cwd=self.root,
                              env=self.env, text=True, capture_output=True, timeout=10)

    def select_tags(self):
        result = self.run_step("Compute immutable image tags")
        self.assertEqual(result.returncode, 0, result.stderr)
        return dict(line.split("=", 1) for line in self.output.read_text().splitlines())

    def write_manifest(self):
        return self.run_step("Verify release assets and record immutable image identities")

    def test_tags_and_manifest_are_ghcr_only(self):
        outputs = self.select_tags()
        expected = "ghcr.io/openstor/openstor:" + TAG
        self.assertEqual(outputs["tags"], expected)
        self.assertEqual(outputs["ghcr_repository"], "ghcr.io/openstor/openstor")
        self.assertEqual((self.root / "references").read_text().splitlines(), [expected])
        self.assertNotIn("dockerhub_published", outputs)
        result = self.write_manifest()
        self.assertEqual(result.returncode, 0, result.stderr)
        manifest = json.loads((self.root / "dist/release-manifest.json").read_text())
        self.assertEqual(manifest["images"],
                         [{"repository": "ghcr.io/openstor/openstor", "digest": DIGEST}])
        self.assertEqual(manifest["tested_dependencies"], TESTED)

    def test_missing_build_outputs_abort_before_an_asset_is_created(self):
        self.select_tags()
        (self.root / "dist/release-manifest.json").unlink()
        self.env["IMAGE_DIGEST"] = ""
        result = self.write_manifest()
        self.assertNotEqual(result.returncode, 0)
        self.assertFalse((self.root / "dist/release-manifest.json").exists())

    def test_candidate_checksum_binds_all_binaries_and_the_final_manifest(self):
        self.select_tags()
        result = self.write_manifest()
        self.assertEqual(result.returncode, 0, result.stderr)
        dist = self.root / "dist"
        entries = dict((name, digest) for digest, name in (
            line.split("  ") for line in
            (dist / ("openstor-" + TAG + "-checksums.txt")).read_text().splitlines()
        ))
        expected = {"openstor-linux-amd64", "openstor-linux-arm64",
                    "openstor-darwin-arm64", "openstor-windows-amd64.exe",
                    "release-manifest.json", "LICENSE", "NOTICE", "CREDITS",
                    "openstor-" + TAG + "-sbom.spdx.json",
                    "openstor-" + TAG + "-provenance.json"}
        self.assertEqual(set(entries), expected)
        for name, digest in entries.items():
            self.assertEqual(hashlib.sha256((dist / name).read_bytes()).hexdigest(), digest)

    def test_cross_job_wiring_does_not_transport_repository_names(self):
        workflow = WORKFLOW.read_text(encoding="utf-8")
        docker = re.search(r"(?ms)^  docker:\n(.*?)(?=^  [\w-]+:\n)", workflow)[1]
        outputs = re.search(r"(?ms)^    outputs:\n(.*?)(?=^    steps:\n)", docker)[1]
        self.assertNotIn("ghcr_repository:", outputs)
        self.assertNotIn("dockerhub", workflow.lower())
        self.assertIn("digest: ${{ steps.image.outputs.digest }}", outputs)
        self.assertNotIn("needs.docker.outputs.ghcr_repository", workflow)
        consumer = workflow[workflow.index("      - name: Verify release assets and record immutable image identities"):]
        self.assertLess(consumer.index("--write-manifest"), consumer.index("gh release upload"))


if __name__ == "__main__":
    unittest.main()
