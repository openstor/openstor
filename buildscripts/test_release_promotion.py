"""Offline promotion policy tests; no API calls, publishing or credentials."""
import copy
import importlib.util
import os
from pathlib import Path
import subprocess
import tempfile
import unittest

SPEC = importlib.util.spec_from_file_location("promotion", Path(__file__).with_name("release-promotion.py"))
promotion = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(promotion)
TAG = "RELEASE.2026-10-04T07-00-00Z"
OLDER = "RELEASE.2026-10-03T07-00-00Z"
NEWER = "RELEASE.2026-10-05T07-00-00Z"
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


def published(tag, **kwargs):
    return dict(tag_name=tag, draft=False, prerelease=False, **kwargs)


class PromotionTests(unittest.TestCase):
    def setUp(self):
        self.manifest = {"schema_version": 1, "tag": TAG, "source_sha": SHA,
                         "tested_dependencies": TESTED, "console_asset": CONSOLE,
                         "images": [{"repository": "ghcr.io/openstor/openstor", "digest": DIGEST}]}

    def plan(self, releases=None):
        return promotion.promotion_plan(TAG, self.manifest, releases if releases is not None else [[published(TAG)]], SHA, "openstor/openstor")

    def test_newest_release_promotes(self):
        self.assertTrue(self.plan([[published(OLDER), published(TAG)]])["promote"])

    def test_older_completion_cannot_roll_back_latest(self):
        self.assertFalse(self.plan([[published(TAG)], [published(NEWER)]])["promote"])

    def test_retry_of_same_digest_is_idempotent(self):
        self.assertEqual(self.plan(), self.plan())
        self.assertEqual(self.plan()["images"][0]["digest"], DIGEST)

    def test_unpublished_candidate_is_rejected(self):
        with self.assertRaisesRegex(ValueError, "not a published stable"):
            self.plan([[published(OLDER)]])

    def test_draft_or_prerelease_candidate_is_rejected(self):
        for field in ("draft", "prerelease"):
            release = published(TAG)
            release[field] = True
            with self.subTest(field=field), self.assertRaises(ValueError):
                self.plan([[release]])

    def test_newer_draft_does_not_block_stable(self):
        newer = published(NEWER)
        newer["draft"] = True
        self.assertTrue(self.plan([[published(TAG), newer]])["promote"])

    def test_tag_commit_mismatch_is_rejected(self):
        for key, value in (("tag", OLDER), ("source_sha", "c" * 40)):
            original = copy.deepcopy(self.manifest)
            self.manifest[key] = value
            with self.subTest(key=key), self.assertRaisesRegex(ValueError, "current tag commit"):
                self.plan()
            self.manifest = original

    def test_digest_validation(self):
        for value in ("latest", "sha256:abc", DIGEST + "\n", "sha256:" + "z" * 64):
            self.manifest["images"][0]["digest"] = value
            with self.subTest(value=value), self.assertRaises(ValueError):
                self.plan()

    def test_registry_allowlist(self):
        self.manifest["images"][0]["repository"] = "example.invalid/other/repo"
        with self.assertRaisesRegex(ValueError, "unexpected"):
            self.plan()

    def test_multiple_or_dockerhub_images_are_rejected(self):
        self.manifest["images"].append(dict(self.manifest["images"][0]))
        with self.assertRaisesRegex(ValueError, "exactly one GHCR image"):
            self.plan()
        self.manifest["images"] = [{"repository": "openstor/openstor", "digest": DIGEST}]
        with self.assertRaisesRegex(ValueError, "unexpected"):
            self.plan()

    def test_invalid_tags(self):
        for value in ("main", "v1.2.3", TAG + "\n", "RELEASE.2026-02-29T00-00-00Z", "RELEASE.$(touch injected)"):
            with self.subTest(value=value), self.assertRaises(ValueError):
                promotion.release_time(value)

    def test_historical_non_timestamp_tags_are_ignored(self):
        self.assertTrue(self.plan([[published(TAG), published("v0.1.0")]])["promote"])

    def test_bad_schema_is_rejected(self):
        self.manifest["schema_version"] = True
        with self.assertRaises(ValueError):
            self.plan()

    def test_console_evidence_is_required_and_complete(self):
        original = copy.deepcopy(self.manifest)
        for key in ("console_asset", "tested_dependencies"):
            del self.manifest[key]
            with self.subTest(missing=key), self.assertRaises(ValueError):
                self.plan()
            self.manifest = copy.deepcopy(original)
        for key in CONSOLE:
            self.manifest["console_asset"] = dict(CONSOLE)
            del self.manifest["console_asset"][key]
            with self.subTest(console_field=key), self.assertRaises(ValueError):
                self.plan()
        self.manifest = copy.deepcopy(original)

    def test_malformed_console_evidence_is_rejected(self):
        cases = {
            "version": (None, "", "other"),
            "sha256": (None, "0" * 64, "A" * 64),
            "source_repository": (None, "", "https://github.com/rustfs/console"),
            "source_tag": (None, ""),
            "source_commit": (None, "0" * 40, "A" * 40),
            "console_repository": (None, "", "rustfs/console"),
            "console_tag": (None, "", "other"),
            "console_commit": (None, "0" * 40, "A" * 40),
        }
        original = copy.deepcopy(self.manifest)
        for key, values in cases.items():
            for value in values:
                self.manifest["console_asset"] = dict(CONSOLE, **{key: value})
                with self.subTest(key=key, value=value), self.assertRaises(ValueError):
                    self.plan()
                self.manifest = copy.deepcopy(original)

    def test_unknown_manifest_dependency_and_image_fields_are_rejected(self):
        original = copy.deepcopy(self.manifest)
        self.manifest["unexpected"] = True
        with self.assertRaisesRegex(ValueError, "schema"):
            self.plan()
        self.manifest = copy.deepcopy(original)
        self.manifest["tested_dependencies"] = copy.deepcopy(TESTED)
        self.manifest["tested_dependencies"]["sdk"]["unexpected"] = True
        with self.assertRaisesRegex(ValueError, "sdk"):
            self.plan()
        self.manifest = copy.deepcopy(original)
        self.manifest["images"][0]["unexpected"] = True
        with self.assertRaisesRegex(ValueError, "image"):
            self.plan()
        self.manifest = original

    def test_newer_release_on_later_api_page_is_seen(self):
        self.assertFalse(self.plan([[published(TAG)], [published(OLDER)], [published(NEWER)]])["promote"])


class ImageTagGuardTests(unittest.TestCase):
    def probe(self, exit_code, error):
        with tempfile.TemporaryDirectory() as directory:
            docker = Path(directory) / "docker"
            docker.write_text('#!/bin/sh\nprintf "%s\\n" "$MOCK_ERROR" >&2\nexit "$MOCK_EXIT"\n')
            docker.chmod(0o755)
            env = dict(os.environ, MOCK_ERROR=error, MOCK_EXIT=str(exit_code))
            env["PATH"] = directory + os.pathsep + env.get("PATH", "")
            return subprocess.run(
                ["bash", str(Path(__file__).with_name("check-new-image-tags.sh")), "ghcr.io/openstor/openstor:" + TAG],
                env=env, text=True, capture_output=True, timeout=10,
            )

    def test_missing_manifest_allows_new_tag(self):
        self.assertEqual(self.probe(1, "ERROR: manifest unknown").returncode, 0)

    def test_existing_manifest_is_not_overwritten(self):
        result = self.probe(0, "")
        self.assertNotEqual(result.returncode, 0)
        self.assertIn("Refusing to overwrite", result.stderr)

    def test_auth_failure_does_not_mean_absence(self):
        self.assertNotEqual(self.probe(1, "401 Unauthorized").returncode, 0)

    def test_network_failure_does_not_mean_absence(self):
        self.assertNotEqual(self.probe(1, "TLS handshake timeout").returncode, 0)
        self.assertNotEqual(self.probe(1, "proxy hostname: not found").returncode, 0)


if __name__ == "__main__":
    unittest.main()
