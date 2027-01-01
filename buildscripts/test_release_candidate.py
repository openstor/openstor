"""Hermetic server-only release candidate verification tests."""
import copy
import hashlib
import importlib.util
import json
import re
import os
from pathlib import Path
import shutil
import subprocess
import tempfile
import textwrap
import unittest
from urllib.parse import urlsplit
from unittest.mock import patch

ROOT = Path(__file__).resolve().parents[1]
SPEC = importlib.util.spec_from_file_location("release_candidate", ROOT / "buildscripts/release-candidate.py")
candidate = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(candidate)

BUILD_SPEC = importlib.util.spec_from_file_location("build_release", ROOT / "buildscripts/build-release.py")
builder = importlib.util.module_from_spec(BUILD_SPEC)
BUILD_SPEC.loader.exec_module(builder)
PROMO_SPEC = importlib.util.spec_from_file_location("release_promotion_test", ROOT / "buildscripts/release-promotion.py")
promotion_mod = importlib.util.module_from_spec(PROMO_SPEC)
PROMO_SPEC.loader.exec_module(promotion_mod)

TAG = "RELEASE.2026-10-04T07-00-00Z"
SHA = "a" * 40
DIGEST = "sha256:" + "b" * 64
REPOSITORY = "openstor/openstor"
BINARIES = (
    "openstor-linux-amd64", "openstor-linux-arm64",
    "openstor-darwin-arm64", "openstor-windows-amd64.exe",
)
CHECKSUMS = "openstor-" + TAG + "-checksums.txt"
SBOM = "openstor-" + TAG + "-sbom.spdx.json"
PROVENANCE = "openstor-" + TAG + "-provenance.json"
PAYLOAD = set(BINARIES) | {
    "release-manifest.json", "LICENSE", "NOTICE", "CREDITS", SBOM, PROVENANCE,
}
TESTED = {
    "sdk": {"module": "github.com/openstor/openstor-sdk/v8",
            "version": "v8.0.2-0.20261227005821-16355978ebdf",
            "commit": "16355978ebdf6dc246b4b45ba6206b07b2634b2d"},
    "kits": {"module": "github.com/openstor/openstor-kits",
             "version": "v1.0.0",
             "commit": "7ea2b7e3d320b0caaed9daa60c69ad4b38cf967f"},
}
CONSOLE = {
    "version": "v0.1.52-openstor.4", "sha256": "c" * 64,
    "source_repository": "rustfs/console", "source_tag": "v0.1.52",
    "source_commit": "dea797f2e4e38a1295a9612aef96d7b9d3dacda7",
    "console_repository": "openstor/console", "console_tag": "v0.1.52-openstor.4",
    "console_commit": "5ca742483863fcd11f806659152a427e410649fb",
}


def fixture_manifest():
    return {
        "schema_version": 1, "tag": TAG, "source_sha": SHA,
        "tested_dependencies": copy.deepcopy(TESTED), "console_asset": dict(CONSOLE),
        "images": [{"repository": "ghcr.io/openstor/openstor", "digest": DIGEST}],
    }


def write_checksums(root):
    lines = []
    for name in sorted(PAYLOAD):
        digest = hashlib.sha256((root / name).read_bytes()).hexdigest()
        lines.append(digest + "  " + name + "\n")
    (root / CHECKSUMS).write_text("".join(lines), encoding="utf-8")


class FakeService:
    def __init__(self, root):
        self.root = root
        self.remote_sha = SHA
        self.image_digest = DIGEST
        self.remote_answers = None
        self.image_answers = None
        self.remote_calls = 0
        self.image_calls = 0
        self.published = False
        self.omit_download = None
        self.extra_download = None
        self.mutate_on_download = None
        self.source_overrides = {}
        self.release = self.make_release()

    def make_release(self):
        assets = []
        for number, name in enumerate(sorted(PAYLOAD | {CHECKSUMS}), 1):
            path = self.root / name
            assets.append({
                "id": number, "name": name, "size": path.stat().st_size,
                "state": "uploaded", "created_at": "2026-10-04T07:00:00Z",
                "updated_at": "2026-10-04T07:00:00Z", "download_count": 0,
                "digest": "sha256:" + hashlib.sha256(path.read_bytes()).hexdigest(),
            })
        return {
            "id": 42, "tag_name": TAG, "draft": True, "prerelease": False,
            "target_commitish": SHA, "created_at": "2026-10-04T07:00:00Z",
            "updated_at": "2026-10-04T07:00:00Z", "assets": assets,
        }

    def list_releases(self, repository):
        row = {key: self.release[key] for key in ("id", "tag_name", "draft", "prerelease")}
        return [[row]]

    def get_release(self, repository, release_id):
        return copy.deepcopy(self.release)

    def download(self, repository, tag, destination):
        for path in self.root.iterdir():
            if path.name != self.omit_download:
                shutil.copyfile(path, Path(destination) / path.name)
        if self.extra_download:
            (Path(destination) / self.extra_download).write_bytes(b"unexpected")
        if self.mutate_on_download:
            self.mutate_on_download(self.release)

    def source_file(self, repository, sha, path):
        if path in self.source_overrides:
            return self.source_overrides[path]
        if path == "buildscripts/console-asset.json":
            return json.dumps(producer_console_pin())
        if path == "go.mod":
            return (
                "module github.com/openstor/openstor\n\ngo 1.24\n\nrequire (\n"
                + "\tgithub.com/openstor/openstor-sdk/v8 " + TESTED["sdk"]["version"] + "\n"
                + "\tgithub.com/openstor/openstor-kits " + TESTED["kits"]["version"] + "\n)\n"
            )
        raise AssertionError("unexpected source_file path: " + path)

    def remote_tag_sha(self, repository, tag):
        if self.remote_answers is not None:
            answer = self.remote_answers[self.remote_calls]
            self.remote_calls += 1
            return answer
        self.remote_calls += 1
        return self.remote_sha

    def image_tag_digest(self, repository, tag):
        if self.image_answers is not None:
            answer = self.image_answers[self.image_calls]
            self.image_calls += 1
            return answer
        self.image_calls += 1
        return self.image_digest

    def publish(self, repository, tag):
        self.published = True


def producer_console_pin():
    return dict(CONSOLE, schema_version=1, archive_name="openstor-console-" + CONSOLE["version"] + ".zip", url=(
        "https://github.com/openstor/console/releases/download/"
        + CONSOLE["console_tag"] + "/openstor-console-" + CONSOLE["version"] + ".zip"
    ))


def write_producer_evidence(root, tag=TAG, source_sha=SHA):
    binaries = [root / name for name in BINARIES]
    sbom_path = builder.build_sbom(tag, source_sha, producer_console_pin(), copy.deepcopy(TESTED), root, binaries)
    subjects = binaries + [root / n for n in candidate.LEGAL_NAMES] + [sbom_path]
    builder.build_provenance(tag, source_sha, producer_console_pin(), copy.deepcopy(TESTED), root, subjects)


class CandidateTests(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory()
        self.addCleanup(self.temp.cleanup)
        self.root = Path(self.temp.name)
        self.reset_files()
        self.service = FakeService(self.root)

    def reset_files(self):
        for path in self.root.iterdir():
            path.unlink()
        for name in BINARIES:
            (self.root / name).write_bytes(("binary: " + name).encode())
        for name in ("LICENSE", "NOTICE", "CREDITS"):
            (self.root / name).write_text(name + " contents\n", encoding="utf-8")
        (self.root / "release-manifest.json").write_text(json.dumps(fixture_manifest()), encoding="utf-8")
        write_producer_evidence(self.root)
        write_checksums(self.root)

    def verify(self, publish=False):
        return candidate.verify_candidate(TAG, REPOSITORY, self.service, publish=publish)

    def test_valid_candidate_is_rechecked_and_published_unchanged(self):
        manifest = self.verify(publish=True)
        self.assertEqual(manifest, fixture_manifest())
        self.assertTrue(self.service.published)
        self.assertEqual(self.service.remote_calls, 2)
        self.assertEqual(self.service.image_calls, 2)

    def test_read_only_verification_never_publishes(self):
        self.verify()
        self.assertFalse(self.service.published)

    def test_initial_release_must_be_one_stable_draft(self):
        states = (
            {"draft": False}, {"prerelease": True}, {"draft": None}, {"prerelease": None},
        )
        for state in states:
            self.service.release.update(state)
            with self.subTest(state=state), self.assertRaises(ValueError):
                self.verify()
            self.service.release = self.service.make_release()
        self.service.list_releases = lambda repository: [[]]
        with self.assertRaisesRegex(ValueError, "exactly one"):
            self.verify()
        self.service.list_releases = lambda repository: [[
            {"id": 42, "tag_name": TAG, "draft": True, "prerelease": False},
            {"id": 43, "tag_name": TAG, "draft": True, "prerelease": False},
        ]]
        with self.assertRaisesRegex(ValueError, "exactly one"):
            self.verify()

    def test_remote_asset_inventory_is_exact_and_nonempty(self):
        mutations = []
        mutations.append(lambda assets: assets.pop())
        mutations.append(lambda assets: assets.append(dict(assets[0], id=999, name="unexpected")))
        mutations.append(lambda assets: assets.append(dict(assets[0], id=999)))
        mutations.append(lambda assets: assets[0].update(size=0))
        for mutate in mutations:
            self.service.release = self.service.make_release()
            mutate(self.service.release["assets"])
            with self.subTest(mutate=mutate), self.assertRaises(ValueError):
                self.verify()
            self.assertFalse(self.service.published)

    def test_downloaded_inventory_is_exact(self):
        self.service.omit_download = "NOTICE"
        with self.assertRaisesRegex(ValueError, "inventory"):
            self.verify()
        self.service.omit_download = None
        self.service.extra_download = "unexpected"
        with self.assertRaisesRegex(ValueError, "inventory"):
            self.verify()

    def test_checksum_file_requires_exact_complete_coverage(self):
        cases = {
            "empty": "",
            "missing": None,
            "malformed": "not a checksum\n",
            "duplicate": None,
            "unexpected": None,
        }
        for name, content in cases.items():
            self.reset_files()
            lines = (self.root / CHECKSUMS).read_text().splitlines(keepends=True)
            if name == "missing":
                content = "".join(line for line in lines if not line.endswith("  NOTICE\n"))
            elif name == "duplicate":
                content = "".join(lines) + lines[0]
            elif name == "unexpected":
                content = "".join(lines) + "d" * 64 + "  unexpected\n"
            (self.root / CHECKSUMS).write_text(content, encoding="utf-8")
            with self.subTest(case=name), self.assertRaisesRegex(ValueError, "checksum"):
                self.verify()
        self.reset_files()
        lines = (self.root / CHECKSUMS).read_text().splitlines(keepends=True)
        lines[0] = "0" * 64 + lines[0][64:]
        (self.root / CHECKSUMS).write_text("".join(lines), encoding="utf-8")
        with self.assertRaisesRegex(ValueError, "mismatch"):
            self.verify()

    def test_full_manifest_and_console_dependency_evidence_are_required(self):
        for key in ("console_asset", "tested_dependencies", "source_sha", "images"):
            self.reset_files()
            manifest = fixture_manifest()
            del manifest[key]
            (self.root / "release-manifest.json").write_text(json.dumps(manifest), encoding="utf-8")
            write_checksums(self.root)
            with self.subTest(missing=key), self.assertRaises(ValueError):
                self.verify()
        self.reset_files()
        manifest = fixture_manifest()
        manifest["console_asset"]["console_commit"] = "bad"
        (self.root / "release-manifest.json").write_text(json.dumps(manifest), encoding="utf-8")
        write_checksums(self.root)
        with self.assertRaisesRegex(ValueError, "console_commit"):
            self.verify()

    def test_remote_tag_must_resolve_to_manifest_source(self):
        self.service.remote_sha = "d" * 40
        with self.assertRaisesRegex(ValueError, "tag commit"):
            self.verify()
        self.assertFalse(self.service.published)

    def test_ghcr_tag_must_resolve_to_manifest_digest(self):
        self.service.image_digest = "sha256:" + "e" * 64
        with self.assertRaisesRegex(ValueError, "GHCR"):
            self.verify()
        self.assertFalse(self.service.published)

    def test_final_draft_state_and_assets_are_rechecked(self):
        def mutate(release):
            release["assets"][0]["updated_at"] = "2026-10-04T08:00:00Z"
        self.service.mutate_on_download = mutate
        with self.assertRaisesRegex(ValueError, "changed"):
            self.verify(publish=True)
        self.assertFalse(self.service.published)
        self.service.mutate_on_download = lambda release: release.update(draft=False)
        with self.assertRaisesRegex(ValueError, "stable draft"):
            self.verify(publish=True)
        self.assertFalse(self.service.published)

    def test_final_remote_tag_and_image_digest_are_rechecked(self):
        self.service.remote_answers = [SHA, "d" * 40]
        with self.assertRaisesRegex(ValueError, "changed"):
            self.verify(publish=True)
        self.assertFalse(self.service.published)
        self.service.remote_answers = None
        self.service.remote_calls = 0
        self.service.image_calls = 0
        self.service.image_answers = [DIGEST, "sha256:" + "e" * 64]
        with self.assertRaisesRegex(ValueError, "changed"):
            self.verify(publish=True)
        self.assertFalse(self.service.published)

    def test_sbom_and_provenance_must_be_nonempty_json_evidence(self):
        for name in (SBOM, PROVENANCE):
            self.reset_files()
            (self.root / name).write_text("{}", encoding="utf-8")
            write_checksums(self.root)
            with self.subTest(name=name), self.assertRaises(ValueError):
                self.verify()

    def test_checksum_writer_rejects_an_invalid_release_tag(self):
        before = (self.root / CHECKSUMS).read_bytes()
        for tag in ("main", TAG + "\n", "../" + TAG):
            with self.subTest(tag=tag), self.assertRaisesRegex(ValueError, "release tag"):
                candidate.write_checksums(self.root, tag)
        self.assertEqual((self.root / CHECKSUMS).read_bytes(), before)

    def test_checksum_writer_covers_every_payload_and_refuses_missing_files(self):
        candidate.write_checksums(self.root, TAG)
        entries = {}
        for line in (self.root / CHECKSUMS).read_text().splitlines():
            digest, name = line.split("  ", 1)
            entries[name] = digest
        self.assertEqual(set(entries), PAYLOAD)
        for name, digest in entries.items():
            self.assertEqual(digest, hashlib.sha256((self.root / name).read_bytes()).hexdigest())
        (self.root / "NOTICE").unlink()
        with self.assertRaisesRegex(ValueError, "inventory"):
            candidate.write_checksums(self.root, TAG)


class EvidenceBindingTests(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory()
        self.addCleanup(self.temp.cleanup)
        self.root = Path(self.temp.name)
        self.service = None
        self.reset_files()
        self.service = FakeService(self.root)

    def reset_files(self):
        for path in self.root.iterdir():
            path.unlink()
        for name in BINARIES:
            (self.root / name).write_bytes(("binary: " + name).encode())
        for name in ("LICENSE", "NOTICE", "CREDITS"):
            (self.root / name).write_text(name + " contents\n", encoding="utf-8")
        (self.root / "release-manifest.json").write_text(json.dumps(fixture_manifest()), encoding="utf-8")
        write_producer_evidence(self.root)
        write_checksums(self.root)

    def verify(self, publish=False):
        return candidate.verify_candidate(TAG, REPOSITORY, self.service, publish=publish)

    def test_sbom_must_bind_binary_names_and_digests(self):
        mutations = []
        # wrong binary checksum in SBOM
        sbom = json.loads((self.root / SBOM).read_text())
        sbom["files"][0]["checksums"] = [{"algorithm": "SHA256", "checksumValue": "0" * 64}]
        (self.root / SBOM).write_text(json.dumps(sbom))
        write_checksums(self.root)
        with self.assertRaisesRegex(ValueError, "SBOM binary digest"):
            self.verify()
        self.assertFalse(self.service.published)

        self.reset_files()
        sbom = json.loads((self.root / SBOM).read_text())
        sbom["files"] = [f for f in sbom["files"] if "windows" not in f["fileName"]]
        (self.root / SBOM).write_text(json.dumps(sbom))
        write_checksums(self.root)
        with self.assertRaisesRegex(ValueError, "cover every server binary"):
            self.verify()

        self.reset_files()
        sbom = json.loads((self.root / SBOM).read_text())
        sbom["packages"] = []
        (self.root / SBOM).write_text(json.dumps(sbom))
        write_checksums(self.root)
        with self.assertRaisesRegex(ValueError, "SBOM"):
            self.verify()

        self.reset_files()
        sbom = json.loads((self.root / SBOM).read_text())
        sbom["name"] = "openstor-other"
        (self.root / SBOM).write_text(json.dumps(sbom))
        write_checksums(self.root)
        with self.assertRaisesRegex(ValueError, "SBOM"):
            self.verify()

    def test_sbom_must_bind_pinned_console_and_tested_libraries(self):
        self.reset_files()
        sbom = json.loads((self.root / SBOM).read_text())
        for p in sbom["packages"]:
            if p["name"] == "openstor-console":
                p["versionInfo"] = "v0.0.0-wrong"
        (self.root / SBOM).write_text(json.dumps(sbom))
        write_checksums(self.root)
        with self.assertRaisesRegex(ValueError, "Console package does not match"):
            self.verify()

        self.reset_files()
        sbom = json.loads((self.root / SBOM).read_text())
        sbom["packages"] = [p for p in sbom["packages"] if p.get("versionInfo") != TESTED["kits"]["version"]]
        (self.root / SBOM).write_text(json.dumps(sbom))
        write_checksums(self.root)
        with self.assertRaisesRegex(ValueError, "package inventory"):
            self.verify()

    def test_provenance_must_bind_tag_source_console_and_subjects(self):
        self.reset_files()
        prov = json.loads((self.root / PROVENANCE).read_text())
        prov["predicate"]["buildDefinition"]["externalParameters"]["tag"] = "RELEASE.2026-10-05T07-00-00Z"
        (self.root / PROVENANCE).write_text(json.dumps(prov))
        write_checksums(self.root)
        with self.assertRaisesRegex(ValueError, "provenance tag"):
            self.verify()

        self.reset_files()
        prov = json.loads((self.root / PROVENANCE).read_text())
        prov["predicate"]["buildDefinition"]["resolvedDependencies"][0]["digest"]["gitCommit"] = "f" * 40
        (self.root / PROVENANCE).write_text(json.dumps(prov))
        write_checksums(self.root)
        with self.assertRaisesRegex(ValueError, "provenance dependency digest mismatch"):
            self.verify()

        self.reset_files()
        prov = json.loads((self.root / PROVENANCE).read_text())
        prov["predicate"]["buildDefinition"]["resolvedDependencies"][1]["digest"]["sha256"] = "f" * 64
        (self.root / PROVENANCE).write_text(json.dumps(prov))
        write_checksums(self.root)
        with self.assertRaisesRegex(ValueError, "provenance dependency digest mismatch"):
            self.verify()

        for mutator, pattern in (
            (lambda p: p.update(subject=p["subject"][:-1]), "subject inventory"),
            (lambda p: p["subject"][0]["digest"].update(sha256="0" * 64), "subject digest"),
        ):
            self.reset_files()
            prov = json.loads((self.root / PROVENANCE).read_text())
            mutator(prov)
            (self.root / PROVENANCE).write_text(json.dumps(prov))
            write_checksums(self.root)
            with self.subTest(pattern=pattern), self.assertRaisesRegex(ValueError, pattern):
                self.verify()
            self.assertFalse(self.service.published)

    def test_builder_sbom_is_spdx23_compliant(self):
        with tempfile.TemporaryDirectory() as temp:
            root = Path(temp)
            for name in BINARIES:
                (root / name).write_bytes(b"content-" + name.encode())
            for name in candidate.LEGAL_NAMES:
                (root / name).write_text(name + " legal\n")
            write_producer_evidence(root)
            sbom = json.loads((root / SBOM).read_text())
            for pkg in sbom["packages"]:
                self.assertIs(pkg["filesAnalyzed"], False)
                if pkg["filesAnalyzed"] is False and "packageVerificationCode" in pkg:
                    self.fail("filesAnalyzed=false must not carry packageVerificationCode")
            self.assertTrue(sbom["documentNamespace"].startswith("https://"))
            self.assertEqual(urlsplit(sbom["documentNamespace"]).fragment, "", "SPDX 2.3 namespace must not contain a fragment identifier")
            self.assertEqual(len(sbom["files"]), 4)
            for row in sbom["files"]:
                algs = {c["algorithm"] for c in row["checksums"]}
                self.assertEqual(algs, {"SHA1", "SHA256"})
                for c in row["checksums"]:
                    self.assertRegex(c["checksumValue"], r"^[0-9a-f]{40}$" if c["algorithm"] == "SHA1" else r"^[0-9a-f]{64}$")


class StrictIdentityBindingTests(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory()
        self.addCleanup(self.temp.cleanup)
        self.root = Path(self.temp.name)
        self.service = None
        self.reset_files()
        self.service = FakeService(self.root)

    def reset_files(self):
        for p in self.root.iterdir():
            p.unlink()
        for name in BINARIES:
            (self.root / name).write_bytes(("binary: " + name).encode())
        for name in ("LICENSE", "NOTICE", "CREDITS"):
            (self.root / name).write_text(name + " contents\n", encoding="utf-8")
        (self.root / "release-manifest.json").write_text(json.dumps(fixture_manifest()), encoding="utf-8")
        write_producer_evidence(self.root)
        write_checksums(self.root)

    def test_control_passes_and_mutations_are_rejected(self):
        self.assertEqual(self.service.published, False)
        self.reset_files()
        self.service = FakeService(self.root)
        candidate.verify_candidate(TAG, REPOSITORY, self.service, publish=False)
        self.assertFalse(self.service.published)

        def mutate_sbom(fn):
            self.reset_files()
            sbom = json.loads((self.root / SBOM).read_text())
            fn(sbom)
            (self.root / SBOM).write_text(json.dumps(sbom))
            write_checksums(self.root)
            with self.assertRaises(ValueError):
                candidate.verify_candidate(TAG, REPOSITORY, self.service, publish=False)

        def rename_sdk(sbom):
            for pkg in sbom["packages"]:
                if "sdk" in pkg.get("name", ""):
                    pkg["name"] = "example.invalid/not-the-sdk"
        mutate_sbom(rename_sdk)

        def zero_console_checksum(sbom):
            for pkg in sbom["packages"]:
                if pkg["name"] == "openstor-console":
                    pkg["checksums"][0]["checksumValue"] = "0" * 64
                    pkg["externalRefs"][0]["referenceLocator"] = "git+https://example.invalid/x@y"
        mutate_sbom(zero_console_checksum)

        def wrong_server_version(sbom):
            for pkg in sbom["packages"]:
                if pkg["name"] == "openstor":
                    pkg["versionInfo"] = "RELEASE.1970-01-01T00-00-00Z"
        mutate_sbom(wrong_server_version)

        def duplicate_console(sbom):
            sbom["packages"].append(dict(sbom["packages"][1]))
        mutate_sbom(duplicate_console)

        # Provenance mutations.
        for mode in ("remove_libraries", "unrelated_uris", "wrong_digest", "duplicate_uri"):
            self.reset_files()
            prov = json.loads((self.root / PROVENANCE).read_text())
            deps = prov["predicate"]["buildDefinition"]["resolvedDependencies"]
            if mode == "remove_libraries":
                prov["predicate"]["buildDefinition"]["resolvedDependencies"] = [d for d in deps if not d["uri"].startswith("go:")]
            elif mode == "unrelated_uris":
                for d in deps:
                    d["uri"] = "https://example.invalid/" + str(len(d["uri"]))
            elif mode == "wrong_digest":
                deps[0]["digest"]["gitCommit"] = "e" * 40
            elif mode == "duplicate_uri":
                deps.append(dict(deps[0]))
            (self.root / PROVENANCE).write_text(json.dumps(prov))
            write_checksums(self.root)
            with self.subTest(mode=mode), self.assertRaises(ValueError):
                candidate.verify_candidate(TAG, REPOSITORY, self.service, publish=False)


class SBOMExactIdentityAndRelationshipTests(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory()
        self.addCleanup(self.temp.cleanup)
        self.root = Path(self.temp.name)
        self.service = None
        self.reset_files()
        self.service = FakeService(self.root)

    def reset_files(self):
        for p in self.root.iterdir():
            p.unlink()
        for name in BINARIES:
            (self.root / name).write_bytes(("binary: " + name).encode())
        for name in ("LICENSE", "NOTICE", "CREDITS"):
            (self.root / name).write_text(name + " contents\n", encoding="utf-8")
        (self.root / "release-manifest.json").write_text(json.dumps(fixture_manifest()), encoding="utf-8")
        write_producer_evidence(self.root)
        write_checksums(self.root)

    def _mutate_rebind_and_verify(self, mutate):
        self.reset_files()
        sbom_path = self.root / SBOM
        sbom = json.loads(sbom_path.read_text())
        mutate(sbom)
        sbom_path.write_text(json.dumps(sbom), encoding="utf-8")
        prov_path = self.root / PROVENANCE
        prov = json.loads(prov_path.read_text())
        sbom_sha = hashlib.sha256(sbom_path.read_bytes()).hexdigest()
        rebound = False
        for row in prov["subject"]:
            if row["name"] == candidate.sbom_name(TAG):
                row["digest"]["sha256"] = sbom_sha
                rebound = True
        self.assertTrue(rebound)
        prov_path.write_text(json.dumps(prov), encoding="utf-8")
        write_checksums(self.root)
        return candidate.verify_downloaded_candidate(self.root, TAG, REPOSITORY, SHA)

    def test_control_real_producer_evidence_passes_full_verification(self):
        self.reset_files()
        manifest = candidate.verify_downloaded_candidate(self.root, TAG, REPOSITORY, SHA)
        self.assertEqual(manifest["tested_dependencies"], TESTED)

    def test_forged_package_spdxids_and_download_locations_are_rejected_even_when_rebound(self):
        def forge_spdxids(sbom):
            for idx, pkg in enumerate(sbom["packages"]):
                pkg["SPDXID"] = f"SPDXRef-Forged-{idx}"
        for mode, mut in (
            ("spdxids", forge_spdxids),
            ("server_download", lambda s: [p.update(downloadLocation="https://example.invalid/not-openstor") for p in s["packages"] if p["name"] == "openstor"]),
            ("library_download", lambda s: [p.update(downloadLocation="https://example.invalid/not-a-library") for p in s["packages"] if p["name"].startswith("github.com/openstor/openstor-")]),
            ("file_spdxid", lambda s: s["files"][0].update(SPDXID="SPDXRef-File-forged")),
        ):
            with self.subTest(mode=mode):
                with self.assertRaises(ValueError):
                    self._mutate_rebind_and_verify(mut)

    def test_dangling_or_noncanonical_relationships_are_rejected_even_when_rebound(self):
        for mode, mut in (
            ("dangling", lambda s: s["relationships"].append({"spdxElementId": "SPDXRef-Package-openstor", "relatedSpdxElement": "SPDXRef-Package-ghost", "relationshipType": "DEPENDS_ON"})),
            ("remove_dep", lambda s: s.update(relationships=[r for r in s["relationships"] if not (r["relationshipType"] == "DEPENDS_ON" and "console" in r["relatedSpdxElement"])])),
            ("forged_doc_spdxid", lambda s: s.update(SPDXID="SPDXRef-DOCUMENT-FORGED")),
            ("dup_relationship", lambda s: s["relationships"].append(dict(s["relationships"][0]))),
        ):
            with self.subTest(mode=mode):
                with self.assertRaises(ValueError):
                    self._mutate_rebind_and_verify(mut)


class FullSBOMProvenanceFieldBindingTests(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory()
        self.addCleanup(self.temp.cleanup)
        self.root = Path(self.temp.name)
        self.reset_files()
        self.service = FakeService(self.root)

    def reset_files(self):
        for p in self.root.iterdir():
            p.unlink()
        for name in BINARIES:
            (self.root / name).write_bytes(("binary: " + name).encode())
        for name in ("LICENSE", "NOTICE", "CREDITS"):
            (self.root / name).write_text(name + " contents\n", encoding="utf-8")
        (self.root / "release-manifest.json").write_text(json.dumps(fixture_manifest()), encoding="utf-8")
        write_producer_evidence(self.root)
        write_checksums(self.root)

    def mutate_sbom_rebound(self, fn):
        self.reset_files()
        sbom_path = self.root / SBOM
        sbom = json.loads(sbom_path.read_text())
        fn(sbom)
        sbom_path.write_text(json.dumps(sbom), encoding="utf-8")
        prov_path = self.root / PROVENANCE
        prov = json.loads(prov_path.read_text())
        sha = hashlib.sha256(sbom_path.read_bytes()).hexdigest()
        for row in prov["subject"]:
            if row["name"] == candidate.sbom_name(TAG):
                row["digest"]["sha256"] = sha
        prov_path.write_text(json.dumps(prov), encoding="utf-8")
        write_checksums(self.root)
        return candidate.verify_downloaded_candidate(self.root, TAG, REPOSITORY, SHA)

    def mutate_prov(self, fn):
        self.reset_files()
        prov_path = self.root / PROVENANCE
        prov = json.loads(prov_path.read_text())
        fn(prov)
        prov_path.write_text(json.dumps(prov), encoding="utf-8")
        write_checksums(self.root)
        return candidate.verify_downloaded_candidate(self.root, TAG, REPOSITORY, SHA)

    def test_control_passes_offline_full_verification(self):
        self.assertIsInstance(self.mutate_sbom_rebound(lambda s: None), dict)

    def test_extra_or_wrong_checksums_refs_licenses_doc_fields_all_rejected(self):
        def extra_checksum(sbom):
            for p in sbom["packages"]:
                if p["name"] == "openstor-console":
                    p["checksums"].append({"algorithm": "SHA1", "checksumValue": "0" * 40})
        def non_vcs_ref(sbom):
            for p in sbom["packages"]:
                if p["name"] == "openstor-console":
                    p["externalRefs"].append({"referenceCategory": "PACKAGE-MANAGER", "referenceType": "purl",
                                               "referenceLocator": "pkg:npm/evil@1.0.0"})
        def server_sums(sbom):
            for p in sbom["packages"]:
                if p["name"] == "openstor":
                    p["checksums"] = [{"algorithm": "SHA256", "checksumValue": "0" * 64}]
        for name, fn in (
            ("extra_checksum", extra_checksum),
            ("non_vcs_ref", non_vcs_ref),
            ("server_sums", server_sums),
            ("license_changed", lambda s: s["packages"][0].update(licenseConcluded="MIT")),
            ("console_license_changed", lambda s: s["packages"][1].update(licenseDeclared="MIT")),
            ("namespace_changed", lambda s: s.update(documentNamespace="https://example.invalid/ns")),
            ("data_license", lambda s: s.update(dataLicense="MIT")),
            ("top_annotations", lambda s: s.update(annotations=[{"comment": "forged"}])),
            ("top_hasFiles", lambda s: s.update(hasFiles=True)),
            ("creation_creator", lambda s: s["creationInfo"].update(creators=["Person: attacker"])),
            ("creation_extra", lambda s: s["creationInfo"].update(comment="x")),
            ("creation_format", lambda s: s["creationInfo"].update(created="yesterday")),
            ("creation_impossible_date", lambda s: s["creationInfo"].update(created="2026-13-99T07:00:00Z")),
            ("creation_impossible_clock", lambda s: s["creationInfo"].update(created="2026-02-30T25:61:61Z")),
            ("sha1_wrong", lambda s: s["files"][0]["checksums"][0].update(checksumValue="0" * 40)),
            ("file_extra_key", lambda s: s["files"][0].update(comment="extra")),
            ("file_no_dot_slash", lambda s: s["files"][0].update(fileName=s["files"][0]["fileName"].removeprefix("./"))),
            ("pkg_supplier", lambda s: s["packages"][0].update(supplier="Organization: evil")),
            ("pkg_purl_extra", lambda s: s["packages"][0].update(purl="pkg:generic/evil")),
            ("pkg_extra_checksum_key", lambda s: s["packages"][1]["checksums"][0].update(comment="x")),
            ("rel_extra_key", lambda s: s["relationships"][0].update(comment="x")),
        ):
            with self.subTest(case=name), self.assertRaises(ValueError):
                self.mutate_sbom_rebound(fn)

    def test_provenance_descriptive_and_extra_fields_rejected(self):
        bd = lambda p: p["predicate"]["buildDefinition"]
        for name, fn in (
            ("repository_wrong", lambda p: bd(p)["externalParameters"].update(repository="https://github.com/evil/fork")),
            ("external_param_extra", lambda p: bd(p)["externalParameters"].update(pr="12")),
            ("buildType_wrong", lambda p: bd(p).update(buildType="https://example.invalid/buildtype")),
            ("internalParameters_extra", lambda p: bd(p).update(internalParameters={})),
            ("builder_id_wrong", lambda p: p["predicate"]["runDetails"]["builder"].update(id="https://evil/builder")),
            ("builder_extra", lambda p: p["predicate"]["runDetails"]["builder"].update(name="x")),
            ("runDetails_extra", lambda p: p["predicate"]["runDetails"].update(metadata="x")),
            ("predicate_extra", lambda p: p["predicate"].update(extra=1)),
            ("top_extra", lambda p: p.update(extraTop=True)),
            ("dep_extra_key", lambda p: bd(p)["resolvedDependencies"][0].update(scope="build")),
            ("subject_extra_digest", lambda p: p["subject"][0]["digest"].update(sha512="f" * 128)),
            ("subject_extra_key", lambda p: p["subject"][0].update(annotations="x")),
        ):
            with self.subTest(case=name), self.assertRaises(ValueError):
                self.mutate_prov(fn)


class SourcePinAnchoringTests(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory()
        self.addCleanup(self.temp.cleanup)
        self.root = Path(self.temp.name)
        EvidenceBindingTests.reset_files(self)
        self.service = FakeService(self.root)
        self.service.source_overrides = {}

    def reset_files(self):
        EvidenceBindingTests.reset_files(self)

    def verify(self, publish=False):
        return candidate.verify_candidate(TAG, REPOSITORY, self.service, publish=publish)

    def test_matching_source_pins_pass(self):
        manifest = self.verify(publish=True)
        self.assertEqual(manifest["tested_dependencies"], TESTED)
        self.assertTrue(self.service.published)

    def test_mismatched_source_console_pin_at_tag_commit_rejected_before_publish(self):
        bad = producer_console_pin()
        bad["sha256"] = "0" * 64
        self.service.source_overrides["buildscripts/console-asset.json"] = json.dumps(bad)
        with self.assertRaisesRegex(ValueError, "console-asset.json|console_asset"):
            self.verify(publish=True)
        self.assertFalse(self.service.published)

    def test_noncanonical_source_console_pin_variants_rejected_before_publish(self):
        base_pin = producer_console_pin()
        variants = {
            "wrong_url": dict(base_pin, url="https://example.invalid/not-canonical.zip"),
            "bad_schema_version": dict(base_pin, schema_version=2),
            "extra_key": dict(base_pin, unexpected_extra=None),
            "missing_archive_name": {k: v for k, v in base_pin.items() if k != "archive_name"},
        }
        for name, pin in variants.items():
            with self.subTest(variant=name):
                self.reset_files()
                self.service = FakeService(self.root)
                self.service.source_overrides = {}
                self.service.source_overrides["buildscripts/console-asset.json"] = json.dumps(pin)
                with self.assertRaisesRegex(ValueError, "console-asset.json|console_asset"):
                    self.verify(publish=True)
                self.assertFalse(self.service.published)

    def test_source_pin_itself_passes_canonical_validate_pin(self):
        fc = self._fc_module()
        fc.validate_pin(producer_console_pin())

    def _fc_module(self):
        import importlib.util
        from pathlib import Path as P
        spec = importlib.util.spec_from_file_location("fc_validate_test", P(__file__).resolve().parent / "fetch-console-asset.py")
        mod = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(mod)
        return mod

    def test_mismatched_source_go_mod_at_tag_commit_rejected_before_publish(self):
        bad_mod = self.service.source_file(REPOSITORY, SHA, "go.mod").replace(
            TESTED["kits"]["version"], "v0.0.0-20260101000000-000000000000"
        )
        self.service.source_overrides["go.mod"] = bad_mod
        with self.assertRaisesRegex(ValueError, "tested_dependencies"):
            self.verify(publish=True)
        self.assertFalse(self.service.published)


class ConsoleAssetManifestGuardTests(unittest.TestCase):
    def test_console_asset_repository_rejects_dot_segments(self):
        for key in ("source_repository", "console_repository"):
            bad = dict(CONSOLE)
            bad[key] = "../evil"
            with self.subTest(key=key), self.assertRaises(ValueError):
                candidate.promotion.validate_console_asset(bad)


class BuilderPublisherChainTests(unittest.TestCase):
    """End-to-end offline chain: build_release -> promotion --write-manifest
    -> release-candidate --write-checksums -> verify_downloaded_candidate."""

    def test_full_pipeline_chain_succeeds_offline_and_detects_drift(self):
        tag = "RELEASE.2026-12-30T10-00-00Z"
        sha = "a" * 40
        digest = "sha256:" + "b" * 64
        with tempfile.TemporaryDirectory() as temp:
            root = Path(temp)
            src = root / "src"
            src.mkdir()
            for cmd in (["git", "init", "-q"], ["git", "config", "user.email", "t@example.com"],
                        ["git", "config", "user.name", "t"]):
                subprocess.run(cmd, cwd=src, check=True)
            for name in candidate.LEGAL_NAMES:
                (src / name).write_text(name + " legal\n")
            (src / "buildscripts").mkdir()
            (src / "internal/console/web/static").mkdir(parents=True)
            (src / "internal/console/web").mkdir(parents=True, exist_ok=True)

            # Minimal valid pinned Console archive with all REQUIRED_MEMBERS.
            entries = {m: ("content of " + m).encode() for m in sorted(builder.console_fetch.REQUIRED_MEMBERS)}
            import io
            import zipfile
            buf = io.BytesIO()
            with zipfile.ZipFile(buf, "w") as zf:
                for name, data in entries.items():
                    zf.writestr(name, data)
            zip_bytes = buf.getvalue()
            zip_sha = hashlib.sha256(zip_bytes).hexdigest()
            archive_path = root / ("openstor-console-" + CONSOLE["version"] + ".zip")
            archive_path.write_bytes(zip_bytes)
            pin = {
                "schema_version": 1, "version": CONSOLE["version"],
                "url": "https://github.com/openstor/console/releases/download/" + CONSOLE["console_tag"] + "/openstor-console-" + CONSOLE["version"] + ".zip",
                "sha256": zip_sha,
                "source_repository": CONSOLE["source_repository"], "source_tag": CONSOLE["source_tag"],
                "source_commit": CONSOLE["source_commit"],
                "console_repository": "openstor/console", "console_tag": CONSOLE["console_tag"],
                "console_commit": CONSOLE["console_commit"],
                "archive_name": "openstor-console-" + CONSOLE["version"] + ".zip",
            }
            (src / "buildscripts/console-asset.json").write_text(json.dumps(pin), encoding="utf-8")
            with zipfile.ZipFile(archive_path) as zf:
                zf.extractall(src / "internal/console/web/static")
            (src / "internal/console/web/asset_identity.go").write_bytes(builder.console_fetch.identity_bytes(pin))

            subprocess.run(["git", "add", "."], cwd=src, check=True)
            subprocess.run(["git", "commit", "-qm", "init"], cwd=src, check=True)

            real_run = subprocess.run

            def fake_go_run(cmd, **kwargs):
                if cmd and cmd[0] == "go":
                    if len(cmd) > 1 and cmd[1] == "run":
                        return subprocess.CompletedProcess(cmd, 0, stdout="-X openstor.version=test", stderr="")
                    if len(cmd) > 1 and cmd[1] == "build":
                        out = Path(cmd[cmd.index("-o") + 1])
                        out.write_bytes(b"fake binary for " + cmd[-2].encode() + b" " + cmd[-1].encode())
                        return subprocess.CompletedProcess(cmd, 0, stdout="", stderr="")
                    raise AssertionError("unexpected go command: " + repr(cmd))
                return real_run(cmd, **kwargs)

            sha = real_run(["git", "rev-parse", "HEAD"], cwd=src, check=True, capture_output=True, text=True).stdout.strip()
            out = root / "build-out"
            with patch.object(builder.subprocess, "run", side_effect=fake_go_run), \
                 patch.object(builder.preflight, "library_pins", return_value=copy.deepcopy(TESTED)):
                initial_manifest = builder.build_release(tag, out, source=src, console_archive=archive_path)
            self.assertEqual(initial_manifest["images"], [])
            self.assertEqual(initial_manifest["tested_dependencies"], TESTED)

            # Run the real promotion CLI and candidate checksum CLI as CI does.
            with patch("sys.argv", ["release-promotion.py", tag, "--write-manifest", str(out / "release-manifest.json"),
                                     "--source-sha", sha, "--repository", REPOSITORY, "--digest", digest]):
                rc = promotion_mod.main()
            self.assertEqual(rc, 0)
            with patch("sys.argv", ["release-candidate.py", tag, "--write-checksums", str(out)]):
                self.assertEqual(candidate.main(), 0)

            download_dir = root / "downloaded"
            download_dir.mkdir()
            for p in out.iterdir():
                shutil.copyfile(p, download_dir / p.name)
            manifest = candidate.verify_downloaded_candidate(download_dir, tag, REPOSITORY, sha)
            self.assertEqual(manifest["images"], [{"repository": "ghcr.io/openstor/openstor", "digest": digest}])

            # Tampering a binary after checksum generation must be caught.
            (download_dir / candidate.BINARY_NAMES[0]).write_bytes(b"tampered")
            with self.assertRaisesRegex(ValueError, "checksum"):
                candidate.verify_downloaded_candidate(download_dir, tag, REPOSITORY, sha)


class ImageDigestTests(unittest.TestCase):
    def test_resolve_image_digest_accepts_valid_manifest_digest(self):
        with patch.object(candidate, "command_json", return_value={"digest": DIGEST, "mediaType": "application/vnd.oci.image.index.v1+json"}):
            self.assertEqual(candidate.resolve_image_digest(REPOSITORY, TAG), DIGEST)

    def test_resolve_image_digest_rejects_malformed_outputs(self):
        for payload in ({}, {"digest": None}, {"digest": "sha256:short"}, {"digest": "sha256:" + "B" * 64}, ["digest"], "str"):
            with self.subTest(payload=payload), patch.object(candidate, "command_json", return_value=payload), self.assertRaises(ValueError):
                candidate.resolve_image_digest(REPOSITORY, TAG)


class RepositoryValidationTests(unittest.TestCase):
    def test_image_repository_rejects_dot_segments_and_non_canonical(self):
        for repo in ("openstor/./openstor", "openstor/../openstor", "./openstor", "openstor/openstor/extra", "openstor//openstor"):
            with self.subTest(repo=repo), self.assertRaises(ValueError):
                promotion_mod.image_repository(repo)
        self.assertEqual(promotion_mod.image_repository("OpenStor/OpenStor"), "ghcr.io/openstor/openstor")


class PublisherWorkflowTests(unittest.TestCase):
    def test_workflow_executes_the_server_verifier_and_preserves_failure(self):
        workflow = (ROOT / ".github/workflows/publish-release.yml").read_text(encoding="utf-8")
        block = workflow.split("      - name: Verify the unchanged server candidate and publish it\n", 1)[1]
        shell = textwrap.dedent(block.split("        run: |\n", 1)[1].split("      - ", 1)[0])
        with tempfile.TemporaryDirectory() as temp:
            root = Path(temp)
            scripts = root / "buildscripts"
            scripts.mkdir()
            log = root / "calls.json"
            (scripts / "release-candidate.py").write_text(
                "import json, os, sys\n"
                "json.dump({'argv': sys.argv[1:], 'repository': os.environ['GITHUB_REPOSITORY'],"
                " 'tag': os.environ['RELEASE_TAG']}, open(os.environ['CALL_LOG'], 'w'))\n"
                "sys.exit(int(os.environ.get('STUB_EXIT', '0')))\n",
                encoding="utf-8",
            )
            env = dict(os.environ, GITHUB_REPOSITORY=REPOSITORY, RELEASE_TAG=TAG,
                       CALL_LOG=str(log), PYTHONDONTWRITEBYTECODE="1")
            for code in (0, 17):
                env["STUB_EXIT"] = str(code)
                result = subprocess.run(["bash", "-c", shell], cwd=root, env=env,
                                        capture_output=True, text=True, timeout=10)
                self.assertEqual(result.returncode, code, result.stdout + result.stderr)
                self.assertEqual(json.loads(log.read_text()), {
                    "argv": [TAG, "--repository", REPOSITORY, "--publish"],
                    "repository": REPOSITORY, "tag": TAG,
                })


    def test_workflow_is_manual_main_only_pinned_and_has_no_build_side_effects(self):
        workflow = (ROOT / ".github/workflows/publish-release.yml").read_text(encoding="utf-8")
        self.assertIn("  workflow_dispatch:\n", workflow)
        for event in ("push:", "pull_request:", "workflow_call:", "workflow_run:"):
            self.assertNotRegex(workflow, rf"(?m)^  {re.escape(event)}$")
        self.assertIn("\npermissions:\n  contents: write\n  packages: read\n", workflow)
        self.assertNotIn("packages: write", workflow)
        self.assertIn("    if: github.ref == 'refs/heads/main'", workflow)
        # Exactly one checkout, pinned to the dispatched commit, never moving main or tag refs.
        self.assertEqual(len(re.findall(r"(?m)^\s+- uses: actions/checkout@", workflow)), 1)
        self.assertIn("          ref: ${{ github.sha }}\n", workflow)
        for mutation in ("go build", "docker/build-push-action", "release upload", "release create", "--latest"):
            self.assertNotIn(mutation, workflow)


class RemoteTagTests(unittest.TestCase):
    def response(self, text):
        return subprocess.CompletedProcess([], 0, text, "")

    def test_lightweight_and_annotated_tags_resolve_to_commits(self):
        lightweight = SHA + "\trefs/tags/" + TAG + "\n"
        with patch.object(candidate.subprocess, "run", return_value=self.response(lightweight)):
            self.assertEqual(candidate.resolve_remote_tag(REPOSITORY, TAG), SHA)
        annotated = (
            "c" * 40 + "\trefs/tags/" + TAG + "\n"
            + SHA + "\trefs/tags/" + TAG + "^{}\n"
        )
        with patch.object(candidate.subprocess, "run", return_value=self.response(annotated)):
            self.assertEqual(candidate.resolve_remote_tag(REPOSITORY, TAG), SHA)

    def test_missing_malformed_or_ambiguous_tag_fails_closed(self):
        rows = (
            "",
            "not a git row\n",
            SHA + "\trefs/tags/" + TAG + "\n" + SHA + "\trefs/tags/other^{}\n",
        )
        for text in rows:
            with self.subTest(text=text), patch.object(
                candidate.subprocess, "run", return_value=self.response(text)
            ), self.assertRaises(ValueError):
                candidate.resolve_remote_tag(REPOSITORY, TAG)


if __name__ == "__main__":
    unittest.main()
