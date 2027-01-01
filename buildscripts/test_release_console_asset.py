"""Hermetic tests for pinned Console static asset validation."""
import importlib.util
import io
import json
import os
from pathlib import Path
import sys
import tempfile
import unittest
from unittest.mock import patch
import urllib.error
import zipfile

ROOT = Path(__file__).resolve().parents[1]
SCRIPT = ROOT / "buildscripts/fetch-console-asset.py"
SPEC = importlib.util.spec_from_file_location("fetch_console_asset", SCRIPT)
asset = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(asset)

UPSTREAM_COMMIT = "dea797f2e4e38a1295a9612aef96d7b9d3dacda7"
CONSOLE_COMMIT = "5ca742483863fcd11f806659152a427e410649fb"
LEGAL_ENTRIES = {
    "index.html": b"<html>ok</html>",
    "assets/app.js": b"js",
    "LICENSE": b"Apache",
    "NOTICE": b"notice",
    "CREDITS": b"credits",
    "provenance.json": b'{"schemaVersion": 1}',
    "sbom.json": b'{"bomFormat": "CycloneDX"}',
    "THIRD_PARTY_NOTICES.txt": b"notices",
    "licenses/Archivo-OFL.txt": b"ofl archivo",
    "licenses/Geist-OFL.txt": b"ofl geist",
    "licenses/Geist-Mono-OFL.txt": b"ofl geist mono",
}


def make_zip(entries, symlink=None):
    buffer = io.BytesIO()
    with zipfile.ZipFile(buffer, "w") as archive:
        rows = entries.items() if isinstance(entries, dict) else entries
        for name, data in rows:
            archive.writestr(name, data)
        if symlink:
            info = zipfile.ZipInfo(symlink)
            info.external_attr = (0o120777 << 16)
            archive.writestr(info, "target")
    return buffer.getvalue()


class Response:
    def __init__(self, data, status=200):
        self.data = data
        self.status = status

    def __enter__(self):
        return self

    def __exit__(self, *args):
        return None

    def read(self, limit=-1):
        return self.data[:limit]


class ConsoleAssetTests(unittest.TestCase):
    def pin(self, data):
        return {
            "schema_version": 1,
            "version": "v0.1.52-openstor.1",
            "url": "https://github.com/openstor/console/releases/download/v0.1.52-openstor.1/openstor-console-v0.1.52-openstor.1.zip",
            "sha256": asset.sha256_bytes(data),
            "source_repository": "rustfs/console",
            "source_tag": "v0.1.52",
            "source_commit": UPSTREAM_COMMIT,
            "console_repository": "openstor/console",
            "console_tag": "v0.1.52-openstor.1",
            "console_commit": CONSOLE_COMMIT,
            "archive_name": "openstor-console-v0.1.52-openstor.1.zip",
        }

    def write_pin(self, root, pin):
        path = root / "pin.json"
        path.write_text(json.dumps(pin), encoding="utf-8")
        return path

    def test_valid_archive_extracts_and_generates_both_source_identities(self):
        data = make_zip(LEGAL_ENTRIES)
        with tempfile.TemporaryDirectory() as temp:
            root = Path(temp)
            pin = self.pin(data)
            out, go = root / "static", root / "identity.go"
            asset.extract_archive(data, out, go, pin)
            for name, content in LEGAL_ENTRIES.items():
                self.assertEqual((out / name).read_bytes(), content)
            identity = go.read_text(encoding="utf-8")
            assignments = {}
            for line in identity.splitlines():
                if not line.startswith("\t") or "=" not in line:
                    continue
                key, _, val = line.strip().partition("=")
                assignments[key.strip()] = json.loads(val.strip())
            self.assertEqual(assignments, {
                "AssetVersion": "v0.1.52-openstor.1",
                "AssetSHA256": pin["sha256"],
                "SourceRepository": "rustfs/console",
                "SourceTag": "v0.1.52",
                "SourceCommit": UPSTREAM_COMMIT,
                "ConsoleRepository": "openstor/console",
                "ConsoleTag": "v0.1.52-openstor.1",
                "ConsoleCommit": CONSOLE_COMMIT,
            })

    def test_pin_rejects_non_integer_schema_and_missing_openstor_identity(self):
        data = make_zip(LEGAL_ENTRIES)
        with tempfile.TemporaryDirectory() as temp:
            root = Path(temp)
            for schema in (True, 1.0, "1", None):
                pin = self.pin(data)
                pin["schema_version"] = schema
                with self.subTest(schema=schema), self.assertRaisesRegex(ValueError, "schema"):
                    asset.load_pin(self.write_pin(root, pin))
            for key in ("console_repository", "console_tag", "console_commit"):
                pin = self.pin(data)
                del pin[key]
                with self.subTest(missing=key), self.assertRaisesRegex(ValueError, "schema"):
                    asset.load_pin(self.write_pin(root, pin))

    def test_pin_rejects_malformed_console_repository_tag_and_commit(self):
        data = make_zip(LEGAL_ENTRIES)
        cases = {
            "console_repository": ("", "https://github.com/openstor/console", "rustfs/console"),
            "console_tag": ("", "v0.1.52", "other"),
            "console_commit": ("", "A" * 40, "0" * 40),
        }
        with tempfile.TemporaryDirectory() as temp:
            for key, values in cases.items():
                for value in values:
                    pin = self.pin(data)
                    pin[key] = value
                    with self.subTest(key=key, value=value), self.assertRaisesRegex(ValueError, key):
                        asset.load_pin(self.write_pin(Path(temp), pin))

    def test_bad_sha_is_rejected_before_extract(self):
        data = make_zip(LEGAL_ENTRIES)
        pin = self.pin(data)
        pin["sha256"] = "0" * 64
        with tempfile.TemporaryDirectory() as temp:
            local = Path(temp) / "asset.zip"
            local.write_bytes(data)
            with self.assertRaisesRegex(ValueError, "SHA-256"):
                asset.read_asset(pin, local)

    def test_http_errors_and_oversized_downloads_fail_closed(self):
        data = make_zip(LEGAL_ENTRIES)
        pin = self.pin(data)
        error = urllib.error.HTTPError(pin["url"], 404, "Not Found", {}, None)
        with patch.object(asset.urllib.request, "urlopen", side_effect=error):
            with self.assertRaisesRegex(ValueError, "HTTP 404"):
                asset.read_asset(pin, None)
        with patch.object(asset.urllib.request, "urlopen", side_effect=urllib.error.URLError("offline")):
            with self.assertRaisesRegex(ValueError, "download failed"):
                asset.read_asset(pin, None)
        with patch.object(asset, "MAX_ARCHIVE_BYTES", 8):
            with tempfile.TemporaryDirectory() as temp:
                local = Path(temp) / "asset.zip"
                local.write_bytes(data)
                with self.assertRaisesRegex(ValueError, "too large"):
                    asset.read_asset(pin, local)

    def test_member_and_uncompressed_size_limits_are_enforced(self):
        with tempfile.TemporaryDirectory() as temp:
            root = Path(temp)
            with patch.object(asset, "MAX_MEMBERS", 2):
                data = make_zip(LEGAL_ENTRIES)
                with self.assertRaisesRegex(ValueError, "member count"):
                    asset.extract_archive(data, root / "static", root / "id.go", self.pin(data))
            with patch.object(asset, "MAX_UNCOMPRESSED", 4):
                data = make_zip(LEGAL_ENTRIES)
                with self.assertRaisesRegex(ValueError, "uncompressed size"):
                    asset.extract_archive(data, root / "static", root / "id.go", self.pin(data))

    def test_unsafe_paths_missing_required_files_and_symlink_are_rejected(self):
        cases = [
            (list(LEGAL_ENTRIES.items()) + [("../evil", b"x")], None),
            (list(LEGAL_ENTRIES.items()) + [("/absolute", b"x")], None),
            (list(LEGAL_ENTRIES.items()) + [("dir\\evil", b"x")], None),
            (LEGAL_ENTRIES, "link"),
        ]
        for required in sorted(asset.REQUIRED_MEMBERS):
            entries = dict(LEGAL_ENTRIES)
            del entries[required]
            cases.append((entries, None))
        for entries, link in cases:
            with self.subTest(entries=list(entries), link=link):
                data = make_zip(entries, link)
                with tempfile.TemporaryDirectory() as temp:
                    root = Path(temp)
                    with self.assertRaises(ValueError):
                        asset.extract_archive(data, root / "static", root / "id.go", self.pin(data))

    def test_normalized_path_aliases_cannot_overwrite_one_destination(self):
        cases = (
            ("index.html", "./index.html"),
            ("assets/app.js", "assets//app.js"),
            ("assets/app.js", "assets/./app.js"),
        )
        for canonical, alias in cases:
            entries = list(LEGAL_ENTRIES.items()) + [(alias, b"attacker")]
            data = make_zip(entries)
            with self.subTest(alias=alias), tempfile.TemporaryDirectory() as temp:
                with self.assertRaisesRegex(ValueError, "path"):
                    asset.extract_archive(data, Path(temp) / "static", Path(temp) / "id.go", self.pin(data))

    def test_identity_failure_rolls_back_static_tree_and_identity(self):
        old_entries = dict(LEGAL_ENTRIES, **{"index.html": b"old"})
        data = make_zip(LEGAL_ENTRIES)
        with tempfile.TemporaryDirectory() as temp:
            root = Path(temp)
            out, go = root / "static", root / "identity.go"
            asset.extract_archive(make_zip(old_entries), out, go, self.pin(make_zip(old_entries)))
            old_identity = go.read_bytes()
            real_replace = os.replace

            def fail_new_identity(source, destination):
                if Path(destination) == go and Path(source).name == "identity.go":
                    raise OSError("injected identity failure")
                return real_replace(source, destination)

            with patch.object(asset.os, "replace", side_effect=fail_new_identity):
                with self.assertRaisesRegex(OSError, "injected"):
                    asset.extract_archive(data, out, go, self.pin(data))
            self.assertEqual((out / "index.html").read_bytes(), b"old")
            self.assertFalse((out / "new-file").exists())
            self.assertEqual(go.read_bytes(), old_identity)
            self.assertEqual({path.name for path in root.iterdir()}, {"static", "identity.go"})

    def test_post_install_verification_failure_rolls_back_both_outputs(self):
        old_data = make_zip(dict(LEGAL_ENTRIES, **{"index.html": b"old"}))
        new_data = make_zip(LEGAL_ENTRIES)
        with tempfile.TemporaryDirectory() as temp:
            root = Path(temp)
            out, go = root / "static", root / "identity.go"
            asset.extract_archive(old_data, out, go, self.pin(old_data))
            old_identity = go.read_bytes()
            with patch.object(asset, "verify_extracted", side_effect=OSError("injected verification failure")):
                with self.assertRaisesRegex(OSError, "injected verification"):
                    asset.extract_archive(new_data, out, go, self.pin(new_data))
            self.assertEqual((out / "index.html").read_bytes(), b"old")
            self.assertEqual(go.read_bytes(), old_identity)
            self.assertEqual({path.name for path in root.iterdir()}, {"static", "identity.go"})

    def test_extracted_tree_verification_rejects_stale_extra_and_mismatched_files(self):
        data = make_zip(LEGAL_ENTRIES)
        with tempfile.TemporaryDirectory() as temp:
            root = Path(temp)
            out, go = root / "static", root / "identity.go"
            pin = self.pin(data)
            asset.extract_archive(data, out, go, pin)
            asset.verify_extracted(data, out, go, pin)
            (out / "index.html").write_bytes(b"stale")
            with self.assertRaisesRegex(ValueError, "differs"):
                asset.verify_extracted(data, out, go, pin)
            asset.extract_archive(data, out, go, pin)
            (out / "unexpected.js").write_bytes(b"stale")
            with self.assertRaisesRegex(ValueError, "inventory"):
                asset.verify_extracted(data, out, go, pin)
            (out / "unexpected.js").unlink()
            go.write_text("stale identity", encoding="utf-8")
            with self.assertRaisesRegex(ValueError, "identity"):
                asset.verify_extracted(data, out, go, pin)

    def test_check_mode_downloads_and_verifies_without_writing_outputs(self):
        data = make_zip(LEGAL_ENTRIES)
        with tempfile.TemporaryDirectory() as temp:
            root = Path(temp)
            pin_path = self.write_pin(root, self.pin(data))
            output, go = root / "static", root / "identity.go"
            argv = ["fetch-console-asset.py", "--check", "--pin", str(pin_path),
                    "--output", str(output), "--go-file", str(go)]
            with patch.object(sys, "argv", argv), patch.object(
                asset.urllib.request, "urlopen", return_value=Response(data)
            ) as download:
                self.assertEqual(asset.main(), 0)
            self.assertEqual(download.call_count, 1)
            self.assertFalse(output.exists())
            self.assertFalse(go.exists())

    def test_check_mode_reports_remote_http_failure(self):
        data = make_zip(LEGAL_ENTRIES)
        with tempfile.TemporaryDirectory() as temp:
            root = Path(temp)
            pin = self.pin(data)
            pin_path = self.write_pin(root, pin)
            error = urllib.error.HTTPError(pin["url"], 404, "Not Found", {}, None)
            argv = ["fetch-console-asset.py", "--check", "--pin", str(pin_path)]
            with patch.object(sys, "argv", argv), patch.object(
                asset.urllib.request, "urlopen", side_effect=error
            ):
                self.assertEqual(asset.main(), 1)

    def test_local_archive_cli_never_uses_network(self):
        data = make_zip(LEGAL_ENTRIES)
        with tempfile.TemporaryDirectory() as temp:
            root = Path(temp)
            archive = root / "asset.zip"
            archive.write_bytes(data)
            pin_path = self.write_pin(root, self.pin(data))
            argv = ["fetch-console-asset.py", "--asset", str(archive), "--pin", str(pin_path),
                    "--output", str(root / "static"), "--go-file", str(root / "identity.go")]
            with patch.object(sys, "argv", argv), patch.object(
                asset.urllib.request, "urlopen", side_effect=AssertionError("network used")
            ):
                self.assertEqual(asset.main(), 0)
            self.assertTrue((root / "static/index.html").is_file())

if __name__ == "__main__":
    unittest.main()


class PinSafetyAndVerifyExtractedTests(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory()
        self.addCleanup(self.temp.cleanup)
        self.root = Path(self.temp.name)
        self.data = make_zip(LEGAL_ENTRIES)
        self.helper = ConsoleAssetTests()
        self.pin = ConsoleAssetTests.pin(self, self.data)

    def test_pin_rejects_floating_or_unsafe_tag_values(self):
        for key, bad_values in (
            ("version", ("latest", "main", "HEAD", "..", "v1..2", "v1/2", "v1 2")),
            ("source_tag", ("latest", "master", "v1..2", "v1/tag")),
            ("console_tag", ("latest", "main", "v1..2")),
        ):
            for bad in bad_values:
                pin = dict(self.pin, **{key: bad})
                if key == "version":
                    # Adjust URL/archive name/console_tag only to isolate tag format check;
                    # invalid version breaks tag consistency or regex anyway.
                    pass
                with self.subTest(key=key, bad=bad), self.assertRaises(ValueError):
                    asset.validate_pin(pin)

    def test_check_verify_extracted_verifies_both_archive_and_local_tree_non_mutatingly(self):
        import contextlib
        import io as _io
        pin_path = self.root / "pin.json"
        pin_path.write_text(json.dumps(self.pin), encoding="utf-8")
        asset_path = self.root / "asset.zip"
        asset_path.write_bytes(self.data)
        out = self.root / "static"
        go_file = self.root / "asset_identity.go"
        # Extract once via CLI.
        argv = ["fetch-console-asset.py", "--pin", str(pin_path), "--asset", str(asset_path),
                "--output", str(out), "--go-file", str(go_file)]
        import contextlib
        import io as _io
        with patch.object(sys, "argv", argv), contextlib.redirect_stdout(_io.StringIO()):
            self.assertEqual(asset.main(), 0)

        before_snapshot = sorted((p.relative_to(out).as_posix(), p.read_bytes()) for p in out.rglob("*") if p.is_file())
        check_argv = ["fetch-console-asset.py", "--pin", str(pin_path), "--asset", str(asset_path),
                      "--check", "--verify-extracted", "--output", str(out), "--go-file", str(go_file)]
        with patch.object(sys, "argv", check_argv), contextlib.redirect_stdout(_io.StringIO()):
            self.assertEqual(asset.main(), 0)
        after_snapshot = sorted((p.relative_to(out).as_posix(), p.read_bytes()) for p in out.rglob("*") if p.is_file())
        self.assertEqual(before_snapshot, after_snapshot)

        # Tamper an embedded static file: non-mutating verify fails, file left untouched.
        target = out / "assets/app.js"
        target.write_bytes(b"tampered")
        with patch.object(sys, "argv", check_argv), contextlib.redirect_stderr(_io.StringIO()):
            self.assertEqual(asset.main(), 1)
        self.assertEqual(target.read_bytes(), b"tampered")

        # Restore static file and tamper identity file instead.
        target.write_bytes(LEGAL_ENTRIES["assets/app.js"])
        go_file.write_bytes(b"package web // drift")
        with patch.object(sys, "argv", check_argv), contextlib.redirect_stderr(_io.StringIO()):
            self.assertEqual(asset.main(), 1)


class DotMemberGuardTests(unittest.TestCase):
    def test_dot_and_dot_slash_zip_members_raise_value_error_not_index_error(self):
        helper = ConsoleAssetTests()
        for name in (".", "./"):
            entries = dict(LEGAL_ENTRIES)
            entries[name] = b""
            data = make_zip(entries)
            pin = helper.pin(data)
            with self.subTest(name=name), self.assertRaises(ValueError):
                asset.validate_archive(data, pin)
