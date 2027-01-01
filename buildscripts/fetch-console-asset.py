#!/usr/bin/env python3
"""Fetch, verify and extract the pinned OpenStor Console static asset."""
import argparse
import hashlib
import io
import json
import os
from pathlib import Path, PurePosixPath
import posixpath
import re
import shutil
import stat
import sys
import tempfile
import urllib.error
import urllib.request
import zipfile

ROOT = Path(__file__).resolve().parents[1]
DEFAULT_PIN = ROOT / "buildscripts/console-asset.json"
DEFAULT_OUTPUT = ROOT / "internal/console/web/static"
DEFAULT_GO_FILE = ROOT / "internal/console/web/asset_identity.go"
MAX_ARCHIVE_BYTES = 300 * 1024 * 1024
MAX_UNCOMPRESSED = 512 * 1024 * 1024
MAX_MEMBERS = 20000
REQUIRED_MEMBERS = {
    "index.html", "LICENSE", "NOTICE", "CREDITS", "provenance.json",
    "sbom.json", "THIRD_PARTY_NOTICES.txt",
    "licenses/Archivo-OFL.txt", "licenses/Geist-OFL.txt", "licenses/Geist-Mono-OFL.txt",
}
EVIDENCE_KEYS = (
    "version", "sha256", "source_repository", "source_tag", "source_commit",
    "console_repository", "console_tag", "console_commit",
)


def sha256_bytes(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def validate_pin(pin: dict) -> dict:
    required = {
        "schema_version", "version", "url", "sha256", "source_repository",
        "source_tag", "source_commit", "console_repository", "console_tag",
        "console_commit", "archive_name",
    }
    if not isinstance(pin, dict) or set(pin) != required:
        raise ValueError("console asset pin has an unexpected schema")
    if type(pin["schema_version"]) is not int or pin["schema_version"] != 1:
        raise ValueError("unsupported console asset pin schema")
    for key in ("url", "archive_name"):
        if not isinstance(pin[key], str) or not pin[key].strip():
            raise ValueError("console asset pin field is invalid: " + key)
    for key in ("version", "source_tag", "console_tag"):
        value = pin[key]
        if (not isinstance(value, str) or not re.fullmatch(r"[A-Za-z0-9._+-]+", value)
                or ".." in value or value.lower() in ("latest", "head", "main", "master")):
            raise ValueError("console asset pin field is invalid: " + key)
    for key in ("source_repository", "console_repository"):
        value = pin[key]
        if not isinstance(value, str) or not re.fullmatch(r"[A-Za-z0-9_.-]+/[A-Za-z0-9_.-]+", value):
            raise ValueError("console asset pin field is invalid: " + key)
        if any(seg in (".", "..") for seg in value.split("/")):
            raise ValueError("console asset pin field is invalid: " + key)
    if pin["console_repository"] != "openstor/console":
        raise ValueError("console asset pin console_repository must be openstor/console")
    for key in ("source_commit", "console_commit"):
        value = pin[key]
        if (not isinstance(value, str) or not re.fullmatch(r"[0-9a-f]{40}", value)
                or value == "0" * 40):
            raise ValueError("console asset pin field is invalid: " + key)
    if (not isinstance(pin["sha256"], str)
            or not re.fullmatch(r"[0-9a-f]{64}", pin["sha256"])
            or pin["sha256"] == "0" * 64):
        raise ValueError("console asset pin sha256 is invalid")
    if pin["console_tag"] != pin["version"]:
        raise ValueError("console asset pin console_tag must match version")
    expected_archive = "openstor-console-" + pin["version"] + ".zip"
    if pin["archive_name"] != expected_archive:
        raise ValueError("console asset archive name is invalid")
    expected_url = (
        "https://github.com/openstor/console/releases/download/"
        + pin["console_tag"] + "/" + expected_archive
    )
    if pin["url"] != expected_url:
        raise ValueError("console asset URL must be the durable OpenStor Console release asset")
    return pin


def load_pin(path: Path) -> dict:
    return validate_pin(json.loads(Path(path).read_text(encoding="utf-8")))


def read_asset(pin: dict, local: Path | None) -> bytes:
    if local is not None:
        with Path(local).open("rb") as stream:
            data = stream.read(MAX_ARCHIVE_BYTES + 1)
    else:
        request = urllib.request.Request(pin["url"], headers={"User-Agent": "openstor-console-asset-fetch"})
        try:
            with urllib.request.urlopen(request, timeout=120) as response:  # nosec - validated pin URL
                if response.status != 200:
                    raise ValueError("console asset download failed with HTTP " + str(response.status))
                data = response.read(MAX_ARCHIVE_BYTES + 1)
        except urllib.error.HTTPError as exc:
            raise ValueError(
                "console asset download failed with HTTP " + str(exc.code)
                + "; publish and verify the durable Console asset before updating or using this pin"
            ) from exc
        except (urllib.error.URLError, OSError) as exc:
            raise ValueError("console asset download failed: " + str(exc)) from exc
    if len(data) > MAX_ARCHIVE_BYTES:
        raise ValueError("console asset archive is too large")
    if sha256_bytes(data) != pin["sha256"]:
        raise ValueError("console asset SHA-256 mismatch")
    return data


def safe_members(archive: zipfile.ZipFile) -> list[zipfile.ZipInfo]:
    rows = archive.infolist()
    if not rows or len(rows) > MAX_MEMBERS:
        raise ValueError("console asset archive member count is invalid")
    files = []
    destinations = set()
    total = 0
    for row in rows:
        name = row.filename
        if not name or "\\" in name or "\x00" in name:
            raise ValueError("unsafe console asset member name")
        path = PurePosixPath(name)
        if path.is_absolute() or not path.parts or ".." in path.parts:
            raise ValueError("unsafe console asset member path")
        if ":" in path.parts[0]:
            raise ValueError("unsafe console asset member drive")
        normalized = posixpath.normpath(name)
        if row.is_dir():
            if name not in (normalized, normalized + "/"):
                raise ValueError("console asset archive contains a non-canonical directory path")
            continue
        if name != normalized or normalized == ".":
            raise ValueError("console asset archive contains a non-canonical file path")
        mode = row.external_attr >> 16
        if mode and stat.S_ISLNK(mode):
            raise ValueError("console asset archive contains a symlink")
        if row.file_size < 0 or row.file_size > 64 * 1024 * 1024:
            raise ValueError("console asset member is too large")
        total += row.file_size
        if total > MAX_UNCOMPRESSED:
            raise ValueError("console asset uncompressed size is too large")
        if normalized in destinations:
            raise ValueError("console asset archive contains duplicate destination paths")
        destinations.add(normalized)
        files.append(row)
    missing = sorted(REQUIRED_MEMBERS - destinations)
    if missing:
        raise ValueError("console asset archive is missing required file: " + missing[0])
    return files


def validate_archive(data: bytes, pin: dict) -> None:
    validate_pin(pin)
    if len(data) > MAX_ARCHIVE_BYTES:
        raise ValueError("console asset archive is too large")
    if sha256_bytes(data) != pin["sha256"]:
        raise ValueError("console asset SHA-256 mismatch")
    with zipfile.ZipFile(io.BytesIO(data)) as archive:
        for row in safe_members(archive):
            with archive.open(row) as stream:
                while stream.read(1024 * 1024):
                    pass


def identity_bytes(pin: dict) -> bytes:
    rows = [
        ("AssetVersion", pin["version"]),
        ("AssetSHA256", pin["sha256"]),
        ("SourceRepository", pin["source_repository"]),
        ("SourceTag", pin["source_tag"]),
        ("SourceCommit", pin["source_commit"]),
        ("ConsoleRepository", pin["console_repository"]),
        ("ConsoleTag", pin["console_tag"]),
        ("ConsoleCommit", pin["console_commit"]),
    ]
    width = max(len(name) for name, _ in rows) + 1
    lines = "".join(f"\t{name.ljust(width)}= {json.dumps(value)}\n" for name, value in rows)
    return (
        "// Code generated by buildscripts/fetch-console-asset.py; DO NOT EDIT.\n\n"
        "package web\n\n"
        "const (\n"
        + lines
        + ")\n"
    ).encode("utf-8")


def console_evidence(pin: dict) -> dict:
    return {key: pin[key] for key in EVIDENCE_KEYS}


def remove_path(path: Path) -> None:
    if path.is_symlink() or path.is_file():
        path.unlink()
    elif path.exists():
        shutil.rmtree(path)


def extract_archive(data: bytes, output: Path, go_file: Path, pin: dict) -> None:
    """Stage both outputs and restore the previous pair if either replacement fails."""
    validate_archive(data, pin)
    output, go_file = Path(output), Path(go_file)
    output.parent.mkdir(parents=True, exist_ok=True)
    go_file.parent.mkdir(parents=True, exist_ok=True)
    with (tempfile.TemporaryDirectory(prefix="openstor-console-static-", dir=output.parent) as static_temp,
          tempfile.TemporaryDirectory(prefix="openstor-console-identity-", dir=go_file.parent) as identity_temp):
        static_stage = Path(static_temp)
        identity_stage = Path(identity_temp)
        root = static_stage / "static"
        staged_identity = identity_stage / "identity.go"
        root.mkdir()
        with zipfile.ZipFile(io.BytesIO(data)) as archive:
            for row in safe_members(archive):
                destination = root / PurePosixPath(row.filename)
                destination.parent.mkdir(parents=True, exist_ok=True)
                with archive.open(row) as source, destination.open("wb") as sink:
                    shutil.copyfileobj(source, sink)
                os.chmod(destination, 0o644)
        staged_identity.write_bytes(identity_bytes(pin))
        os.chmod(staged_identity, 0o644)
        previous_static = static_stage / "previous-static"
        previous_identity = identity_stage / "previous-identity"
        static_backed_up = identity_backed_up = False
        static_installed = identity_installed = False
        try:
            if output.exists() or output.is_symlink():
                os.replace(output, previous_static)
                static_backed_up = True
            if go_file.exists() or go_file.is_symlink():
                os.replace(go_file, previous_identity)
                identity_backed_up = True
            os.replace(root, output)
            static_installed = True
            os.replace(staged_identity, go_file)
            identity_installed = True
            verify_extracted(data, output, go_file, pin)
        except Exception:
            rollback_errors = []
            for installed, destination, backed_up, backup in (
                (identity_installed, go_file, identity_backed_up, previous_identity),
                (static_installed, output, static_backed_up, previous_static),
            ):
                try:
                    if installed:
                        remove_path(destination)
                    if backed_up:
                        os.replace(backup, destination)
                except OSError as exc:
                    rollback_errors.append(str(exc))
            if rollback_errors:
                raise RuntimeError("console asset rollback failed: " + "; ".join(rollback_errors))
            raise


def verify_extracted(data: bytes, output: Path, go_file: Path, pin: dict) -> None:
    """Require the embedded files and generated identity to equal the pinned archive."""
    validate_pin(pin)
    if sha256_bytes(data) != pin["sha256"]:
        raise ValueError("console asset SHA-256 mismatch")
    output, go_file = Path(output), Path(go_file)
    if output.is_symlink() or not output.is_dir():
        raise ValueError("embedded Console static directory is missing or unsafe")
    actual = set()
    for directory, directories, files in os.walk(output):
        for name in directories:
            if (Path(directory) / name).is_symlink():
                raise ValueError("embedded Console static tree contains a symlink")
        for name in files:
            path = Path(directory) / name
            if path.is_symlink() or not path.is_file():
                raise ValueError("embedded Console static tree contains an unsafe file")
            actual.add(path.relative_to(output).as_posix())
    with zipfile.ZipFile(io.BytesIO(data)) as archive:
        members = safe_members(archive)
        expected = {row.filename for row in members}
        if actual != expected:
            raise ValueError("embedded Console static file inventory does not match the pinned archive")
        for row in members:
            destination = output / PurePosixPath(row.filename)
            if destination.read_bytes() != archive.read(row):
                raise ValueError("embedded Console file differs from the pinned archive: " + row.filename)
    if go_file.is_symlink() or not go_file.is_file() or go_file.read_bytes() != identity_bytes(pin):
        raise ValueError("embedded Console asset identity does not match the pin")


def verify_archive_path(archive: Path, output: Path, go_file: Path, pin: dict) -> None:
    verify_extracted(read_asset(pin, Path(archive)), output, go_file, pin)


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--pin", type=Path, default=DEFAULT_PIN)
    parser.add_argument("--asset", type=Path, help="local downloaded archive verified against the pin")
    parser.add_argument("--check", action="store_true", help="verify the pinned archive without changing local files")
    parser.add_argument(
        "--verify-extracted", action="store_true",
        help="non-mutating check that embedded static files and identity match the pinned archive",
    )
    parser.add_argument("--output", type=Path, default=DEFAULT_OUTPUT)
    parser.add_argument("--go-file", type=Path, default=DEFAULT_GO_FILE)
    args = parser.parse_args()
    try:
        pin = load_pin(args.pin)
        if args.check or args.verify_extracted:
            data = read_asset(pin, args.asset)
            validate_archive(data, pin)
            if args.verify_extracted:
                verify_extracted(data, args.output, args.go_file, pin)
        else:
            data = read_asset(pin, args.asset)
            extract_archive(data, args.output, args.go_file, pin)
    except (ValueError, OSError, RuntimeError, zipfile.BadZipFile, KeyError, TypeError,
            json.JSONDecodeError) as exc:
        print("console asset fetch failed: " + str(exc), file=sys.stderr)
        return 1
    if args.check or args.verify_extracted:
        suffix = "; embedded tree verified" if args.verify_extracted else ""
        print(f"Verified Console asset {pin['version']} {pin['sha256']}{suffix}; no files changed.")
    else:
        print(f"Console asset {pin['version']} {pin['sha256']} extracted to {args.output}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
