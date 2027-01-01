#!/usr/bin/env python3
"""Verify and optionally publish one unchanged OpenStor Server draft candidate."""
import argparse
from datetime import datetime
import hashlib
import importlib.util
import json
import os
from pathlib import Path
import re
import subprocess
import sys
import tempfile

ROOT = Path(__file__).resolve().parents[1]
SPEC = importlib.util.spec_from_file_location("release_promotion", ROOT / "buildscripts/release-promotion.py")
promotion = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(promotion)


BINARY_NAMES = (
    "openstor-linux-amd64",
    "openstor-linux-arm64",
    "openstor-darwin-arm64",
    "openstor-windows-amd64.exe",
)
LEGAL_NAMES = ("LICENSE", "NOTICE", "CREDITS")
CHECKSUM_PATTERN = re.compile(r"^([0-9a-f]{64}) ([ *])([^\r\n]+)$")


def checksum_name(tag):
    return "openstor-" + tag + "-checksums.txt"


def sbom_name(tag):
    return "openstor-" + tag + "-sbom.spdx.json"


def provenance_name(tag):
    return "openstor-" + tag + "-provenance.json"


def payload_asset_names(tag):
    return set(BINARY_NAMES) | {
        "release-manifest.json", *LEGAL_NAMES, sbom_name(tag), provenance_name(tag),
    }


def required_asset_names(tag):
    return payload_asset_names(tag) | {checksum_name(tag)}


def validate_release(release, tag, release_id=None):
    if not isinstance(release, dict) or type(release.get("id")) is not int:
        raise ValueError("invalid release candidate metadata")
    if release_id is not None and release["id"] != release_id:
        raise ValueError("release candidate id changed")
    if release.get("tag_name") != tag:
        raise ValueError("release candidate tag mismatch")
    if release.get("draft") is not True or release.get("prerelease") is not False:
        raise ValueError("expected exactly one stable draft release")
    assets = release.get("assets")
    expected = required_asset_names(tag)
    if not isinstance(assets, list) or len(assets) != len(expected):
        raise ValueError("unexpected draft asset inventory")
    names = []
    for asset in assets:
        if not isinstance(asset, dict) or type(asset.get("id")) is not int:
            raise ValueError("invalid draft asset metadata")
        if type(asset.get("size")) is not int or asset["size"] <= 0:
            raise ValueError("draft assets must be nonempty")
        if asset.get("state") != "uploaded":
            raise ValueError("draft asset upload is incomplete")
        names.append(asset.get("name"))
    if len(set(names)) != len(names) or set(names) != expected:
        raise ValueError("unexpected draft asset inventory")


def without_download_counts(value):
    if isinstance(value, dict):
        return {key: without_download_counts(item) for key, item in value.items() if key != "download_count"}
    if isinstance(value, list):
        return [without_download_counts(item) for item in value]
    return value


def immutable_release_state(release):
    return json.dumps(without_download_counts(release), sort_keys=True, separators=(",", ":"))


def validate_downloaded_inventory(root, tag):
    root = Path(root)
    actual = set()
    for path in root.iterdir():
        if not path.is_file() or path.is_symlink():
            raise ValueError("downloaded candidate inventory contains an unsafe entry")
        actual.add(path.name)
    if actual != required_asset_names(tag):
        raise ValueError("downloaded candidate asset inventory mismatch")
    for name in required_asset_names(tag) - {checksum_name(tag)}:
        if (root / name).stat().st_size == 0:
            raise ValueError("downloaded candidate asset is empty: " + name)


def read_json_object(path):
    value = json.loads(Path(path).read_text(encoding="utf-8"))
    if not isinstance(value, dict):
        raise ValueError("release evidence must be a JSON object: " + Path(path).name)
    return value


def verify_checksums(root, tag):
    root = Path(root)
    path = root / checksum_name(tag)
    entries = {}
    for line in path.read_text(encoding="utf-8").splitlines():
        match = CHECKSUM_PATTERN.fullmatch(line)
        if match is None:
            raise ValueError("malformed release checksum entry")
        digest, _, name = match.groups()
        if name in entries:
            raise ValueError("duplicate release checksum entry")
        entries[name] = digest
    expected = payload_asset_names(tag)
    if set(entries) != expected:
        raise ValueError("release checksum coverage does not match every required asset")
    for name, digest in entries.items():
        if hashlib.sha256((root / name).read_bytes()).hexdigest() != digest:
            raise ValueError("draft checksum mismatch: " + name)


def verify_json_evidence(root, tag, manifest):
    """Bind SBOM and SLSA provenance contents to tag, source commit and assets."""
    root = Path(root)
    actual_sha256 = {
        path.name: hashlib.sha256(path.read_bytes()).hexdigest()
        for path in root.iterdir() if path.is_file()
    }
    actual_sha1 = {
        path.name: hashlib.sha1(path.read_bytes()).hexdigest()
        for path in root.iterdir() if path.is_file()
    }
    sbom = read_json_object(root / sbom_name(tag))
    expected_doc_keys = {"spdxVersion", "dataLicense", "SPDXID", "name", "documentNamespace",
                         "creationInfo", "files", "packages", "relationships"}
    if set(sbom) != expected_doc_keys:
        raise ValueError("release SBOM top-level fields do not match canonical schema")
    expected_ns = ("https://github.com/openstor/openstor/releases/download/" + tag
                   + "/source-" + manifest["source_sha"] + "/" + sbom_name(tag))
    if sbom["spdxVersion"] != "SPDX-2.3" or sbom["SPDXID"] != "SPDXRef-DOCUMENT":
        raise ValueError("invalid release SBOM document identity")
    if sbom["name"] != "openstor-" + tag or sbom["dataLicense"] != "CC0-1.0" or sbom["documentNamespace"] != expected_ns:
        raise ValueError("release SBOM document metadata does not match tag and source commit")
    creation = sbom["creationInfo"]
    if (not isinstance(creation, dict) or set(creation) != {"created", "creators"}
            or creation["creators"] != ["Tool: openstor-build-release.py"]
            or not isinstance(creation["created"], str)
            or not re.fullmatch(r"\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}Z", creation["created"])):
        raise ValueError("invalid release SBOM creationInfo")
    try:
        datetime.strptime(creation["created"], "%Y-%m-%dT%H:%M:%SZ")
    except ValueError as exc:
        raise ValueError("invalid release SBOM creationInfo calendar time") from exc
    if not isinstance(sbom["packages"], list) or not sbom["packages"] or not isinstance(sbom["files"], list) or not sbom["files"]:
        raise ValueError("release SBOM files/packages must be non-empty lists")

    sbom_files = {}
    for row in sbom["files"]:
        if not isinstance(row, dict) or set(row) != {"SPDXID", "fileName", "checksums"} or not isinstance(row.get("fileName"), str):
            raise ValueError("invalid release SBOM file entry")
        name = row["fileName"].removeprefix("./")
        if row["SPDXID"] != "SPDXRef-File-" + name or row["fileName"] != "./" + name:
            raise ValueError("invalid release SBOM file SPDXID or fileName: " + name)
        if not isinstance(name, str) or name not in BINARY_NAMES or name in sbom_files:
            raise ValueError("invalid or duplicate release SBOM file entry: " + str(name))
        want_sums = [
            {"algorithm": "SHA1", "checksumValue": actual_sha1[name]},
            {"algorithm": "SHA256", "checksumValue": actual_sha256[name]},
        ]
        if row["checksums"] != want_sums:
            raise ValueError("release SBOM binary digest mismatch (SHA1/SHA256): " + name)
        sbom_files[name] = actual_sha256[name]
    if set(sbom_files) != set(BINARY_NAMES):
        raise ValueError("release SBOM files do not cover every server binary")

    packages_by_name = {}
    spdx_ids = set()
    for pkg in sbom["packages"]:
        if (not isinstance(pkg, dict) or not isinstance(pkg.get("name"), str)
                or not isinstance(pkg.get("SPDXID"), str)
                or pkg["name"] in packages_by_name or pkg["SPDXID"] in spdx_ids):
            raise ValueError("duplicate or invalid SBOM package identity")
        packages_by_name[pkg["name"]] = pkg
        spdx_ids.add(pkg["SPDXID"])

    console_asset = manifest["console_asset"]
    libraries = manifest["tested_dependencies"]
    expected_pkg_names = {"openstor", "openstor-console"} | {row["module"] for row in libraries.values()}
    if set(packages_by_name) != expected_pkg_names:
        raise ValueError("release SBOM package inventory does not match tested identities")

    base_pkg_keys = {"SPDXID", "name", "versionInfo", "downloadLocation", "filesAnalyzed",
                     "licenseConcluded", "licenseDeclared"}
    server_pkg = packages_by_name["openstor"]
    if (set(server_pkg) != base_pkg_keys
            or server_pkg["SPDXID"] != "SPDXRef-Package-openstor"
            or server_pkg["versionInfo"] != tag
            or server_pkg["downloadLocation"] != "https://github.com/openstor/openstor/releases/tag/" + tag
            or server_pkg["filesAnalyzed"] is not False
            or server_pkg["licenseConcluded"] != "Apache-2.0"
            or server_pkg["licenseDeclared"] != "Apache-2.0"):
        raise ValueError("release SBOM openstor package identity does not match canonical server package")

    expected_console_url = (
        "https://github.com/openstor/console/releases/download/"
        + console_asset["console_tag"] + "/openstor-console-" + console_asset["version"] + ".zip"
    )
    expected_console_vcs = "git+https://github.com/openstor/console@" + console_asset["console_commit"]
    console_pkg = packages_by_name["openstor-console"]
    if (set(console_pkg) != base_pkg_keys | {"checksums", "externalRefs"}
            or console_pkg["SPDXID"] != "SPDXRef-Package-openstor-console"
            or console_pkg["versionInfo"] != console_asset["version"]
            or console_pkg["downloadLocation"] != expected_console_url
            or console_pkg["filesAnalyzed"] is not False
            or console_pkg["licenseConcluded"] != "NOASSERTION"
            or console_pkg["licenseDeclared"] != "Apache-2.0"
            or console_pkg["checksums"] != [{"algorithm": "SHA256", "checksumValue": console_asset["sha256"]}]
            or console_pkg["externalRefs"] != [{"referenceCategory": "OTHER", "referenceType": "vcs",
                                                "referenceLocator": expected_console_vcs}]):
        raise ValueError("release SBOM Console package does not match pinned asset identity")

    for lib_key, row in libraries.items():
        pkg = packages_by_name[row["module"]]
        expected_locator = "git+https://" + row["module"].removesuffix("/v8") + "@" + row["commit"]
        if (set(pkg) != base_pkg_keys | {"externalRefs"}
                or pkg["SPDXID"] != "SPDXRef-Package-openstor-" + lib_key
                or pkg["versionInfo"] != row["version"]
                or pkg["downloadLocation"] != "NOASSERTION"
                or pkg["filesAnalyzed"] is not False
                or pkg["licenseConcluded"] != "NOASSERTION"
                or pkg["licenseDeclared"] != "NOASSERTION"
                or pkg["externalRefs"] != [{"referenceCategory": "OTHER", "referenceType": "vcs",
                                            "referenceLocator": expected_locator}]):
            raise ValueError("release SBOM library identity mismatch: " + lib_key)

    expected_relationships = {
        ("SPDXRef-DOCUMENT", "SPDXRef-Package-openstor", "DESCRIBES"),
        ("SPDXRef-Package-openstor", "SPDXRef-Package-openstor-console", "DEPENDS_ON"),
    }
    for lib_key in libraries:
        expected_relationships.add(("SPDXRef-Package-openstor", "SPDXRef-Package-openstor-" + lib_key, "DEPENDS_ON"))
    for binary_name in BINARY_NAMES:
        expected_relationships.add(("SPDXRef-Package-openstor", "SPDXRef-File-" + binary_name, "CONTAINS"))
    relationships = sbom["relationships"]
    if not isinstance(relationships, list):
        raise ValueError("release SBOM relationships are missing")
    actual_relationships = []
    for rel in relationships:
        if (not isinstance(rel, dict) or set(rel) != {"spdxElementId", "relatedSpdxElement", "relationshipType"}
                or not isinstance(rel["spdxElementId"], str)
                or not isinstance(rel["relatedSpdxElement"], str)
                or not isinstance(rel["relationshipType"], str)):
            raise ValueError("invalid release SBOM relationship entry")
        actual_relationships.append((rel["spdxElementId"], rel["relatedSpdxElement"], rel["relationshipType"]))
    if len(actual_relationships) != len(set(actual_relationships)) or set(actual_relationships) != expected_relationships:
        raise ValueError("release SBOM relationships do not match canonical package and file relationships")

    provenance = read_json_object(root / provenance_name(tag))
    if set(provenance) != {"_type", "subject", "predicateType", "predicate"}:
        raise ValueError("release provenance top-level fields invalid")
    if (provenance["_type"] != "https://in-toto.io/Statement/v1"
            or provenance["predicateType"] != "https://slsa.dev/provenance/v1"
            or not isinstance(provenance["subject"], list) or not provenance["subject"]):
        raise ValueError("invalid release provenance evidence")
    predicate = provenance["predicate"]
    if not isinstance(predicate, dict) or set(predicate) != {"buildDefinition", "runDetails"}:
        raise ValueError("release provenance predicate fields invalid")
    run_details = predicate["runDetails"]
    if (not isinstance(run_details, dict) or set(run_details) != {"builder"}
            or not isinstance(run_details["builder"], dict)
            or set(run_details["builder"]) != {"id"}
            or run_details["builder"]["id"] != "https://openstor.dev/builders/build-release.py/v1"):
        raise ValueError("release provenance runDetails.builder identity mismatch")
    build_def = predicate["buildDefinition"]
    if not isinstance(build_def, dict) or set(build_def) != {"buildType", "externalParameters", "resolvedDependencies"}:
        raise ValueError("invalid release provenance buildDefinition fields")
    if build_def["buildType"] != "https://openstor.dev/buildtypes/openstor-server-release/v1":
        raise ValueError("release provenance buildType mismatch")
    ext_params = build_def["externalParameters"]
    if (not isinstance(ext_params, dict) or set(ext_params) != {"repository", "tag"}
            or ext_params["repository"] != "https://github.com/openstor/openstor"):
        raise ValueError("release provenance repository externalParameters invalid")
    if ext_params["tag"] != tag:
        raise ValueError("release provenance tag does not match release tag")
    resolved = build_def["resolvedDependencies"]
    if not isinstance(resolved, list) or not resolved:
        raise ValueError("release provenance resolvedDependencies is missing")
    resolved_by_uri = {}
    for dep in resolved:
        if (not isinstance(dep, dict) or set(dep) != {"uri", "digest"}
                or not isinstance(dep["uri"], str)
                or not isinstance(dep["digest"], dict) or dep["uri"] in resolved_by_uri):
            raise ValueError("duplicate or invalid provenance dependency entry")
        resolved_by_uri[dep["uri"]] = dep["digest"]
    expected_deps = {
        "git+https://github.com/openstor/openstor@" + manifest["source_sha"]:
            ("gitCommit", manifest["source_sha"]),
        expected_console_url: ("sha256", console_asset["sha256"]),
    }
    for row in libraries.values():
        expected_deps["go:" + row["module"] + "@" + row["version"]] = ("gitCommit", row["commit"])
    if set(resolved_by_uri) != set(expected_deps):
        raise ValueError("provenance dependency URIs do not match source, Console and libraries")
    for uri, (key, want) in expected_deps.items():
        if set(resolved_by_uri[uri]) != {key} or resolved_by_uri[uri][key] != want:
            raise ValueError("provenance dependency digest mismatch: " + uri)
    subjects = {}
    for row in provenance["subject"]:
        if (not isinstance(row, dict) or set(row) != {"name", "digest"} or not isinstance(row.get("name"), str)
                or not isinstance(row["digest"], dict) or set(row["digest"]) != {"sha256"}
                or not isinstance(row["digest"]["sha256"], str)
                or row["name"] in subjects):
            raise ValueError("invalid release provenance subject entry")
        subjects[row["name"]] = row["digest"]["sha256"]
    expected_subjects = set(BINARY_NAMES) | set(LEGAL_NAMES) | {sbom_name(tag)}
    if set(subjects) != expected_subjects:
        raise ValueError("release provenance subject inventory mismatch")
    for name, digest in subjects.items():
        if digest != actual_sha256.get(name):
            raise ValueError("release provenance subject digest mismatch: " + name)


_BUILDSCRIPT_HELPERS = None


def _buildscript_helpers():
    """Lazy-load sibling helpers only for online candidate verification.

    Kept out of module import and verify_downloaded_candidate so standalone
    --write-checksums runs in minimal staging directories need only this script
    and release-promotion.py.
    """
    global _BUILDSCRIPT_HELPERS
    if _BUILDSCRIPT_HELPERS is None:
        helpers = []
        for mod_name, filename in (("release_preflight", "release-preflight.py"),
                                   ("console_fetch", "fetch-console-asset.py")):
            spec = importlib.util.spec_from_file_location(mod_name, ROOT / "buildscripts" / filename)
            mod = importlib.util.module_from_spec(spec)
            spec.loader.exec_module(mod)
            helpers.append(mod)
        _BUILDSCRIPT_HELPERS = tuple(helpers)
    return _BUILDSCRIPT_HELPERS


def verify_manifest_source_pins(manifest, pin_text, go_mod_text):
    """Bind draft manifest pins to committed repo files at the immutable tag commit."""
    pin = json.loads(pin_text)
    if not isinstance(pin, dict):
        raise ValueError("source console-asset.json at release commit must be a JSON object")
    preflight, console_fetch = _buildscript_helpers()
    try:
        pin = console_fetch.validate_pin(pin)
    except Exception as exc:
        raise ValueError("console-asset.json at tag commit is not a valid canonical console pin") from exc
    if manifest["console_asset"] != console_fetch.console_evidence(pin):
        raise ValueError("manifest console_asset does not match console-asset.json at tag commit")
    with tempfile.TemporaryDirectory(prefix="openstor-gomod-pin-") as temp:
        (Path(temp) / "go.mod").write_text(go_mod_text, encoding="utf-8")
        try:
            libs = preflight.library_pins(Path(temp))
        except Exception as exc:
            raise ValueError("source go.mod at tag commit has invalid library pins") from exc
    if manifest["tested_dependencies"] != libs:
        raise ValueError("manifest tested_dependencies do not match go.mod at tag commit")


def verify_downloaded_candidate(root, tag, repository, source_sha):
    root = Path(root)
    validate_downloaded_inventory(root, tag)
    manifest = read_json_object(root / "release-manifest.json")
    promotion.validate_manifest(tag, manifest, source_sha, repository)
    verify_checksums(root, tag)
    verify_json_evidence(root, tag, manifest)
    return manifest


def write_checksums(root, tag):
    """Write deterministic coverage for a complete staged server asset inventory."""
    promotion.release_time(tag)
    root = Path(root)
    expected = payload_asset_names(tag)
    actual = {path.name for path in root.iterdir() if path.name != checksum_name(tag)}
    if actual != expected or any(not (root / name).is_file() for name in expected):
        raise ValueError("staged release asset inventory is incomplete")
    content = "".join(
        hashlib.sha256((root / name).read_bytes()).hexdigest() + "  " + name + "\n"
        for name in sorted(expected)
    )
    destination = root / checksum_name(tag)
    temporary = root / ("." + destination.name + ".tmp")
    temporary.write_text(content, encoding="utf-8")
    os.replace(temporary, destination)


def command_json(arguments):
    result = subprocess.run(arguments, check=True, capture_output=True, text=True, timeout=120)
    return json.loads(result.stdout)


def resolve_remote_tag(repository, tag):
    promotion.image_repository(repository)
    promotion.release_time(tag)
    reference = "refs/tags/" + tag
    result = subprocess.run(
        ["git", "ls-remote", "https://github.com/" + repository + ".git", reference, reference + "^{}"],
        check=True, capture_output=True, text=True, timeout=120,
    )
    rows = []
    for line in result.stdout.splitlines():
        fields = line.split("\t")
        if len(fields) != 2 or not re.fullmatch(r"[0-9a-f]{40}", fields[0]):
            raise ValueError("remote tag resolution returned malformed output")
        rows.append(fields)
    if len(rows) == 1 and rows[0][1] == reference:
        return rows[0][0]
    if (len(rows) == 2 and {row[1] for row in rows} == {reference, reference + "^{}"}
            and len({row[0] for row in rows if row[1] == reference + "^{}"}) == 1):
        return next(row[0] for row in rows if row[1] == reference + "^{}")
    raise ValueError("remote release tag did not resolve uniquely to one commit")


def resolve_image_digest(repository, tag):
    image = promotion.image_repository(repository)
    payload = command_json([
        "docker", "buildx", "imagetools", "inspect", image + ":" + tag,
        "--format", "{{json .Manifest}}",
    ])
    digest = payload.get("digest") if isinstance(payload, dict) else None
    if not isinstance(digest, str) or not re.fullmatch(r"sha256:[0-9a-f]{64}", digest):
        raise ValueError("GHCR tag inspection returned an invalid digest")
    return digest


class ReleaseService:
    """External GitHub/GHCR adapter; verification remains in this module."""

    def list_releases(self, repository):
        return command_json([
            "gh", "api", "--paginate", "--slurp", f"repos/{repository}/releases?per_page=100",
        ])

    def get_release(self, repository, release_id):
        return command_json(["gh", "api", f"repos/{repository}/releases/{release_id}"])

    def download(self, repository, tag, destination):
        subprocess.run(
            ["gh", "release", "download", tag, "--repo", repository, "--dir", str(destination)],
            check=True, capture_output=True, text=True, timeout=300,
        )

    def source_file(self, repository, source_sha, path):
        result = subprocess.run(
            ["gh", "api", f"repos/{repository}/contents/{path}?ref={source_sha}",
             "-H", "Accept: application/vnd.github.raw+json"],
            check=True, capture_output=True, text=True, timeout=60,
        )
        return result.stdout

    def remote_tag_sha(self, repository, tag):
        return resolve_remote_tag(repository, tag)

    def image_tag_digest(self, repository, tag):
        return resolve_image_digest(repository, tag)

    def publish(self, repository, tag):
        subprocess.run(
            ["gh", "release", "edit", tag, "--repo", repository, "--draft=false", "--latest=false"],
            check=True, capture_output=True, text=True, timeout=120,
        )


def verify_candidate(tag, repository, service, publish=False):
    promotion.release_time(tag)
    promotion.image_repository(repository)
    pages = service.list_releases(repository)
    if not isinstance(pages, list) or any(not isinstance(page, list) for page in pages):
        raise ValueError("invalid release listing")
    rows = [row for page in pages for row in page if isinstance(row, dict) and row.get("tag_name") == tag]
    if len(rows) != 1:
        raise ValueError("expected exactly one stable draft release")
    release_id = rows[0].get("id")
    if type(release_id) is not int:
        raise ValueError("invalid release candidate id")
    release = service.get_release(repository, release_id)
    validate_release(release, tag, release_id)
    initial_state = immutable_release_state(release)
    source_sha = service.remote_tag_sha(repository, tag)
    if not isinstance(source_sha, str) or not re.fullmatch(r"[0-9a-f]{40}", source_sha):
        raise ValueError("remote tag did not resolve to a valid commit")
    with tempfile.TemporaryDirectory(prefix="openstor-release-candidate-") as temp:
        service.download(repository, tag, temp)
        manifest = verify_downloaded_candidate(temp, tag, repository, source_sha)
    verify_manifest_source_pins(
        manifest,
        service.source_file(repository, source_sha, "buildscripts/console-asset.json"),
        service.source_file(repository, source_sha, "go.mod"),
    )
    image_digest = service.image_tag_digest(repository, tag)
    if image_digest != manifest["images"][0]["digest"]:
        raise ValueError("GHCR tag digest does not match the release manifest")
    final_release = service.get_release(repository, release_id)
    validate_release(final_release, tag, release_id)
    if immutable_release_state(final_release) != initial_state:
        raise ValueError("draft release changed during verification; publication refused")
    if service.remote_tag_sha(repository, tag) != source_sha:
        raise ValueError("remote tag changed during verification; publication refused")
    if service.image_tag_digest(repository, tag) != image_digest:
        raise ValueError("GHCR tag changed during verification; publication refused")
    if publish:
        service.publish(repository, tag)
    return manifest


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("tag")
    parser.add_argument("--repository")
    mode = parser.add_mutually_exclusive_group()
    mode.add_argument("--publish", action="store_true")
    mode.add_argument("--write-checksums", type=Path)
    args = parser.parse_args()
    try:
        if args.write_checksums:
            write_checksums(args.write_checksums, args.tag)
            return 0
        if not args.repository:
            raise ValueError("repository is required for candidate verification")
        manifest = verify_candidate(args.tag, args.repository, ReleaseService(), publish=args.publish)
    except (OSError, TypeError, ValueError, subprocess.CalledProcessError, json.JSONDecodeError) as exc:
        print("release candidate refused: " + str(exc), file=sys.stderr)
        return 1
    action = "Published" if args.publish else "Verified"
    print(action + " OpenStor Server candidate " + args.tag + " at " + manifest["source_sha"])
    return 0


if __name__ == "__main__":
    sys.exit(main())
