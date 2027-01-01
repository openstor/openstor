#!/usr/bin/env python3
"""Build the four launch-target release binaries locally without creating tags or publishing."""
import argparse
from datetime import datetime, timezone
import hashlib
import importlib.util
import json
import os
from pathlib import Path
import shutil
import subprocess
import sys
import zipfile

sys.dont_write_bytecode = True
ROOT = Path(__file__).resolve().parents[1]
TARGETS = (
    ("linux", "amd64"), ("linux", "arm64"), ("darwin", "arm64"), ("windows", "amd64"),
)
SPEC = importlib.util.spec_from_file_location("release_preflight", ROOT / "buildscripts/release-preflight.py")
preflight = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(preflight)
CONSOLE_SPEC = importlib.util.spec_from_file_location(
    "fetch_console_asset", ROOT / "buildscripts/fetch-console-asset.py"
)
console_fetch = importlib.util.module_from_spec(CONSOLE_SPEC)
CONSOLE_SPEC.loader.exec_module(console_fetch)
CANDIDATE_SPEC = importlib.util.spec_from_file_location(
    "release_candidate", ROOT / "buildscripts/release-candidate.py"
)
candidate = importlib.util.module_from_spec(CANDIDATE_SPEC)
CANDIDATE_SPEC.loader.exec_module(candidate)


def git(source, *args):
    return subprocess.run(["git", *args], cwd=source, check=True,
                          capture_output=True, text=True).stdout.strip()


def clean_source(source):
    if Path(git(source, "rev-parse", "--show-toplevel")).resolve() != source:
        raise ValueError("source must be the Git repository root")
    if git(source, "status", "--porcelain", "--untracked-files=all"):
        raise ValueError("source worktree must be clean before and after building")
    return git(source, "rev-parse", "--verify", "HEAD^{commit}")


def file_digest(path):
    return hashlib.sha256(Path(path).read_bytes()).hexdigest()


def file_sha1(path):
    return hashlib.sha1(Path(path).read_bytes()).hexdigest()


def write_json(path, value):
    Path(path).write_text(json.dumps(value, indent=2) + "\n", encoding="utf-8")


def build_sbom(tag, source_sha, console_pin, libraries, output, binaries):
    document = {
        "spdxVersion": "SPDX-2.3",
        "dataLicense": "CC0-1.0",
        "SPDXID": "SPDXRef-DOCUMENT",
        "name": "openstor-" + tag,
        "documentNamespace": (
            "https://github.com/openstor/openstor/releases/download/" + tag + "/"
            + "source-" + source_sha + "/" + candidate.sbom_name(tag)
        ),
        "creationInfo": {
            "created": datetime.now(timezone.utc).isoformat(timespec="seconds").replace("+00:00", "Z"),
            "creators": ["Tool: openstor-build-release.py"],
        },
        "files": [
            {
                "SPDXID": "SPDXRef-File-" + path.name,
                "fileName": "./" + path.name,
                "checksums": [
                    {"algorithm": "SHA1", "checksumValue": file_sha1(path)},
                    {"algorithm": "SHA256", "checksumValue": file_digest(path)},
                ],
            }
            for path in binaries
        ],
        "packages": [
            {
                "SPDXID": "SPDXRef-Package-openstor",
                "name": "openstor",
                "versionInfo": tag,
                "downloadLocation": "https://github.com/openstor/openstor/releases/tag/" + tag,
                "filesAnalyzed": False,
                "licenseConcluded": "Apache-2.0",
                "licenseDeclared": "Apache-2.0",
            },
            {
                "SPDXID": "SPDXRef-Package-openstor-console",
                "name": "openstor-console",
                "versionInfo": console_pin["version"],
                "downloadLocation": console_pin["url"],
                "filesAnalyzed": False,
                "licenseConcluded": "NOASSERTION",
                "licenseDeclared": "Apache-2.0",
                "checksums": [{"algorithm": "SHA256", "checksumValue": console_pin["sha256"]}],
                "externalRefs": [{
                    "referenceCategory": "OTHER",
                    "referenceType": "vcs",
                    "referenceLocator": (
                        "git+https://github.com/openstor/console@" + console_pin["console_commit"]
                    ),
                }],
            },
        ],
        "relationships": [
            {
                "spdxElementId": "SPDXRef-DOCUMENT",
                "relatedSpdxElement": "SPDXRef-Package-openstor",
                "relationshipType": "DESCRIBES",
            },
            {
                "spdxElementId": "SPDXRef-Package-openstor",
                "relatedSpdxElement": "SPDXRef-Package-openstor-console",
                "relationshipType": "DEPENDS_ON",
            },
        ],
    }
    for path in binaries:
        document["relationships"].append({
            "spdxElementId": "SPDXRef-Package-openstor",
            "relatedSpdxElement": "SPDXRef-File-" + path.name,
            "relationshipType": "CONTAINS",
        })
    for name, row in libraries.items():
        package_id = "SPDXRef-Package-openstor-" + name
        document["packages"].append({
            "SPDXID": package_id,
            "name": row["module"],
            "versionInfo": row["version"],
            "downloadLocation": "NOASSERTION",
            "filesAnalyzed": False,
            "licenseConcluded": "NOASSERTION",
            "licenseDeclared": "NOASSERTION",
            "externalRefs": [{
                "referenceCategory": "OTHER",
                "referenceType": "vcs",
                "referenceLocator": "git+https://" + row["module"].removesuffix("/v8") + "@" + row["commit"],
            }],
        })
        document["relationships"].append({
            "spdxElementId": "SPDXRef-Package-openstor",
            "relatedSpdxElement": package_id,
            "relationshipType": "DEPENDS_ON",
        })
    path = output / candidate.sbom_name(tag)
    write_json(path, document)
    return path


def build_provenance(tag, source_sha, console_pin, libraries, output, subject_paths):
    dependencies = [
        {
            "uri": "git+https://github.com/openstor/openstor@" + source_sha,
            "digest": {"gitCommit": source_sha},
        },
        {
            "uri": console_pin["url"],
            "digest": {"sha256": console_pin["sha256"]},
        },
    ]
    dependencies.extend(
        {
            "uri": "go:" + row["module"] + "@" + row["version"],
            "digest": {"gitCommit": row["commit"]},
        }
        for row in libraries.values()
    )
    statement = {
        "_type": "https://in-toto.io/Statement/v1",
        "subject": [
            {"name": path.name, "digest": {"sha256": file_digest(path)}}
            for path in sorted(subject_paths, key=lambda item: item.name)
        ],
        "predicateType": "https://slsa.dev/provenance/v1",
        "predicate": {
            "buildDefinition": {
                "buildType": "https://openstor.dev/buildtypes/openstor-server-release/v1",
                "externalParameters": {
                    "repository": "https://github.com/openstor/openstor",
                    "tag": tag,
                },
                "resolvedDependencies": dependencies,
            },
            "runDetails": {
                "builder": {"id": "https://openstor.dev/builders/build-release.py/v1"},
            },
        },
    }
    path = output / candidate.provenance_name(tag)
    write_json(path, statement)
    return path


def build_release(tag, output, source=ROOT, console_archive=None):
    version = preflight.release_version(tag)
    source, output = Path(source).resolve(), Path(output).resolve()
    if output == source or source in output.parents:
        raise ValueError("output must be outside the source repository to preserve clean VCS metadata")
    if output.exists() and (not output.is_dir() or any(output.iterdir())):
        raise ValueError("output must be a new or empty directory")
    sha = clean_source(source)
    libraries = preflight.library_pins(source)
    console_pin = console_fetch.load_pin(source / "buildscripts/console-asset.json")
    console_data = console_fetch.read_asset(console_pin, console_archive)
    console_fetch.verify_extracted(
        console_data,
        source / "internal/console/web/static",
        source / "internal/console/web/asset_identity.go",
        console_pin,
    )
    console_asset = console_fetch.console_evidence(console_pin)
    env = dict(os.environ, CGO_ENABLED="0", GO111MODULE="on",
               OPENSTOR_RELEASE="RELEASE", OPENSTOR_BUILD_COMMIT=sha)
    for key in ("GOOS", "GOARCH", "OPENSTOR_HOTFIX"):
        env.pop(key, None)
    ldflags = subprocess.run(
        ["go", "run", "buildscripts/gen-ldflags.go", version],
        cwd=source, env=env, check=True, capture_output=True, text=True,
    ).stdout.strip()
    if not ldflags:
        raise ValueError("release linker flags are empty")
    output.mkdir(parents=True, exist_ok=True)
    assets = []
    for goos, goarch in TARGETS:
        name = f"openstor-{goos}-{goarch}" + (".exe" if goos == "windows" else "")
        target = output / name
        subprocess.run(
            ["go", "build", "-tags", "kqueue", "-trimpath", "-ldflags", ldflags,
             "-o", str(target), "."],
            cwd=source, env=dict(env, GOOS=goos, GOARCH=goarch), check=True,
        )
        assets.append(target)
    for name in candidate.LEGAL_NAMES:
        shutil.copyfile(source / name, output / name)
    sbom = build_sbom(tag, sha, console_pin, libraries, output, assets)
    if clean_source(source) != sha:
        raise ValueError("source commit changed while building")
    # This binary-only placeholder deliberately fails image promotion validation.
    # The draft workflow replaces it with the actual, smoke-tested image digests.
    manifest = {"schema_version": 1, "tag": tag, "source_sha": sha,
                "tested_dependencies": libraries, "console_asset": console_asset, "images": []}
    manifest_path = output / "release-manifest.json"
    write_json(manifest_path, manifest)
    subject_paths = assets + [output / name for name in candidate.LEGAL_NAMES] + [sbom]
    build_provenance(tag, sha, console_pin, libraries, output, subject_paths)
    candidate.write_checksums(output, tag)
    return manifest


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("tag", help="RELEASE.YYYY-MM-DDTHH-MM-SSZ")
    parser.add_argument("--output", required=True, type=Path, help="new or empty directory outside source")
    parser.add_argument("--source-dir", type=Path, default=ROOT, help="clean Git source checkout")
    parser.add_argument(
        "--console-asset", type=Path,
        help="local pinned Console archive; when omitted, download and verify the durable pin URL",
    )
    args = parser.parse_args()
    try:
        build_release(args.tag, args.output, args.source_dir, args.console_asset)
    except (ValueError, OSError, subprocess.CalledProcessError, zipfile.BadZipFile,
            preflight.PreflightError) as exc:
        print(f"release build failed: {exc}", file=sys.stderr)
        return 1
    print(f"Built release binaries and checksums in {args.output.resolve()}; no publication performed.")
    return 0


if __name__ == "__main__":
    sys.exit(main())
