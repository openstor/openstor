#!/usr/bin/env python3
"""Create validated release manifests and plan read-only digest promotion."""
import argparse
from datetime import datetime
import json
from pathlib import Path
import re
import sys


PSEUDO_VERSION = re.compile(
    r'^v[0-9]+\.[0-9]+\.[0-9]+-(?:[0-9A-Za-z.-]+\.)?[0-9]{14}-[0-9a-f]{12}$')
LIBRARY_MODULES = {
    'sdk': 'github.com/openstor/openstor-sdk/v8',
    'kits': 'github.com/openstor/openstor-kits',
}


def validate_dependencies(dependencies):
    if not isinstance(dependencies, dict) or set(dependencies) != {'sdk', 'kits'}:
        raise ValueError('release manifest has no tested SDK and kits dependencies')
    normalized = {}
    for name, module in LIBRARY_MODULES.items():
        row = dependencies.get(name)
        if not isinstance(row, dict) or set(row) != {'module', 'version', 'commit'}:
            raise ValueError('invalid ' + name + ' dependency schema')
        if row.get('module') != module:
            raise ValueError('invalid ' + name + ' dependency module')
        version, commit = row.get('version'), row.get('commit')
        if not isinstance(version, str) or not version.strip():
            raise ValueError('missing ' + name + ' dependency version')
        if not isinstance(commit, str) or not re.fullmatch(r'(?:[0-9a-f]{12}|[0-9a-f]{40})', commit):
            raise ValueError('invalid ' + name + ' dependency commit')
        if PSEUDO_VERSION.fullmatch(version) and not commit.startswith(version[-12:]):
            raise ValueError(name + ' dependency commit does not match pseudo-version')
        normalized[name] = {'module': module, 'version': version, 'commit': commit}
    return normalized


def release_time(tag):
    if not isinstance(tag, str) or not re.fullmatch(r"RELEASE\.[0-9]{4}-[0-9]{2}-[0-9]{2}T[0-9]{2}-[0-9]{2}-[0-9]{2}Z", tag):
        raise ValueError("invalid release tag")
    return datetime.strptime(tag, "RELEASE.%Y-%m-%dT%H-%M-%SZ")


def image_repository(repository):
    """Derive the single canonical GHCR image identity."""
    if not isinstance(repository, str) or not re.fullmatch(r"[A-Za-z0-9_.-]+/[A-Za-z0-9_.-]+", repository):
        raise ValueError("invalid repository")
    segments = repository.split("/")
    if any(seg in (".", "..") for seg in segments):
        raise ValueError("invalid repository segment")
    return "ghcr.io/" + repository.lower()


def validate_tag_string(value, field):
    if (not isinstance(value, str) or not re.fullmatch(r"[A-Za-z0-9._+-]+", value)
            or ".." in value or value.lower() in ("latest", "head", "main", "master")):
        raise ValueError("invalid " + field)
    return value


def validate_console_asset(console_asset):
    if not isinstance(console_asset, dict):
        raise ValueError("release manifest console_asset is missing")
    expected = {
        "version", "sha256", "source_repository", "source_tag", "source_commit",
        "console_repository", "console_tag", "console_commit",
    }
    if set(console_asset) != expected:
        raise ValueError("release manifest console_asset has an unexpected schema")
    for key in ("version", "source_tag", "console_tag"):
        validate_tag_string(console_asset.get(key), "console_asset " + key)
    for key in ("source_repository", "console_repository"):
        value = console_asset.get(key)
        if not isinstance(value, str) or not re.fullmatch(r"[A-Za-z0-9_.-]+/[A-Za-z0-9_.-]+", value):
            raise ValueError("invalid console_asset " + key)
        if any(seg in (".", "..") for seg in value.split("/")):
            raise ValueError("invalid console_asset repository segment " + key)
    if console_asset["console_repository"] != "openstor/console":
        raise ValueError("invalid console_asset console_repository")
    if console_asset["console_tag"] != console_asset["version"]:
        raise ValueError("invalid console_asset console_tag")
    sha256 = console_asset.get("sha256")
    if (not isinstance(sha256, str) or not re.fullmatch(r"[0-9a-f]{64}", sha256)
            or sha256 == "0" * 64):
        raise ValueError("invalid console_asset sha256")
    for key in ("source_commit", "console_commit"):
        value = console_asset.get(key)
        if (not isinstance(value, str) or not re.fullmatch(r"[0-9a-f]{40}", value)
                or value == "0" * 40):
            raise ValueError("invalid console_asset " + key)
    return console_asset


def validate_manifest(tag, manifest, source_sha, repository):
    """Apply the same identity checks before publication and before promotion."""
    release_time(tag)
    if not isinstance(source_sha, str) or not re.fullmatch(r"[0-9a-f]{40}", source_sha):
        raise ValueError("invalid source SHA")
    expected = image_repository(repository)
    manifest_keys = {"schema_version", "tag", "source_sha", "tested_dependencies", "console_asset", "images"}
    if not isinstance(manifest, dict) or set(manifest) != manifest_keys:
        raise ValueError("release manifest has an unexpected schema")
    if type(manifest.get("schema_version")) is not int or manifest["schema_version"] != 1:
        raise ValueError("unsupported release manifest")
    if manifest.get("tag") != tag or manifest.get("source_sha") != source_sha:
        raise ValueError("release manifest does not match the current tag commit")
    validate_dependencies(manifest.get("tested_dependencies"))
    validate_console_asset(manifest.get("console_asset"))
    images = manifest.get("images")
    if not isinstance(images, list) or len(images) != 1:
        raise ValueError("release manifest must contain exactly one GHCR image")
    image = images[0]
    if not isinstance(image, dict) or set(image) != {"repository", "digest"}:
        raise ValueError("invalid image entry")
    name, digest = image.get("repository"), image.get("digest")
    if name != expected:
        raise ValueError("unexpected image repository")
    if not isinstance(digest, str) or not re.fullmatch(r"sha256:[0-9a-f]{64}", digest):
        raise ValueError("invalid image digest")
    return images


def build_manifest(tag, source_sha, repository, digest, tested_dependencies=None, console_asset=None):
    """Record tested library commits, Console static asset identity and the GHCR image identity."""
    dependencies = validate_dependencies(tested_dependencies)
    manifest = {
        "schema_version": 1,
        "tag": tag,
        "source_sha": source_sha,
        "tested_dependencies": dependencies,
        "console_asset": validate_console_asset(console_asset),
        "images": [{"repository": image_repository(repository), "digest": digest}],
    }
    validate_manifest(tag, manifest, source_sha, repository)
    return manifest


def promotion_plan(tag, manifest, pages, source_sha, repository):
    candidate = release_time(tag)
    images = validate_manifest(tag, manifest, source_sha, repository)
    if not isinstance(pages, list):
        raise ValueError("invalid published release listing")
    releases = []
    for page in pages:
        releases.extend(page if isinstance(page, list) else [page])
    stable = {}
    for release in releases:
        if not isinstance(release, dict):
            raise ValueError("invalid published release entry")
        if release.get("draft") is not False or release.get("prerelease") is not False:
            continue
        published_tag = release.get("tag_name")
        try:
            stamp = release_time(published_tag)
        except (TypeError, ValueError):
            continue  # Historical releases outside this timestamp scheme.
        stable[published_tag] = stamp
    if tag not in stable:
        raise ValueError("candidate is not a published stable release")
    newest = max(stable, key=stable.get)
    promote = candidate >= stable[newest]
    return {
        "tag": tag, "source_sha": source_sha, "images": images,
        "promote": promote,
        "reason": "newest stable release" if promote else "newer stable release exists: " + newest,
    }


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("tag")
    mode = parser.add_mutually_exclusive_group()
    mode.add_argument("--validate-tag", action="store_true")
    mode.add_argument("--write-manifest", type=Path)
    parser.add_argument("--digest")
    parser.add_argument("--manifest", type=Path)
    parser.add_argument("--published", type=Path)
    parser.add_argument("--source-sha")
    parser.add_argument("--repository")
    args = parser.parse_args()
    try:
        release_time(args.tag)
        if args.validate_tag:
            return 0
        if args.write_manifest:
            existing = (json.loads(args.write_manifest.read_text(encoding="utf-8"))
                        if args.write_manifest.is_file() else None)
            dependencies = (existing.get("tested_dependencies")
                            if isinstance(existing, dict) else None)
            console_asset = (existing.get("console_asset")
                             if isinstance(existing, dict) else None)
            manifest = build_manifest(
                args.tag, args.source_sha, args.repository, args.digest,
                tested_dependencies=dependencies, console_asset=console_asset,
            )
            # Do not open/truncate the destination until every field is valid.
            args.write_manifest.write_text(json.dumps(manifest, indent=2) + "\n", encoding="utf-8")
            return 0
        if not all((args.manifest, args.published, args.source_sha, args.repository)):
            raise ValueError("manifest, published listing, source SHA and repository are required")
        plan = promotion_plan(
            args.tag, json.loads(args.manifest.read_text()),
            json.loads(args.published.read_text()), args.source_sha,
            args.repository,
        )
        print(json.dumps(plan, sort_keys=True))
    except (OSError, TypeError, ValueError) as exc:
        operation = "manifest" if args.write_manifest else "promotion"
        print("release " + operation + " refused: " + str(exc), file=sys.stderr)
        return 1
    return 0


if __name__ == "__main__":
    sys.exit(main())
