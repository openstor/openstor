#!/usr/bin/env python3
"""Read-only release validation; requires only Python 3 and Git.

Fetch origin/main and tags before running locally. This script never fetches,
creates/pushes a tag, publishes artifacts, or claims that remote CI has passed.
"""

import argparse
from datetime import datetime
from pathlib import Path
import re
import subprocess
import sys


class PreflightError(Exception):
    """A release prerequisite is not satisfied."""


LIBRARY_MODULES = {
    'sdk': 'github.com/openstor/openstor-sdk/v8',
    'kits': 'github.com/openstor/openstor-kits',
}
REVIEWED_LIBRARY_COMMITS = {
    ('github.com/openstor/openstor-sdk/v8', 'v8.0.2-0.20261227005821-16355978ebdf'):
        '16355978ebdf6dc246b4b45ba6206b07b2634b2d',
    ('github.com/openstor/openstor-kits', 'v1.0.0'):
        '7ea2b7e3d320b0caaed9daa60c69ad4b38cf967f',
}
PSEUDO_VERSION = re.compile(
    r'^v[0-9]+\.[0-9]+\.[0-9]+-(?:[0-9A-Za-z.-]+\.)?[0-9]{14}-[0-9a-f]{12}$')


def library_pins(root: Path) -> dict:
    """Read pinned internal library commits recorded for the release."""
    path = Path(root) / 'go.mod'
    if not path.is_file():
        raise PreflightError('go.mod is required to record tested library commits')
    mod = path.read_text(encoding='utf-8')
    if re.search(r'(?m)^\s*replace\b', mod):
        raise PreflightError('go.mod must not contain replace directives')
    pins = {}
    for name, module in LIBRARY_MODULES.items():
        matches = re.findall(r'^\s*' + re.escape(module) + r'\s+(\S+)\s*(?://.*)?$', mod, re.M)
        if len(matches) != 1:
            raise PreflightError('go.mod must pin ' + module + ' once')
        version = matches[0]
        if not re.fullmatch(r'v[0-9]+\.[0-9]+\.[0-9]+(?:[-+][0-9A-Za-z.-]+)?', version):
            raise PreflightError('invalid Go module pin for ' + module)
        commit = REVIEWED_LIBRARY_COMMITS.get((module, version))
        if commit is None and PSEUDO_VERSION.fullmatch(version):
            commit = version[-12:]
        if commit is None:
            raise PreflightError('no reviewed commit for ' + module + ' ' + version)
        pins[name] = {'module': module, 'version': version, 'commit': commit}
    return pins


def release_version(tag: str) -> str:
    if not re.fullmatch(
        r"RELEASE\.[0-9]{4}-[0-9]{2}-[0-9]{2}T[0-9]{2}-[0-9]{2}-[0-9]{2}Z", tag
    ):
        raise PreflightError("use RELEASE.YYYY-MM-DDTHH-MM-SSZ (UTC), not SemVer")
    try:
        stamp = datetime.strptime(tag, "RELEASE.%Y-%m-%dT%H-%M-%SZ")
    except ValueError as exc:
        raise PreflightError("release tag contains an invalid UTC date/time") from exc
    return stamp.isoformat(timespec="seconds") + "Z"


def git(root: Path, *args: str) -> str:
    result = subprocess.run(
        ["git", *args], cwd=root, text=True, capture_output=True, check=False
    )
    if result.returncode:
        raise PreflightError(result.stderr.strip() or "git command failed")
    return result.stdout.strip()


def check_release(tag: str, root: Path, existing: bool = False) -> dict:
    version = release_version(tag)
    root = Path(git(root, "rev-parse", "--show-toplevel"))
    if git(root, "status", "--porcelain", "--untracked-files=all"):
        raise PreflightError("working tree is dirty; commit/stash changes first")
    head = git(root, "rev-parse", "--verify", "HEAD^{commit}")
    main = git(root, "rev-parse", "--verify", "refs/remotes/origin/main^{commit}")
    if existing:
        tagged = git(root, "rev-parse", "--verify", f"refs/tags/{tag}^{{commit}}")
        if tagged != head:
            raise PreflightError("checked-out HEAD does not match the requested tag")
        git(root, "merge-base", "--is-ancestor", head, main)
    else:
        branch = git(root, "symbolic-ref", "--quiet", "--short", "HEAD")
        if branch != "main" or head != main:
            raise PreflightError("release from main at the freshly fetched origin/main")
        tags = git(root, "tag", "--list", tag)
        if tags:
            raise PreflightError("tag already exists; never move or reuse a release tag")
    notes = root / "RELEASE_NOTES.md"
    if not notes.is_file() or not notes.read_text(encoding="utf-8").strip():
        raise PreflightError("RELEASE_NOTES.md must exist and contain reviewed notes")
    pins = library_pins(root)
    return {
        "tag": tag, "version": version, "sha": head,
        "sdk_version": pins["sdk"]["version"], "sdk_commit": pins["sdk"]["commit"],
        "kits_version": pins["kits"]["version"], "kits_commit": pins["kits"]["commit"],
    }


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("tag", help="RELEASE.YYYY-MM-DDTHH-MM-SSZ")
    parser.add_argument("--existing", action="store_true", help="validate a checked-out tag in CI")
    args = parser.parse_args()
    try:
        metadata = check_release(args.tag, Path.cwd(), args.existing)
    except (PreflightError, OSError, UnicodeError) as exc:
        print(f"release preflight failed: {exc}", file=sys.stderr)
        return 1
    # Strict tag/date validation and Git-generated SHAs make these safe for
    # GITHUB_OUTPUT. Keep stdout machine-readable and diagnostics on stderr.
    for key, value in metadata.items():
        print(f"{key}={value}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
