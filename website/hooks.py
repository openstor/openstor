"""MkDocs build hooks: resolve repository-root and excluded links on GitHub."""

import posixpath
from pathlib import Path
import re
from urllib.parse import quote

LINK = re.compile(r'(!?)\[([^\]]*)\]\(([^)\s]+)(\s+"[^"]*")?\)')
GITHUB = "https://github.com/openstor/openstor/blob/main/"
RAW = "https://raw.githubusercontent.com/openstor/openstor/main/"
AVAILABLE = set()


def on_files(files, config):
    AVAILABLE.clear()
    AVAILABLE.update(file.src_uri for file in files)


def on_page_markdown(markdown, page, config, files):
    docs_dir = Path(config["docs_dir"]).resolve()
    page_dir = posixpath.dirname(page.file.src_uri)

    def replace(match):
        bang, label, target, title = match.groups()
        if target.startswith(("http://", "https://", "mailto:", "#", "/")):
            return match.group(0)
        path, sep, anchor = target.partition("#")
        if not path:
            return match.group(0)
        resolved = posixpath.normpath(posixpath.join(page_dir, path))
        # Links escaping docs_dir belong to repository files (README, SECURITY,
        # source files, license templates). Point them at the canonical GitHub
        # path instead of emitting broken ../ links on the website.
        if resolved == ".." or resolved.startswith("../"):
            repo_path = resolved.removeprefix("../")
            base = RAW if bang else GITHUB
            url = base + quote(repo_path, safe="/")
            if sep:
                url += "#" + anchor
            suffix = title or ""
            return f"{bang}[{label}]({url}{suffix})"
        if resolved.endswith(".md"):
            if resolved in AVAILABLE:
                return match.group(0)
        elif (docs_dir / resolved).exists():
            return match.group(0)
        # Excluded historical pages are still available in the repository.
        repo_path = "docs/" + resolved
        base = RAW if bang else GITHUB
        url = base + quote(repo_path, safe="/")
        if sep:
            url += "#" + anchor
        suffix = title or ""
        return f"{bang}[{label}]({url}{suffix})"

    return LINK.sub(replace, markdown)
