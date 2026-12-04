"""GitHub's "Latest" label must sit on the newest version.

    python scripts/latest_label.py --flag 0.4.12       prints --latest when v0.4.12 is the highest vX.Y.Z tag on origin,
                                                       else --latest=false (the Publish workflow hands it to gh)
    python scripts/latest_label.py --check             newest vX.Y.Z tag = the release GitHub calls latest = the newest
                                                       agent-goalie on PyPI; exit 1 when they are out of step
    python scripts/latest_label.py --check --skip-pypi the same without PyPI (right after a release it can lag)

Why: on 4 Dec 2026 the label was found on v0.4.8 while v0.4.11 was the newest release. It had moved there while
the release page was being saved in the browser. Nothing failed, so nothing reported it (docs/RELEASING.md).
The desktop-* and android-* tags are other downloads and never count here.
"""

import json
import os
import re
import subprocess
import sys
import urllib.request
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
REPO = os.environ.get("GITHUB_REPOSITORY", "juw12/goalie")
PACKAGE = "agent-goalie"


def version_key(tag: str):
    """(0, 4, 11) for "v0.4.11" or "0.4.11"; None for every other name."""
    match = re.fullmatch(r"v?(\d+)\.(\d+)\.(\d+)", tag.strip())
    return tuple(int(part) for part in match.groups()) if match else None


def newest(tags):
    """The highest x.y.z among these tag names, as "0.4.11", or None. Compared as numbers: 0.4.10 is above 0.4.9."""
    keys = [key for key in (version_key(tag) for tag in tags) if key is not None]
    return ".".join(str(part) for part in max(keys)) if keys else None


def flag(version: str, tags) -> str:
    """What gh release create gets for this version, given the tags that exist (its own tag included or not)."""
    return "--latest" if newest(list(tags) + [version]) == newest([version]) else "--latest=false"


def remote_tags():
    listing = subprocess.run(
        ["git", "ls-remote", "--tags", "--refs", "origin"], cwd=ROOT, capture_output=True, text=True, check=True
    ).stdout
    return [line.split("refs/tags/", 1)[1] for line in listing.splitlines() if "refs/tags/" in line]


def read_json(url: str):
    headers = {"User-Agent": "goalie-latest-label", "Accept": "application/json"}
    token = os.environ.get("GITHUB_TOKEN") or os.environ.get("GH_TOKEN")
    if token and url.startswith("https://api.github.com/"):
        headers["Authorization"] = f"Bearer {token}"
    with urllib.request.urlopen(urllib.request.Request(url, headers=headers), timeout=30) as response:
        return json.load(response)


def check(skip_pypi: bool) -> int:
    tagged = newest(remote_tags())
    labelled = read_json(f"https://api.github.com/repos/{REPO}/releases/latest")["tag_name"]
    print(f"newest tag: v{tagged}")
    print(f"GitHub's latest release: {labelled}")
    problems = []
    if labelled != f"v{tagged}":
        problems.append(
            f'the "Latest" label is on {labelled}, the newest tag is v{tagged}. Fix: '
            f"gh release edit v{tagged} --latest --repo {REPO}"
        )
    if not skip_pypi:
        on_pypi = read_json(f"https://pypi.org/pypi/{PACKAGE}/json")["info"]["version"]
        print(f"newest on PyPI: {on_pypi}")
        if on_pypi != tagged:
            problems.append(f"PyPI has {PACKAGE} {on_pypi}, the newest tag is v{tagged}")
    for problem in problems:
        print(f"OUT OF STEP  {problem}")
    if not problems:
        print("ok: in step")
    return 1 if problems else 0


def main(argv) -> int:
    if "--flag" in argv:
        position = argv.index("--flag") + 1
        if position >= len(argv) or version_key(argv[position]) is None:
            print("--flag needs a version like 0.4.12", file=sys.stderr)
            return 2
        print(flag(argv[position], remote_tags()))
        return 0
    if "--check" in argv:
        return check("--skip-pypi" in argv)
    print(__doc__, file=sys.stderr)
    return 2


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
