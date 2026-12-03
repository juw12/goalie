"""Title and notes of one release, read from CHANGELOG.md (which is generated from web/versions.json).

    python scripts/release_notes.py              notes of the version in goalie/rules.json
    python scripts/release_notes.py 0.4.10       notes of that version
    python scripts/release_notes.py --title      the release title, e.g. "Goalie v0.4.10: short encoded text is decoded too"
    python scripts/release_notes.py --version    the version in goalie/rules.json

The Publish workflow uses this, so a release needs no hand-written notes. Exit 1 if the version has no entry.
"""

import json
import re
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
REPO_URL = "https://github.com/juw12/goalie"


def current_version() -> str:
    return json.loads((ROOT / "goalie" / "rules.json").read_text(encoding="utf-8"))["version"]


def entry(version: str):
    """(headline, body lines) of the CHANGELOG section for this version, or None."""
    text = (ROOT / "CHANGELOG.md").read_text(encoding="utf-8")
    match = re.search(rf"^## {re.escape(version)} \(([0-9-]+)\): (.+)$", text, re.M)
    if not match:
        return None
    rest = text[match.end():]
    next_section = re.search(r"^## ", rest, re.M)
    body = rest[: next_section.start()] if next_section else rest
    return match.group(2).strip(), body.strip()


def title(version: str, headline: str) -> str:
    return f"Goalie v{version}: {headline[0].lower()}{headline[1:]}"


def notes(version: str, body: str) -> str:
    return "\n".join([
        body,
        "",
        f"Install: `pip install agent-goalie=={version}` ([PyPI](https://pypi.org/project/agent-goalie/{version}/)). "
        "The wheel and the source archive attached below are the files that were uploaded to PyPI.",
        "",
        f"Every release: [CHANGELOG.md]({REPO_URL}/blob/main/CHANGELOG.md).",
    ])


def main(argv) -> int:
    flags = [a for a in argv if a.startswith("--")]
    versions = [a for a in argv if not a.startswith("--")]
    version = versions[0].lstrip("v") if versions else current_version()
    if "--version" in flags:
        print(version)
        return 0
    found = entry(version)
    if not found:
        print(f"CHANGELOG.md has no entry for {version}: add it to web/versions.json and run "
              "scripts/make_changelog.py", file=sys.stderr)
        return 1
    headline, body = found
    sys.stdout.reconfigure(encoding="utf-8")
    print(title(version, headline) if "--title" in flags else notes(version, body))
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
