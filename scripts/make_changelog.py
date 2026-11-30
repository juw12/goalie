"""Write CHANGELOG.md from web/versions.json, the one list of releases.

    python scripts/make_changelog.py           write CHANGELOG.md
    python scripts/make_changelog.py --check   exit 1 if CHANGELOG.md is out of step
"""

import json
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
VERSIONS = ROOT / "web" / "versions.json"
CHANGELOG = ROOT / "CHANGELOG.md"
REPO_URL = "https://github.com/juw12/hexbane"


def render() -> str:
    data = json.loads(VERSIONS.read_text(encoding="utf-8"))
    lines = [
        "# Changelog",
        "",
        "Generated from `web/versions.json` by `scripts/make_changelog.py`. Do not edit by hand.",
        "The web app shows the same list under \"Version history\" in the footer.",
        "",
    ]
    if data.get("note"):
        lines += [data["note"], ""]
    for release in data["releases"]:
        lines.append(f"## {release['version']} ({release['date']}): {release['title']}")
        lines.append("")
        lines += [f"- {change}" for change in release["changes"]]
        if release.get("pr"):
            lines += ["", f"[Pull request #{release['pr']}]({REPO_URL}/pull/{release['pr']})"]
        lines.append("")
    return "\n".join(lines).rstrip() + "\n"


def main() -> int:
    wanted = render()
    if "--check" in sys.argv[1:]:
        current = CHANGELOG.read_text(encoding="utf-8") if CHANGELOG.exists() else ""
        if current.replace("\r\n", "\n") != wanted:
            print("CHANGELOG.md is out of step with web/versions.json - run python scripts/make_changelog.py")
            return 1
        print("CHANGELOG.md matches web/versions.json")
        return 0
    CHANGELOG.write_text(wanted, encoding="utf-8", newline="\n")
    print(f"wrote {CHANGELOG}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
