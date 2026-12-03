"""Move the version in every place a release pull request needs it.

    python scripts/bump_version.py 0.4.11 --title "Short headline" --change "First line." --change "Second line."
    python scripts/bump_version.py 0.4.11 --title "..." --change "..." --date 2026-12-03 --pr 38

Writes goalie/rules.json and web/rules.json (the package version is read from there), a new entry at the top of
web/versions.json, CHANGELOG.md (through make_changelog.py), and the version in the examples of README.md and
web/app.js. It commits nothing and uploads nothing: after the pull request is merged, .github/workflows/publish.yml
does the rest (see docs/RELEASING.md). Check the result with  python tests/run_all.py
"""

from __future__ import annotations

import argparse
import datetime
import json
import re
import subprocess
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
RULE_FILES = [ROOT / "goalie" / "rules.json", ROOT / "web" / "rules.json"]
VERSIONS = ROOT / "web" / "versions.json"

# Places where an example names the current version. {v} is the version, without the leading "v".
EXAMPLES = {
    "README.md": [
        "real output of {v}",
        "Goalie {v}: ",
        "[{v} release](https://github.com/juw12/goalie/releases/tag/v{v})",
        "juw12/goalie@v{v}",
        "rev: v{v}",
    ],
    "web/app.js": ["juw12/goalie@v{v}"],
}


def as_numbers(version: str) -> list[int]:
    return [int(part) for part in version.split(".")]


def read(path: Path) -> str:
    return path.read_bytes().decode("utf-8")


def write(path: Path, text: str) -> None:
    path.write_bytes(text.encode("utf-8"))  # bytes: line endings stay as they are


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__.split("\n")[0])
    parser.add_argument("version", help="the new version, x.y.z")
    parser.add_argument("--title", required=True, help="headline of the release (becomes the release title)")
    parser.add_argument("--change", action="append", required=True, help="one line of the notes; repeat for more")
    parser.add_argument("--date", default=datetime.date.today().isoformat(), help="YYYY-MM-DD, default today")
    parser.add_argument("--pr", type=int, help="number of the pull request, if known")
    args = parser.parse_args(argv)

    new = args.version.lstrip("v")
    if not re.fullmatch(r"\d+\.\d+\.\d+", new):
        parser.error("version must look like 0.4.11")
    if not re.fullmatch(r"\d{4}-\d{2}-\d{2}", args.date):
        parser.error("date must look like 2026-12-03")
    old = json.loads(read(RULE_FILES[0]))["version"]
    if as_numbers(new) <= as_numbers(old):
        parser.error(f"{new} is not above the current version {old}")

    problems = []
    planned: list[tuple[Path, str]] = []
    for path in RULE_FILES:
        text = read(path)
        marker = f'"version": "{old}"'
        if text.count(marker) != 1:
            problems.append(f"{path.relative_to(ROOT)}: expected one {marker}")
        planned.append((path, text.replace(marker, f'"version": "{new}"')))
    for name, patterns in EXAMPLES.items():
        path = ROOT / name
        text = read(path)
        for pattern in patterns:
            wanted = pattern.format(v=old)
            if wanted not in text:
                problems.append(f"{name}: no \"{wanted}\" (the example moved: change EXAMPLES in this script)")
            text = text.replace(wanted, pattern.format(v=new))
        planned.append((path, text))

    data = json.loads(read(VERSIONS))
    if any(release["version"] == new for release in data["releases"]):
        problems.append(f"web/versions.json already has {new}")
    entry = {"version": new, "date": args.date, "title": args.title.strip(),
             "changes": [change.strip() for change in args.change]}
    if args.pr:
        entry["pr"] = args.pr
    data["releases"].insert(0, entry)
    planned.append((VERSIONS, json.dumps(data, indent=2, ensure_ascii=False) + "\n"))

    if problems:
        print("\n".join(f"STOP  {problem}" for problem in problems))
        print("nothing was written")
        return 1
    for path, text in planned:
        write(path, text)
    done = subprocess.run([sys.executable, str(ROOT / "scripts" / "make_changelog.py")], cwd=ROOT)
    if done.returncode != 0:
        return done.returncode
    print(f"{old} -> {new} in: " + ", ".join(str(path.relative_to(ROOT)).replace("\\", "/") for path, _ in planned)
          + ", CHANGELOG.md")
    print("next: python tests/run_all.py, then open the pull request. The merge publishes it (docs/RELEASING.md).")
    return 0


if __name__ == "__main__":
    sys.exit(main())
