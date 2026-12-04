"""Version history: one list (web/versions.json), shown in the app, CHANGELOG.md in step.

    python tests/test_versions.py
Fails when the version in rules.json moves without a newest entry to match, so the list cannot fall behind.
"""

import json
import re
import subprocess
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
WEB = ROOT / "web"
failures = []


def check(condition, message):
    if not condition:
        failures.append(message)


data = json.loads((WEB / "versions.json").read_text(encoding="utf-8"))
releases = data["releases"]
check(len(releases) > 0, "versions.json lists no release")
for release in releases:
    label = release.get("version", "?")
    check(re.fullmatch(r"\d+\.\d+\.\d+", str(release.get("version", ""))) is not None, f"{label}: version is not x.y.z")
    check(re.fullmatch(r"\d{4}-\d{2}-\d{2}", str(release.get("date", ""))) is not None, f"{label}: date is not YYYY-MM-DD")
    check(bool(str(release.get("title", "")).strip()), f"{label}: no title")
    changes = release.get("changes")
    check(isinstance(changes, list) and len(changes) > 0, f"{label}: no changes listed")
    check(all(isinstance(change, str) and change.strip() for change in changes or []), f"{label}: an empty change")

version_ids = [release["version"] for release in releases]
check(len(version_ids) == len(set(version_ids)), "a version is listed twice")


def sort_key(release):
    return (release["date"], [int(part) for part in release["version"].split(".")])


check(releases == sorted(releases, key=sort_key, reverse=True), "versions.json is not newest first")

shipping = json.loads((ROOT / "goalie" / "rules.json").read_text(encoding="utf-8"))["version"]
check(
    version_ids[0] == shipping,
    f"rules.json says {shipping} but the newest entry in web/versions.json is {version_ids[0]}: add the entry",
)

changelog = subprocess.run(
    [sys.executable, "scripts/make_changelog.py", "--check"], cwd=ROOT, capture_output=True, text=True
)
check(changelog.returncode == 0, changelog.stdout.strip() or changelog.stderr.strip())

index_html = (WEB / "index.html").read_text(encoding="utf-8")
check('id="versions-open"' in index_html, "index.html has no Version history button")
check('id="versions-dialog"' in index_html, "index.html has no Version history dialog")
check('<script src="versions.js"></script>' in index_html, "index.html does not load versions.js")

viewer = (WEB / "versions.js").read_text(encoding="utf-8")
check('fetch("versions.json")' in viewer, "versions.js does not read versions.json")
viewer_code = re.sub(r"//.*", "", viewer)
check(
    not re.findall(r"\.(?:inner|outer)HTML\s*=|insertAdjacentHTML|document\.write|\beval\(", viewer_code),
    "versions.js inserts HTML or evals code",
)

shell_block = re.search(r"SHELL_FILES = \[(.*?)\];", (WEB / "sw.js").read_text(encoding="utf-8"), re.S)
cached = re.findall(r'"([^"]+)"', shell_block.group(1)) if shell_block else []
for needed in ("versions.js", "versions.json"):
    check(needed in cached, f"sw.js does not cache {needed} (Version history would not open offline)")

sys.path.insert(0, str(ROOT / "scripts"))
import release_notes  # noqa: E402  (the Publish workflow takes the title and notes of a release from it)

check(release_notes.current_version() == version_ids[0], "release_notes.py reads another version than versions.json")
for version_id in version_ids:
    found = release_notes.entry(version_id)
    check(bool(found and found[0] and found[1]), f"release_notes.py finds no title or notes for {version_id}")

import latest_label  # noqa: E402  (the Publish workflow asks it whether a release gets GitHub's "Latest" label)

tag_names = ["v0.4.8", "v0.4.11", "v0.4.10", "v0.4.9", "desktop-v0.5.0", "android-v0.4.9", "v1.0", "nightly"]
check(latest_label.newest(tag_names) == "0.4.11", "latest_label.newest: 0.4.11 is not the newest of the sample tags")
check(latest_label.newest(["desktop-v0.5.0", "nightly"]) is None, "latest_label.newest counts a tag that is not vX.Y.Z")
check(latest_label.flag("0.4.12", tag_names) == "--latest", "latest_label.flag: a new highest version is not --latest")
check(latest_label.flag("0.4.11", tag_names) == "--latest", "latest_label.flag: the highest tag itself is not --latest")
check(latest_label.flag("0.4.9", tag_names) == "--latest=false", "latest_label.flag: an older version takes the label")
check(latest_label.flag("0.4.1", []) == "--latest", "latest_label.flag: the first release is not --latest")

sys.path.insert(0, str(ROOT / "tools"))
import compare_release  # noqa: E402  (the Publish workflow installs the new version from PyPI with it)


class Answer:
    def __init__(self, returncode):
        self.returncode = returncode


def pip_that_fails(times):
    """A stand-in for pip: fails that many times, then works. Counts calls and waits."""
    seen = {"calls": 0, "waits": []}

    def run(command):
        seen["calls"] += 1
        return Answer(1 if seen["calls"] <= times else 0)

    return seen, run, seen["waits"].append


seen, fake_run, fake_sleep = pip_that_fails(2)
took = compare_release.pip_install(["pip"], "agent-goalie==9.9.9", tries=6, wait=20, run=fake_run, sleep=fake_sleep)
check(took == 3 and seen["waits"] == [20, 20], "compare_release.pip_install: an index that lags twice is not tried a third time")
seen, fake_run, fake_sleep = pip_that_fails(0)
took = compare_release.pip_install(["pip"], "agent-goalie==9.9.9", run=fake_run, sleep=fake_sleep)
check(took == 1 and seen["waits"] == [], "compare_release.pip_install: an install that works at once waits anyway")
seen, fake_run, fake_sleep = pip_that_fails(99)
try:
    compare_release.pip_install(["pip"], "agent-goalie==9.9.9", tries=3, wait=1, run=fake_run, sleep=fake_sleep)
    check(False, "compare_release.pip_install: a version that never appears does not stop the run")
except SystemExit as stopped:
    check(seen["calls"] == 3 and seen["waits"] == [1, 1] and "failed 3 times" in str(stopped),
          "compare_release.pip_install: gives up after another number of tries than asked")

if failures:
    print("\n".join(f"FAIL  {message}" for message in failures))
    sys.exit(1)
print(f"ok: {len(releases)} releases, newest {version_ids[0]} = shipping version, CHANGELOG.md in step")
