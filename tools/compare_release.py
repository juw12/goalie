"""Compare this checkout with a released Goalie: which findings are new, which are gone, and how long both take.

    python tools/compare_release.py                        against the newest agent-goalie on PyPI
    python tools/compare_release.py --install agent-goalie==0.4.9
    python tools/compare_release.py --goalie path/to/goalie   against an already installed command
    python tools/compare_release.py --strict               exit 1 on any difference (a release against its own tag)
    python tools/compare_release.py --also path/to/skills  scan that folder too (the repo itself is always scanned)
    python tools/compare_release.py --root path/to/checkout  use that checkout instead of this one (an older tag)

Both scanners read the same files: this repo and every --also folder. A finding is one (file, rule, line).
Three made-up files of about 1 MB are timed with both; more than 60 seconds on one of them fails the run,
because a scan that takes minutes has happened before (fixed in 0.4.8). The report goes to the terminal and,
in GitHub Actions, to the run summary.
"""

import argparse
import json
import os
import random
import subprocess
import sys
import tempfile
import time
import venv
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
SLOW_SECONDS = 60
INSTALL_TRIES = 6
INSTALL_WAIT_SECONDS = 20
ENV = dict(os.environ, PYTHONUTF8="1", PYTHONIOENCODING="utf-8")


def pip_install(command, spec: str, tries: int = INSTALL_TRIES, wait: float = INSTALL_WAIT_SECONDS,
                run=subprocess.run, sleep=time.sleep) -> int:
    """Run the pip command until it works; returns the number of tries it took.

    Right after an upload PyPI can show the new version to one request and not to the next: the release run of
    0.4.12 downloaded it and, seconds later on the same machine, could not install it.
    """
    for attempt in range(1, tries + 1):
        if run(command).returncode == 0:
            return attempt
        if attempt < tries:
            print(f"pip install {spec} failed (try {attempt} of {tries}); again in {wait:.0f} s", flush=True)
            sleep(wait)
    raise SystemExit(f"pip install {spec} failed {tries} times")


def install(spec: str, folder: Path) -> Path:
    """A clean virtual environment with `spec` in it; returns its goalie command."""
    venv.create(folder, with_pip=True)
    bin_dir = folder / ("Scripts" if os.name == "nt" else "bin")
    python = bin_dir / ("python.exe" if os.name == "nt" else "python")
    pip_install([str(python), "-m", "pip", "install", "--quiet", "--disable-pip-version-check", "--no-cache-dir", spec],
                spec)
    return bin_dir / ("goalie.exe" if os.name == "nt" else "goalie")


def scan(command, path: Path, cwd: Path):
    """(report, seconds) of one scan. cwd is not the repo for the released command, so it cannot import this checkout."""
    started = time.perf_counter()
    result = subprocess.run(command + ["scan", str(path), "--format", "json", "--fail-on", "never"],
                            cwd=cwd, env=ENV, capture_output=True, text=True, encoding="utf-8")
    seconds = time.perf_counter() - started
    if result.returncode != 0:
        raise SystemExit(f"scan failed ({result.returncode}): {' '.join(command)} {path}\n{result.stderr[-2000:]}")
    return json.loads(result.stdout), seconds


def keys(report, label: str):
    return {(f"{label}/{finding['file']}", finding["rule"], finding.get("line", 0)) for finding in report["findings"]}


def speed_files(folder: Path):
    """Three made-up files of about 1 MB each, the same every run."""
    rng = random.Random(20261203)
    letters = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/"
    tokens = "\n".join("key = " + "".join(rng.choice(letters) for _ in range(44)) for _ in range(20000))
    prose = "\n".join(f"See src/components/dashboard/widgets/chart_{n}/renderer/index.ts for the layout of widget {n}."
                      for n in range(11000))
    powers = "\n".join("x = a**b + c**d * e**f" for _ in range(45000))
    made = {}
    for name, text in (("random 44-character tokens", tokens), ("prose with long paths", prose), ("a**b lines", powers)):
        path = folder / (name.replace(" ", "_").replace("*", "x") + ".md")
        path.write_text(text, encoding="utf-8")
        made[name] = path
    return made


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    parser.add_argument("--install", default="agent-goalie", help="what to pip install as the released side")
    parser.add_argument("--goalie", help="an installed goalie command to use as the released side (skips the install)")
    parser.add_argument("--also", action="append", default=[], help="another folder to scan with both")
    parser.add_argument("--strict", action="store_true", help="exit 1 if any finding is new or gone")
    parser.add_argument("--root", default=str(ROOT), help="the checkout to compare (default: the one this file is in)")
    args = parser.parse_args()
    root = Path(args.root).resolve()

    with tempfile.TemporaryDirectory() as tmp:
        tmp = Path(tmp)
        if args.goalie:
            command = Path(args.goalie).resolve()
            if not command.exists() and command.with_suffix(".exe").exists():
                command = command.with_suffix(".exe")
            released = [str(command)]
        else:
            released = [str(install(args.install, tmp / "released"))]
        source = [sys.executable, "-m", "goalie"]
        folders = [("repo", root)] + [(Path(extra).name, Path(extra).resolve()) for extra in args.also]

        new, gone, files, versions = set(), set(), 0, {}
        for label, folder in folders:
            now, _ = scan(source, folder, root)
            before, _ = scan(released, folder, tmp)
            versions = {"this checkout": now["version"], "released": before["version"]}
            files += now["files_scanned"]
            new |= keys(now, label) - keys(before, label)
            gone |= keys(before, label) - keys(now, label)

        speed_dir = tmp / "speed"
        speed_dir.mkdir()
        speed, slow = [], []
        for name, path in speed_files(speed_dir).items():
            _, seconds_before = scan(released, path, tmp)
            _, seconds_now = scan(source, path, root)
            speed.append((name, path.stat().st_size, seconds_before, seconds_now))
            if seconds_now > SLOW_SECONDS:
                slow.append(name)

    lines = [
        f"## Goalie {versions['this checkout']} (this checkout) against {versions['released']} (released)",
        "",
        f"{files} files in {', '.join(label for label, _ in folders)}: **{len(new)} new** findings, **{len(gone)} gone**.",
        "",
    ]
    for heading, findings in (("New", new), ("Gone", gone)):
        if findings:
            lines += [f"### {heading}", ""]
            lines += [f"- `{file}` line {line}: {rule}" for file, rule, line in sorted(findings)[:60]]
            if len(findings) > 60:
                lines.append(f"- and {len(findings) - 60} more")
            lines.append("")
    lines += ["### Time for one scan (whole command, seconds)", "",
              f"| made-up file | size | {versions['released']} | {versions['this checkout']} |", "|---|---|---|---|"]
    lines += [f"| {name} | {size / 1e6:.1f} MB | {before:.1f} | {now:.1f} |" for name, size, before, now in speed]
    if slow:
        lines += ["", f"**Too slow** (over {SLOW_SECONDS} s): {', '.join(slow)}."]
    report = "\n".join(lines) + "\n"

    sys.stdout.reconfigure(encoding="utf-8")
    print(report)
    summary = os.environ.get("GITHUB_STEP_SUMMARY")
    if summary:
        with open(summary, "a", encoding="utf-8") as handle:
            handle.write(report)
    if slow:
        return 1
    if args.strict and (new or gone):
        print("strict: the two scanners do not agree", file=sys.stderr)
        return 1
    return 0


if __name__ == "__main__":
    sys.exit(main())
