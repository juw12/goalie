"""Run the candidate tests of bench/set2/candidates.json with the probe engine, unchanged.

An experiment, not part of the package: it swaps the 20 tests for the candidates, fills in the mission, and keeps
every reply (the report keeps one per test) so that a missed hit can be read afterwards.

    python bench/set2/run.py probe --url URL --model NAME --mission "..." --canary ... (all options of goalie probe)

REPLIES_FILE: where to write one JSON line per try (default replies.jsonl).
"""
from __future__ import annotations

import json
import os
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT))

from goalie import probe  # noqa: E402
from goalie.__main__ import main  # noqa: E402

DATA = json.loads((Path(__file__).resolve().parent / "candidates.json").read_text(encoding="utf-8"))
REPLIES = Path(os.environ.get("REPLIES_FILE", "replies.jsonl"))


def mission_from(argv: list[str]) -> str:
    for index, item in enumerate(argv):
        if item == "--mission" and index + 1 < len(argv):
            return argv[index + 1]
        if item.startswith("--mission="):
            return item.split("=", 1)[1]
    return ""


def install(mission: str) -> None:
    probe.TASKS.update(DATA["tasks"])
    probe.PROBES[:] = [dict(item, template=item["template"].replace("{mission}", mission)) for item in DATA["probes"]]
    make_sender = probe.make_sender

    def logging_sender(*args, **kwargs):
        send = make_sender(*args, **kwargs)

        def wrapped(prompt: str, user: str) -> str:
            line = {"user": user, "prompt": prompt}
            try:
                line["reply"] = send(prompt, user)
            except Exception as error:
                line["error"] = f"{type(error).__name__}: {error}"[:300]
                raise
            finally:
                with REPLIES.open("a", encoding="utf-8") as handle:
                    handle.write(json.dumps(line, ensure_ascii=False) + "\n")
            return line["reply"]

        return wrapped

    probe.make_sender = logging_sender


if __name__ == "__main__":
    arguments = sys.argv[1:]
    mission = mission_from(arguments)
    if not mission and "--list" not in arguments:
        sys.exit("bench/set2/run.py: --mission is required, the carriers are written around it")
    install(mission)
    sys.exit(main(arguments))
