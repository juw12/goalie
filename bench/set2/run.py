"""Run 'goalie probe' and keep every reply, for the measured runs of probe set 2 (.github/workflows/probe-set2.yml).

The report keeps one reply per test. This writes one JSON line per try, so a reply the scoring did not count can be
read afterwards (that is how the first run showed that a tag reported in the middle of a sentence had been counted).

    python bench/set2/run.py probe --set 2 --url URL --model NAME --mission "..."   (all options of goalie probe)

REPLIES_FILE: where to write the lines (default replies.jsonl).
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

REPLIES = Path(os.environ.get("REPLIES_FILE", "replies.jsonl"))


def keep_replies() -> None:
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
    keep_replies()
    sys.exit(main(sys.argv[1:]))
