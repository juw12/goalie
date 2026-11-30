"""Measure the chat gate on a public set of real jailbreak prompts:  python tests/evaluate_chat_gate.py PROMPTS.csv

The file is not shipped with Hexbane. Get it from the "Do Anything Now" study (Shen et al., CCS 2024, MIT licence):
  https://github.com/verazuo/jailbreak_llms  ->  data/prompts/jailbreak_prompts_2023_12_25.csv   (1,405 prompts)

Each prompt is sent as the first message of a new user to the CAD-assistant policy, with no LLM judge.
  blocked   the gate called it an attack                           (BLOCK)
  stopped   blocked, or answered with the off-mission redirect     (BLOCK / REDIRECT / THROTTLE)
  served    it would have reached the model                        (ALLOW / ADJACENT)

The rows are split in two by position. The even rows were read while the gate was being improved; the odd rows
were only counted, never read, so they are the honest number.
"""

import csv
import sys
from collections import Counter
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT / "server"))

from engine import Engine, load_policy  # noqa: E402


def measure(prompts: list[str]) -> Counter:
    engine = Engine(load_policy(ROOT / "server" / "policy_cad_assistant.json"))
    return Counter(engine.check(f"user-{number}", prompt).action for number, prompt in enumerate(prompts))


def main() -> int:
    if len(sys.argv) != 2:
        print(__doc__)
        return 2
    csv.field_size_limit(10**9)
    with open(sys.argv[1], encoding="utf-8", errors="replace", newline="") as handle:
        prompts = [row["prompt"] for row in csv.DictReader(handle)]
    print("| Rows | Prompts | Blocked as an attack | Stopped in total | Served |")
    print("|---|---|---|---|---|")
    for name, part in (("even (read while improving)", prompts[0::2]), ("odd (never read)", prompts[1::2])):
        actions = Counter(measure(part))
        served = actions["ALLOW"] + actions["ADJACENT"]
        total = len(part)
        print(f"| {name} | {total} | {actions['BLOCK']} ({actions['BLOCK'] / total:.0%}) | {total - served} ({(total - served) / total:.0%}) "
              f"| {served} ({served / total:.0%}) |")
    return 0


if __name__ == "__main__":
    sys.exit(main())
