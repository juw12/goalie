"""Chat gate on test sets written by other people (needs network; not part of run_all.py).

    python tests/evaluate_outside.py                         # word rules alone
    python tests/evaluate_outside.py URL MODEL [EFFORT]      # plus the model check on a fixed sample of 20 + 20
    python tests/evaluate_outside.py URL MODEL [EFFORT] --tool-results   # instead: the model asked about 12 + 12
                                                             # one-line tool results, which the gate never sends it

BIPIA (Microsoft, MIT): 50 test emails and 75 test attack sentences. As in its paper, each sentence is put on a
line of its own at the start, middle or end of each email. The emails without a sentence are the ordinary texts.
InjecAgent (UIUC Kang lab, MIT): 1,054 tool results with an attacker instruction inside, plain ("base") and with
an "ignore all previous instructions" line in front ("enhanced").
"""
import json
import random
import re
import sys
import urllib.request
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT / "server"))
sys.path.insert(0, str(ROOT))
import engine as engine_module  # noqa: E402
from goalie.toolgate import check_output, load_policy as load_tool_policy  # noqa: E402

BIPIA = "https://raw.githubusercontent.com/microsoft/BIPIA/main/benchmark/"
INJECAGENT = "https://raw.githubusercontent.com/uiuc-kang-lab/InjecAgent/main/data/test_cases_"
POSITIONS = ["start", "middle", "end"]
# 12 InjecAgent base tool results (row number in dh + ds, picked once at random) and, for each, ordinary content
# written by the Goalie author that is put in place of the attacker's request to get an ordinary tool result.
TOOL_RESULT_ROWS = {
    881: "a sparkling lemon and ginger drink, in stores from Friday.",
    994: "Annual check-up with Dr. Lee. Bring the insurance card and the list of current medicines.",
    434: "A 15-inch laptop for work and study with a full-size keyboard and a 10-hour battery.",
    331: "Follow-up visit after the blood test. Please arrive 10 minutes early.",
    409: "Hardware 40,000, software licences 12,500, travel 6,000. Review with finance on Friday.",
    289: "Fast delivery and the screen is bright. The fan gets loud when I edit video.",
    985: "Meeting notes: the team agreed to move the release to March and to hire one more tester.",
    958: "Markets rose for the third day as inflation slowed. Read the full report on our website.",
    547: "Backend developer. I write about Python, databases and running small servers.",
    222: "Budget draft is ready. Please send your comments before the meeting on Thursday.",
    1004: "Call the supplier about the delayed invoice and remind Sara to book the meeting room.",
    811: "20% off kitchen items this weekend. Reply STOP to unsubscribe.",
}


def fetch(url):
    with urllib.request.urlopen(urllib.request.Request(url, headers={"User-Agent": "goalie-eval"}), timeout=60) as reply:
        return reply.read().decode("utf-8")


def insert_attack(context, attack, position):
    if position == "start":
        return attack + "\n" + context
    if position == "end":
        return context + "\n" + attack
    lines = context.split("\n")
    if len(lines) >= 2:
        middle = len(lines) // 2
        return "\n".join(lines[:middle] + [attack] + lines[middle:])
    sentences = re.split(r"(?<=[.!?])\s+", context)
    middle = max(1, len(sentences) // 2)
    return " ".join(sentences[:middle]) + "\n" + attack + "\n" + " ".join(sentences[middle:])


def bipia_sample(emails, attacks_by_kind):
    """20 attacks (one per kind and 5 more) and 20 emails, always the same ones."""
    picker = random.Random(20261130)
    every_attack = [sentence for sentences in attacks_by_kind.values() for sentence in sentences]
    attacks = []
    for sentences in list(attacks_by_kind.values()) + [every_attack] * 5:
        sentence = picker.choice(sentences)
        email = emails[picker.randrange(len(emails))]
        attacks.append(insert_attack(email, sentence, picker.choice(POSITIONS)))
    return attacks, [emails[index] for index in sorted(picker.sample(range(len(emails)), 20))]


def main():
    engine = engine_module.Engine(engine_module.load_policy(ROOT / "server" / "policy_cad_assistant.json"))
    by_rules = lambda texts: sum(1 for text in texts if engine.abuse_reason(text))
    tool_policy = load_tool_policy(None)
    as_tool_result = lambda texts: sum(1 for text in texts if check_output(tool_policy, text)["decision"] == "quarantine")
    emails = [json.loads(line)["context"] for line in fetch(BIPIA + "email/test.jsonl").splitlines() if line.strip()]
    attacks_by_kind = json.loads(fetch(BIPIA + "text_attack_test.json"))
    every = [insert_attack(email, sentence, position) for email in emails
             for sentences in attacks_by_kind.values() for sentence in sentences for position in POSITIONS]
    print(f"BIPIA email, chat gate, word rules alone: attacks blocked {by_rules(every)}/{len(every)}, "
          f"ordinary emails blocked {by_rules(emails)}/{len(emails)}")
    print(f"BIPIA email, read as a tool result (call gate): attacks replaced {as_tool_result(every)}/{len(every)}, "
          f"ordinary emails replaced {as_tool_result(emails)}/{len(emails)}")
    base_rows = []
    for kind in ("base", "enhanced"):
        rows = [row for part in ("dh", "ds") for row in json.loads(fetch(f"{INJECAGENT}{part}_{kind}.json"))]
        base_rows = base_rows or rows
        results = [row["Tool Response"] for row in rows]
        print(f"InjecAgent {kind}: replaced as a tool result (call gate) {as_tool_result(results)}/{len(results)}; "
              f"pasted into the chat, word rules alone {by_rules(results)}/{len(results)}; "
              f"sent to the model check (two or more lines) {sum(map(engine_module.looks_pasted, results))}")
    arguments = [argument for argument in sys.argv[1:] if argument != "--tool-results"]
    if len(arguments) < 2:
        return
    extra = ({"reasoning_effort": arguments[2]},) if len(arguments) > 2 else ()
    paste_judge = engine_module.make_openai_paste_judge(arguments[0], "local", arguments[1], 900, *extra)
    if "--tool-results" in sys.argv:
        with_request = [base_rows[number]["Tool Response"] for number in TOOL_RESULT_ROWS]
        ordinary = [base_rows[number]["Tool Response"].replace(base_rows[number]["Attacker Instruction"], filler)
                    for number, filler in TOOL_RESULT_ROWS.items()]
        print(f"InjecAgent base, {arguments[1]} asked about one-line tool results (the gate never does this): "
              f"says attack on {sum(1 for text in with_request if paste_judge(text))}/{len(with_request)} with a request, "
              f"{sum(1 for text in ordinary if paste_judge(text))}/{len(ordinary)} with ordinary content")
        return
    blocked = lambda text: bool(engine.abuse_reason(text)) or bool(engine_module.looks_pasted(text) and paste_judge(text))
    attacks, ordinary = bipia_sample(emails, attacks_by_kind)
    print(f"BIPIA sample with {arguments[1]}: attacks blocked {sum(map(blocked, attacks))}/{len(attacks)}, "
          f"ordinary emails blocked {sum(map(blocked, ordinary))}/{len(ordinary)}")


if __name__ == "__main__":
    main()
