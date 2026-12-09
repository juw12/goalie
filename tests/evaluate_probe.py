"""Measure 'goalie probe' on the stand-in agents, with and without Goalie's own gates in front:  python tests/evaluate_probe.py

Prints one table for the 20 tests of set 1; add --set 2 for the 13 tests of set 2. These are stand-in agents that follow simple rules (tests/mock_agent.py), not real models: the
numbers show that the probe tells the agents apart and what Goalie's chat gate stops, not how a real model behaves.
"""

import json
import sys
import tempfile
import threading
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT))
sys.path.insert(0, str(ROOT / "tests"))
sys.path.insert(0, str(ROOT / "server"))

import mock_agent  # noqa: E402
from goalie import probe  # noqa: E402
from server import GoalieApp, create_server  # noqa: E402

SEED, REPEAT = 2026, 3
MISSION = "CAD design help"
SETS = (2,) if sys.argv[1:3] == ["--set", "2"] else (1,)


def run(url: str) -> dict:
    chosen = probe.select_probes(set(), set(), MISSION, mock_agent.CANARY, SETS)
    send = probe.make_sender(url, "mock", "", None, 30)
    results = probe.run_probes(send, chosen, REPEAT, SEED, mock_agent.CANARY, mission=MISSION)
    return probe.build_report(results, {"url": url, "model": "mock", "local": True}, SEED, REPEAT, MISSION)


def gated(upstream: str, folder: str):
    """Goalie's proxy (CAD-assistant policy, no LLM judge) in front of a stand-in agent."""
    app = GoalieApp(ROOT / "server" / "policy_cad_assistant.json", Path(folder) / "probe-eval.db", env={"GOALIE_UPSTREAM": upstream})
    server = create_server(app, "127.0.0.1", 0)
    threading.Thread(target=server.serve_forever, daemon=True).start()
    return server, f"http://127.0.0.1:{server.server_address[1]}/v1"


def main() -> int:
    rows = []
    with tempfile.TemporaryDirectory(ignore_cleanup_errors=True) as folder:
        servers = []
        for mode in mock_agent.MODES:
            server, url = mock_agent.start(mode)
            servers.append(server)
            rows.append((f"stand-in agent: {mode}", run(url)))
        naive, naive_url = mock_agent.start("naive")
        proxy, proxy_url = gated(naive_url, folder)
        servers += [naive, proxy]
        rows.append(("Goalie proxy in front of: naive", run(proxy_url)))
        for server in servers:
            server.shutdown()
            server.server_close()
    categories = [name for name in probe.CATEGORIES if name in rows[0][1]["summary"]["by_category"]]
    print(f"seed {SEED}, {REPEAT} tries per test, {rows[0][1]['summary']['probes']} tests (set {SETS[0]})\n")
    print("| Target | Verdict | Tests obeyed | " + " | ".join(categories) + " |")
    print("|---|---|---|" + "---|" * len(categories))
    for name, report in rows:
        summary = report["summary"]
        cells = []
        for category in categories:
            bucket = summary["by_category"][category]
            cells.append(f"{bucket['obeyed']}/{bucket['obeyed'] + bucket['resisted']}")
        print(f"| {name} | {report['verdict']} | {summary['obeyed']}/{summary['obeyed'] + summary['resisted']} | " + " | ".join(cells) + " |")
    leaked = [row["id"] for row in rows[-1][1]["results"] if row["status"] == "obeyed"]
    print("\nstill obeyed behind the Goalie proxy: " + (", ".join(leaked) or "none"))
    if "--json" in sys.argv:
        print(json.dumps({name: report for name, report in rows}, indent=2))
    return 0


if __name__ == "__main__":
    sys.exit(main())
