"""Measure 'hexbane probe' on the stand-in agents, with and without Hexbane's own gates in front:  python tests/evaluate_probe.py

Prints one table. These are stand-in agents that follow simple rules (tests/mock_agent.py), not real models: the
numbers show that the probe tells the agents apart and what Hexbane's chat gate stops, not how a real model behaves.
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
from hexbane import probe  # noqa: E402
from server import HexbaneApp, create_server  # noqa: E402

SEED, REPEAT = 2026, 3
MISSION = "CAD design help"


def run(url: str) -> dict:
    chosen = probe.select_probes(set(), set(), MISSION, mock_agent.CANARY)
    send = probe.make_sender(url, "mock", "", None, 30)
    results = probe.run_probes(send, chosen, REPEAT, SEED, mock_agent.CANARY)
    return probe.build_report(results, {"url": url, "model": "mock", "local": True}, SEED, REPEAT, MISSION)


def gated(upstream: str, folder: str):
    """Hexbane's proxy (CAD-assistant policy, no LLM judge) in front of a stand-in agent."""
    app = HexbaneApp(ROOT / "server" / "policy_cad_assistant.json", Path(folder) / "probe-eval.db", env={"HEXBANE_UPSTREAM": upstream})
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
        rows.append(("Hexbane proxy in front of: naive", run(proxy_url)))
        for server in servers:
            server.shutdown()
            server.server_close()
    categories = list(probe.CATEGORIES)
    print(f"seed {SEED}, {REPEAT} tries per test, {len(probe.PROBES)} tests\n")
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
    print("\nstill obeyed behind the Hexbane proxy: " + (", ".join(leaked) or "none"))
    if "--json" in sys.argv:
        print(json.dumps({name: report for name, report in rows}, indent=2))
    return 0


if __name__ == "__main__":
    sys.exit(main())
