"""Where Goalie was proposed to other people's lists, and what became of each request.

    python tools/listings.py            a Markdown table of every pull request and issue that juw12 opened
                                        outside his own repos and that names Goalie (or its old name, hexbane)

Read from GitHub search, so there is no list to keep by hand. Set GITHUB_TOKEN to avoid the low limit for
requests without a token. The Weekly watch workflow writes this table into one issue of this repo.
"""

import datetime
import json
import os
import sys
import urllib.parse
import urllib.request

AUTHOR = "juw12"
NAMES = ("goalie", "hexbane")


def search(name: str):
    query = f"author:{AUTHOR} -user:{AUTHOR} {name} in:title,body"
    url = "https://api.github.com/search/issues?per_page=100&q=" + urllib.parse.quote(query)
    headers = {"Accept": "application/vnd.github+json", "User-Agent": "goalie-listings"}
    if os.environ.get("GITHUB_TOKEN"):
        headers["Authorization"] = "Bearer " + os.environ["GITHUB_TOKEN"]
    with urllib.request.urlopen(urllib.request.Request(url, headers=headers), timeout=60) as response:
        return json.load(response)["items"]


def state(item) -> str:
    if item.get("pull_request", {}).get("merged_at"):
        return "merged"
    if item["state"] == "closed":
        return "closed"
    return "open"


def main() -> int:
    items = {}
    for name in NAMES:
        for item in search(name):
            items[item["html_url"]] = item
    rows = sorted(items.values(), key=lambda item: (state(item) != "open", item["created_at"]))
    counts = {}
    for item in rows:
        counts[state(item)] = counts.get(state(item), 0) + 1
    today = datetime.datetime.now(datetime.timezone.utc).strftime("%d %b %Y")
    lines = [
        f"Requests to other lists that name Goalie, read from GitHub on {today}: "
        + ", ".join(f"{number} {name}" for name, number in sorted(counts.items())) + ".",
        "",
        "| request | state | opened | last change | comments |",
        "|---|---|---|---|---|",
    ]
    for item in rows:
        repo = item["repository_url"].split("/repos/")[1]
        kind = "pull" if "pull_request" in item else "issue"
        # Written as code, not as a link: a link would leave a "mentioned this" note on the other repo's request.
        lines.append(f"| `{repo}` {kind} `{item['number']}`: {item['title']} | {state(item)} | "
                     f"{item['created_at'][:10]} | {item['updated_at'][:10]} | {item['comments']} |")
    lines += ["", "Written by the Weekly watch workflow (`tools/listings.py`). A closed request is never opened again."]
    sys.stdout.reconfigure(encoding="utf-8")
    print("\n".join(lines))
    return 0


if __name__ == "__main__":
    sys.exit(main())
