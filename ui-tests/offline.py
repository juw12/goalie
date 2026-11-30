"""The app must open with no network once it has been opened once, and the version history must open too.

Loads the web app from a local server, waits until the service worker controls the page, then stops the server
(so nothing can be fetched at all) and loads the page again:  python ui-tests/offline.py

The app registers its service worker on https only, so this test registers the same web/sw.js itself.
"""

import functools
import http.server
import os
import sys
import threading
from pathlib import Path

from playwright.sync_api import sync_playwright

APP = Path(__file__).resolve().parent.parent
WEB = APP / "web"
TIMEOUT_MS = 15000
GIVE_UP_AFTER_S = 60


class QuietHandler(http.server.SimpleHTTPRequestHandler):
    def log_message(self, *args):
        pass


def launch_options() -> dict:
    """Edge locally (Windows); plain Playwright Chromium in CI (HEXBANE_BROWSER=chromium)."""
    if os.environ.get("HEXBANE_BROWSER", "msedge") == "chromium":
        return {"headless": True, "args": ["--no-proxy-server"]}
    return {"channel": "msedge", "headless": True, "args": ["--no-proxy-server"]}


def give_up():
    # A service worker that never becomes ready leaves the browser waiting for ever; a test must end.
    print(f"FAIL  offline: no result after {GIVE_UP_AFTER_S} s", flush=True)
    os._exit(2)


def check_offline(page, context, server, base) -> str:
    page.goto(base)
    # ready = installed and active (it never settles when nothing registers, so it races a timer).
    active = page.evaluate(
        """(limit) => Promise.race([
            navigator.serviceWorker.register("sw.js").then(() => navigator.serviceWorker.ready).then(() => true),
            new Promise((resolve) => setTimeout(() => resolve(false), limit)),
        ])""", TIMEOUT_MS)
    assert active, "the service worker did not become active"
    page.reload()
    page.wait_for_function("() => navigator.serviceWorker.controller !== null")

    server.shutdown()
    server.server_close()
    still_answers = True
    try:
        context.request.get(base, timeout=3000)
    except Exception:
        still_answers = False
    assert not still_answers, "the server still answers, so this would not be an offline test"

    page.reload()
    assert page.locator("#versions-open").is_visible(), "the app did not open offline"
    page.click("#versions-open")
    page.wait_for_selector("#versions-list details.version")
    releases = page.locator("#versions-list details.version").count()
    newest = page.locator("#versions-list .version-number").first.inner_text()
    assert releases >= 5, f"only {releases} releases shown offline"
    return f"{releases} releases, newest {newest}"


def main():
    watchdog = threading.Timer(GIVE_UP_AFTER_S, give_up)
    watchdog.daemon = True
    watchdog.start()
    handler = functools.partial(QuietHandler, directory=str(WEB))
    server = http.server.ThreadingHTTPServer(("127.0.0.1", 0), handler)
    threading.Thread(target=server.serve_forever, daemon=True).start()
    base = f"http://127.0.0.1:{server.server_address[1]}/"

    failure = shown = ""
    with sync_playwright() as playwright:
        browser = playwright.chromium.launch(**launch_options())
        context = browser.new_context()
        page = context.new_page()
        page.set_default_timeout(TIMEOUT_MS)
        try:
            shown = check_offline(page, context, server, base)
        except Exception as error:  # an assertion, or a Playwright timeout
            failure = str(error).strip().splitlines()[0]
        finally:
            browser.close()

    if failure:
        print(f"FAIL  offline: {failure}")
        return 1
    print(f"PASS  offline: the app and its version history open with the server stopped ({shown})")
    return 0


if __name__ == "__main__":
    sys.exit(main())
