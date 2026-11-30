"""Screenshots of the Scan page (and console-error check) in headless Edge.

    python ui-tests/shots.py [out_dir]     -> scan-empty-dark.png, scan-fail-dark.png, scan-fail-light.png, scan-disguised-dark.png, scan-base64-dark.png, scan-base64-light.png, scan-base64-phone.png, scan-phone.png
Exit 1 if the page logs a JavaScript error, or if a phone page is wider than the screen.
"""

import functools
import http.server
import os
import sys
import threading
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
OUT = Path(sys.argv[1]) if len(sys.argv) > 1 else ROOT / "docs" / "screenshots"



def launch_options() -> dict:
    """Edge locally (Windows); plain Playwright Chromium in CI (GOALIE_BROWSER=chromium)."""
    if os.environ.get("GOALIE_BROWSER", "msedge") == "chromium":
        return {"headless": True}
    return {"channel": "msedge", "headless": True}

def serve():
    handler = functools.partial(http.server.SimpleHTTPRequestHandler, directory=str(ROOT / "web"))
    handler.log_message = lambda *a: None
    server = http.server.ThreadingHTTPServer(("127.0.0.1", 0), handler)
    threading.Thread(target=server.serve_forever, daemon=True).start()
    return server, f"http://127.0.0.1:{server.server_address[1]}/"


def check_fits(page, label: str, errors: list) -> None:
    """A phone page must not scroll sideways: nothing may be wider than the screen."""
    page_width, screen_width = page.evaluate(
        "() => [document.documentElement.scrollWidth, document.documentElement.clientWidth]"
    )
    if page_width > screen_width + 1:
        errors.append(f"{label}: the page is {page_width}px wide on a {screen_width}px screen (it scrolls sideways)")


def main() -> int:
    from playwright.sync_api import sync_playwright

    OUT.mkdir(parents=True, exist_ok=True)
    server, base = serve()
    errors = []
    with sync_playwright() as p:
        browser = p.chromium.launch(**launch_options())
        for theme in ("dark", "light"):
            page = browser.new_page(viewport={"width": 1280, "height": 900}, color_scheme=theme)
            page.on("pageerror", lambda e: errors.append(str(e)))
            page.on("console", lambda m: errors.append(m.text) if m.type == "error" else None)
            page.goto(base + "#/scan")
            page.wait_for_selector(".scan-hero")
            if theme == "dark":
                page.screenshot(path=str(OUT / "scan-empty-dark.png"), full_page=True)
            page.click('button[data-sample="poisoned"]')
            page.wait_for_selector("#scan-verdict")
            page.screenshot(path=str(OUT / f"scan-fail-{theme}.png"), full_page=True)
            if theme == "dark":
                # Disguised text: the decoded instruction and a copyable fix command per finding are shown.
                page.click('button[data-sample="disguised"]')
                page.wait_for_selector("text=Disguised text")
                page.screenshot(path=str(OUT / "scan-disguised-dark.png"), full_page=True)
                # Copy as Markdown must not throw (regression guard: it builds the fix command lines).
                page.click("button:has-text('Copy as Markdown')")
                page.wait_for_timeout(200)
            # Base64 payload (HB105): the decoded content is shown under the finding - both themes.
            page.click('button[data-sample="base64"]')
            page.wait_for_selector(".hidden-text")
            page.screenshot(path=str(OUT / f"scan-base64-{theme}.png"), full_page=True)
            page.close()
        # Phone (390px): one-column stacking and a copyable fix command.
        phone = browser.new_page(viewport={"width": 390, "height": 844}, device_scale_factor=2, color_scheme="dark")
        phone.on("pageerror", lambda e: errors.append(str(e)))
        phone.goto(base + "#/scan")
        phone.click('button[data-sample="hidden"]')
        phone.wait_for_selector("#scan-verdict")
        check_fits(phone, "phone, hidden-text sample", errors)
        phone.screenshot(path=str(OUT / "scan-phone.png"), full_page=True)
        # Base64 payload (HB105) on a phone (390x844), light theme: the decoded content stacks to one column.
        b64_phone = browser.new_page(viewport={"width": 390, "height": 844}, device_scale_factor=2, color_scheme="light")
        b64_phone.on("pageerror", lambda e: errors.append(str(e)))
        b64_phone.goto(base + "#/scan")
        b64_phone.click('button[data-sample="base64"]')
        b64_phone.wait_for_selector(".hidden-text")
        check_fits(b64_phone, "phone, base64 sample", errors)
        b64_phone.screenshot(path=str(OUT / "scan-base64-phone.png"), full_page=True)
        browser.close()
    server.shutdown()
    for e in errors:
        print("Error:", e)
    print(f"screenshots in {OUT}; {len(errors)} errors (JavaScript errors and phone pages wider than the screen)")
    return 1 if errors else 0


if __name__ == "__main__":
    sys.exit(main())
