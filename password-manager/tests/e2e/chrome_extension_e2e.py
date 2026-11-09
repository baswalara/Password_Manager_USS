#!/usr/bin/env python3
"""End-to-end test of the Chrome extension in a real Google Chrome.

Everything is real except one detail:
* real Chrome (isolated temporary profile), real extension popup in the toolbar,
* real native messaging (Chrome starts our aegis-native-host),
* real desktop app (driven through WebDriver) incl. its approval prompt,
* real OS clipboard.

The one difference: Chrome grants `activeTab` (the right to read the tab's
URL) only after a physical click or key press on the toolbar button, which
cannot be synthesised safely. The test therefore loads a *copy* of the built
extension with an extra host permission for http://127.0.0.1/*, so the popup
can read the URL of the local test page. The popup code is unchanged.

Requires: google-chrome (or $CHROME), python3-websocket (websocket-client),
plus everything scripts/run-e2e.sh needs. Run through scripts/run-e2e.sh.
"""

import hashlib
import http.server
import itertools
import json
import os
import shutil
import socketserver
import subprocess
import sys
import tempfile
import threading
import time
import urllib.request

import websocket  # websocket-client

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import e2e  # noqa: E402
from bridge_e2e import EXT_ID, HOST, PASSWORD, answer_prompt, clip, host_call  # noqa: E402

ROOT = os.path.abspath(os.path.join(os.path.dirname(__file__), "..", ".."))
DIST = os.path.join(ROOT, "apps", "extension", "dist")
CHROME = os.environ.get("CHROME") or shutil.which("google-chrome") or shutil.which("chromium") or "google-chrome"
SITE_PORT = 8765
DEVTOOLS_PORT = 9333
SITE = f"http://127.0.0.1:{SITE_PORT}"
POPUP_URL = f"chrome-extension://{EXT_ID}/popup.html"

_ids = itertools.count(1)


def cdp(ws, method, params=None):
    i = next(_ids)
    ws.send(json.dumps({"id": i, "method": method, "params": params or {}}))
    while True:
        m = json.loads(ws.recv())
        if m.get("id") == i:
            if "error" in m:
                raise RuntimeError(f"{method}: {m['error']}")
            return m.get("result", {})


def js(ws, expr):
    r = cdp(ws, "Runtime.evaluate", {"expression": expr, "awaitPromise": True, "returnByValue": True})
    return r.get("result", {}).get("value")


def targets():
    return json.load(urllib.request.urlopen(f"http://127.0.0.1:{DEVTOOLS_PORT}/json/list"))


def popup_targets():
    """(target id, connection) of toolbar popups (small viewport), not helper tabs."""
    found = []
    for t in targets():
        if t["url"] == POPUP_URL and t["type"] == "page":
            try:
                ws = websocket.create_connection(t["webSocketDebuggerUrl"], suppress_origin=True)
                if js(ws, "innerWidth") <= 500:
                    found.append((t["id"], ws))
                    continue
                ws.close()
            except Exception:
                pass  # closing right now
    return found


def popup_text(ws):
    return js(ws, "document.body.innerText") or ""


def wait_popup_text(ws, needle, timeout=20):
    end = time.time() + timeout
    while time.time() < end:
        try:
            text = popup_text(ws)
        except Exception:
            return None  # popup closed
        if needle in text:
            return text
        time.sleep(0.2)
    return popup_text(ws)


class QuietHandler(http.server.SimpleHTTPRequestHandler):
    def log_message(self, *args):
        pass


def serve_site(directory):
    handler = lambda *a, **k: QuietHandler(*a, directory=directory, **k)  # noqa: E731
    socketserver.TCPServer.allow_reuse_address = True
    srv = socketserver.TCPServer(("127.0.0.1", SITE_PORT), handler)
    threading.Thread(target=srv.serve_forever, daemon=True).start()
    return srv


def main():
    work = tempfile.mkdtemp(prefix="aegis-chrome-e2e-")
    site_dir = os.path.join(work, "site")
    os.makedirs(site_dir)
    with open(os.path.join(site_dir, "login.html"), "w") as f:
        f.write("<!doctype html><title>Local Shop login</title><h1>Local Shop</h1>"
                "<form><input name=u placeholder=Username><input name=p type=password></form>")
    srv = serve_site(site_dir)

    # Test copy of the extension: + host permission for the local test page.
    ext = os.path.join(work, "extension")
    shutil.copytree(DIST, ext)
    with open(os.path.join(ext, "manifest.json")) as f:
        manifest = json.load(f)
    manifest["host_permissions"] = ["http://127.0.0.1/*"]
    with open(os.path.join(ext, "manifest.json"), "w") as f:
        json.dump(manifest, f)

    # Isolated Chrome profile with the native host registered (user-level location).
    profile = os.path.join(work, "profile")
    os.makedirs(os.path.join(profile, "NativeMessagingHosts"))
    with open(os.path.join(profile, "NativeMessagingHosts", "com.aegis_vault.bridge.json"), "w") as f:
        json.dump({"name": "com.aegis_vault.bridge", "description": "Aegis Vault (test)", "path": HOST,
                   "type": "stdio", "allowed_origins": [f"chrome-extension://{EXT_ID}/"]}, f)

    s = e2e.Session()
    chrome = None
    checks = []

    def check(name, cond):
        checks.append((name, bool(cond)))
        print(("PASS  " if cond else "FAIL  ") + name)

    try:
        # --- desktop app: vault with one login for the test site, browser access on
        s.click(e2e.btn("Create a new vault"))
        s.type(e2e.field("Master password"), e2e.MASTER)
        s.type(e2e.field("Confirm master password"), e2e.MASTER)
        s.click("//button[@type='submit']")
        key_el = s.wait("//*[@aria-label='Recovery key']", timeout=30)
        key = s.js("return arguments[0].innerText.trim().replace(/\\s+/g, '-');", {e2e.ELEMENT: key_el})
        s.click("//input[@type='checkbox']")
        s.type("//input[@id='rk-check']", key.split("-")[-1])
        s.click(e2e.btn("Continue to my vault"))
        s.click(e2e.btn("Add a login"))
        s.type(e2e.field("Name"), "Local Shop")
        s.type(e2e.field("Website"), f"{SITE}/login.html")
        s.type(e2e.field("Username or e-mail"), "shopper")
        s.type(e2e.field("Password"), PASSWORD)
        s.click("//div[@role='dialog']//button[normalize-space(.)='Save']")
        s.wait_gone("//div[@role='dialog']")
        s.click("//button[@aria-label='Settings']")
        s.click("//button[@role='switch' and @aria-checked='false' and preceding::label[normalize-space(.)='Allow the browser extension']]")
        time.sleep(2.0)

        # --- real Chrome with the extension
        chrome = subprocess.Popen(
            [CHROME, f"--user-data-dir={profile}", "--no-first-run", "--no-default-browser-check",
             "--ozone-platform=x11", f"--remote-debugging-port={DEVTOOLS_PORT}",
             "--enable-unsafe-extension-debugging", "--window-size=1200,800", f"{SITE}/login.html"],
            stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
        for _ in range(50):
            try:
                version = json.load(urllib.request.urlopen(f"http://127.0.0.1:{DEVTOOLS_PORT}/json/version"))
                break
            except Exception:
                time.sleep(0.2)
        browser = websocket.create_connection(version["webSocketDebuggerUrl"], suppress_origin=True)
        loaded = cdp(browser, "Extensions.loadUnpacked", {"path": ext})
        check("extension loads in Chrome with the pinned id", loaded.get("id") == EXT_ID)

        # Helper tab (in the background) from which the toolbar popup is opened.
        cdp(browser, "Target.createTarget", {"url": POPUP_URL, "background": True})
        time.sleep(1.5)
        helper = next(websocket.create_connection(t["webSocketDebuggerUrl"], suppress_origin=True)
                      for t in targets() if t["url"] == POPUP_URL)

        def open_popup():
            # Close any previous popup (a real user's click elsewhere does
            # that), wait until it is gone, then open a new one.
            for _ in range(50):
                old = popup_targets()
                if not old:
                    break
                for _, ws in old:
                    try:
                        js(ws, "window.close()")
                    except Exception:
                        pass
                time.sleep(0.1)
            js(helper, "chrome.action.openPopup()")
            for _ in range(50):
                pops = popup_targets()
                if pops:
                    return pops[0][1]
                time.sleep(0.1)
            return None

        # --- first use: approval in the desktop app
        pop = open_popup()
        check("toolbar popup opens and shows the exact site", pop is not None and f"{SITE}" in popup_text(pop))
        answer_prompt(s, True, SITE)
        text = wait_popup_text(pop, "Local Shop", timeout=10) if pop else None
        if text is None:
            # The popup was closed while the user answered in the desktop app.
            pop = open_popup()
            text = wait_popup_text(pop, "Local Shop", timeout=10) if pop else ""
            check("after approving, reopening the popup lists the login without a new prompt", "Local Shop" in (text or ""))
        else:
            check("approved popup lists the matching login", "Local Shop" in text and "shopper" in text)
        check("popup never shows the password", PASSWORD not in (text or ""))

        # --- copy password from the popup
        js(pop, "[...document.querySelectorAll('button')].find(b => b.textContent === 'Copy password').click()")
        # On success the popup shows "Password copied …" and closes itself after
        # 1.5 s (it only ever auto-closes on success), so either outcome counts.
        t0 = time.time()
        text, closed = "", False
        while time.time() - t0 < 15:
            try:
                text = popup_text(pop)
            except Exception:
                closed = True
                break
            if "Password copied" in text:
                break
            time.sleep(0.1)
        elapsed = time.time() - t0
        time.sleep(0.5)
        expected = "text:" + hashlib.sha256(PASSWORD.encode()).hexdigest()[:16]
        on_clipboard = clip()
        ok = ("Password copied" in text or closed) and on_clipboard == expected
        print(f"      copy answered in {elapsed:.1f}s ({'popup closed' if closed else repr(text[60:120])})")
        if not ok:
            print(f"      popup said: {text!r}; clipboard: {on_clipboard!r}, expected {expected!r}")
        check("Copy password: popup confirms and the desktop app put the password on the clipboard", ok)

        # --- lock from the popup
        pop = open_popup()
        wait_popup_text(pop, "Local Shop", timeout=10)
        js(pop, "document.getElementById('lock').click()")
        text = wait_popup_text(pop, "Vault locked", timeout=10) or ""
        check("Lock button in the popup locks the desktop vault",
              "Vault locked" in text and host_call({"type": "STATUS"}).get("code") in ("unavailable", None))
        s.wait("//*[contains(normalize-space(.), 'Vault locked')]", timeout=10)

        # --- locked: popup tells the user what to do
        pop = open_popup()
        text = wait_popup_text(pop, "Aegis Vault", timeout=10) or ""
        check("popup on a locked vault explains how to continue",
              "not running" in text or "locked" in text.lower())

        # --- real-world sequence: the browser closes the popup while the user
        # answers in the desktop window; the approval must not be lost.
        s.type(e2e.field("Master password"), e2e.MASTER)
        s.click("//button[@type='submit']")
        s.wait("//button[@aria-label='Lock now']", timeout=30)
        time.sleep(2.0)  # bridge listener restarts after unlock
        pop = open_popup()
        s.wait("//div[@role='dialog' and @aria-label='Browser extension request']", timeout=20)
        js(pop, "window.close()")  # what Chrome does when focus moves to the desktop app
        time.sleep(1.0)
        answer_prompt(s, True, SITE)
        time.sleep(1.0)
        pop = open_popup()
        text = wait_popup_text(pop, "Local Shop", timeout=10) or ""
        no_new_prompt = not s.find_all("//div[@role='dialog' and @aria-label='Browser extension request']")
        check("approval survives the popup closing: reopening lists the login without asking again",
              "Local Shop" in text and no_new_prompt)
    finally:
        if chrome:
            chrome.terminate()
            try:
                chrome.wait(10)
            except subprocess.TimeoutExpired:
                chrome.kill()
        srv.shutdown()
        s.close()
        shutil.rmtree(work, ignore_errors=True)

    passed = sum(ok for _, ok in checks)
    print(f"{passed}/{len(checks)} Chrome extension checks passed")
    sys.exit(0 if passed == len(checks) else 1)


if __name__ == "__main__":
    main()
