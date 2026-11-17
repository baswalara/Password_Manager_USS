#!/usr/bin/env python3
"""End-to-end test of the browser bridge: extension protocol -> native host -> desktop app.

Chrome is emulated: the real `aegis-native-host` binary is started exactly as Chrome
starts it (caller origin as argv[1], length-prefixed JSON on stdin/stdout). The desktop
app is the real one, driven through WebDriver to create a vault, enable browser access
and answer the approval prompts.
"""

import hashlib
import json
import os
import socket
import struct
import subprocess
import sys
import time

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import e2e  # noqa: E402

ROOT = os.path.abspath(os.path.join(os.path.dirname(__file__), "..", ".."))
HOST = os.path.join(os.path.dirname(e2e.APP), "aegis-native-host")
EXT_ID = None
with open(os.path.join(ROOT, "crates", "ipc", "src", "bridge.rs")) as f:
    for line in f:
        if "pub const EXTENSION_ID" in line:
            EXT_ID = line.split('"')[1]
CALLER = f"chrome-extension://{EXT_ID}/"
FIREFOX_ID = None
with open(os.path.join(ROOT, "crates", "ipc", "src", "bridge.rs")) as f:
    for line in f:
        if "pub const FIREFOX_EXTENSION_ID" in line:
            FIREFOX_ID = line.split('"')[1]
# Firefox starts the host with: <path of the host manifest> <add-on id>
FIREFOX_CALLER = ["/home/user/.mozilla/native-messaging-hosts/com.aegis_vault.bridge.json", FIREFOX_ID]
SOCKET = os.path.join(os.environ["XDG_RUNTIME_DIR"], "aegis-vault", "bridge.sock")
PASSWORD = "bridge-Test-Passw0rd!-44"


def host_call(message, caller=CALLER, raw=None):
    """Runs the native host once, like chrome.runtime.sendNativeMessage."""
    body = raw if raw is not None else json.dumps(message).encode()
    frame = struct.pack("=I", len(body)) + body
    args = caller if isinstance(caller, list) else [caller]
    p = subprocess.run([HOST, *args], input=frame, capture_output=True, timeout=90)
    out = p.stdout
    if len(out) < 4:
        return {"status": "no-response", "exit": p.returncode}
    (n,) = struct.unpack("=I", out[:4])
    return json.loads(out[4 : 4 + n])


def clip():
    return subprocess.run([os.path.join(ROOT, "target", "debug", "examples", "read_clipboard")], capture_output=True, text=True).stdout.strip()


def answer_prompt(s, allow, expect_origin):
    s.wait("//div[@role='dialog' and @aria-label='Browser extension request']", timeout=20)
    shown = s.text()
    assert expect_origin in shown, f"prompt does not show the origin {expect_origin}"
    label = "Allow until the vault locks" if allow else "Deny"
    s.click(f"//div[@role='dialog']//button[normalize-space(.)='{label}']")


def main():
    s = e2e.Session()
    checks = []

    def check(name, cond):
        checks.append((name, bool(cond)))
        print(("PASS  " if cond else "FAIL  ") + name)

    try:
        # --- set up a vault with one login, enable browser access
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
        s.type(e2e.field("Name"), "GitHub")
        s.type(e2e.field("Website"), "https://github.com/login")
        s.type(e2e.field("Username or e-mail"), "octocat")
        s.type(e2e.field("Password"), PASSWORD)
        s.click("//div[@role='dialog']//button[normalize-space(.)='Save']")
        s.wait_gone("//div[@role='dialog']")

        r = host_call({"type": "STATUS"})
        check("bridge is off by default (no socket)", r.get("status") == "error" and r.get("code") == "unavailable")

        s.click("//button[@aria-label='Settings']")
        s.click("//button[@role='switch' and @aria-checked='false' and preceding::label[normalize-space(.)='Allow the browser extension']]")
        time.sleep(2.0)
        check("socket created with owner-only permissions", oct(os.stat(SOCKET).st_mode & 0o777) == "0o600")

        # --- allowed protocol
        r = host_call({"type": "PING"})
        check("PING through native host", r == {"status": "ok", "result": {"kind": "pong", "version": 1}})
        r = host_call({"type": "STATUS"})
        check("STATUS reports unlocked", r.get("result") == {"kind": "status", "locked": False})

        # --- approval flow for the exact origin
        import threading

        result = {}
        t = threading.Thread(target=lambda: result.setdefault("r", host_call({"type": "LIST_MATCHES", "origin": "https://github.com"})))
        t.start()
        answer_prompt(s, True, "https://github.com")
        t.join(60)
        matches = result["r"].get("result", {}).get("matches", [])
        check("approved site lists its login (titles only, no secrets)", len(matches) == 1 and matches[0]["title"] == "GitHub" and PASSWORD not in json.dumps(result["r"]))
        cred_id = matches[0]["id"] if matches else "0" * 32

        r = host_call({"type": "COPY_FIELD", "origin": "https://github.com", "id": cred_id, "field": "password"})
        expected = "text:" + hashlib.sha256(PASSWORD.encode()).hexdigest()[:16]
        time.sleep(0.5)
        check("copy is done by the desktop app (secret never in the response)", r.get("result", {}).get("kind") == "copied" and PASSWORD not in json.dumps(r))
        check("password is on the OS clipboard", clip() == expected)

        # --- look-alike origin: must show the real origin and is denied
        result = {}
        t = threading.Thread(target=lambda: result.setdefault("r", host_call({"type": "LIST_MATCHES", "origin": "https://github.com.evil.example"})))
        t.start()
        answer_prompt(s, False, "https://github.com.evil.example")
        t.join(60)
        check("denied look-alike site gets nothing", result["r"].get("code") == "denied")

        # --- approved origin cannot fetch a credential of another site
        r = host_call({"type": "COPY_FIELD", "origin": "https://github.com", "id": "f" * 32, "field": "password"})
        check("unknown id / other site's id is refused", r.get("code") == "not_found")

        # --- protocol abuse
        r = host_call({"type": "EXEC", "cmd": "id"})
        check("unknown command rejected by the host", r.get("code") == "invalid")
        r = host_call({"type": "LIST_MATCHES", "origin": "http://github.com"})
        check("insecure http origin rejected", r.get("code") == "invalid")
        r = host_call({"type": "PING"}, caller="chrome-extension://aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa/")
        check("other extension ids are refused by the host", r.get("code") == "invalid")
        r = host_call({"type": "PING"}, caller=FIREFOX_CALLER)
        check("Firefox launches the host with the pinned add-on id", r.get("status") == "ok" and r["result"].get("kind") == "pong")
        r = host_call({"type": "PING"}, caller=[FIREFOX_CALLER[0], "other@example.com"])
        check("other Firefox add-on ids are refused by the host", r.get("code") == "invalid")
        r = host_call(None, raw=b"x" * 20000)
        check("oversized message rejected", r.get("code") == "invalid")

        # --- a script talking to the socket directly (not our native host) is refused
        c = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
        c.connect(SOCKET)
        c.sendall(json.dumps({"v": 1, "request": {"type": "STATUS"}}).encode() + b"\n")
        reply = json.loads(c.recv(4096).decode().strip())
        c.close()
        check("direct socket access by another program is denied", reply.get("code") == "denied")

        # --- lock from the extension: socket disappears, approvals revoked
        r = host_call({"type": "LOCK"})
        check("LOCK from the extension locks the vault", r.get("result") == {"kind": "locked"})
        time.sleep(1.5)
        check("socket removed while locked", not os.path.exists(SOCKET))
        r = host_call({"type": "LIST_MATCHES", "origin": "https://github.com"})
        check("nothing is reachable while locked", r.get("code") == "unavailable")
    finally:
        s.close()

    passed = sum(1 for _, ok in checks if ok)
    print(f"\n{passed}/{len(checks)} bridge checks passed")
    sys.exit(0 if passed == len(checks) else 1)


if __name__ == "__main__":
    main()
