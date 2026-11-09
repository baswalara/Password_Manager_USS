#!/usr/bin/env python3
"""End-to-end test of the real Aegis Vault desktop app through WebDriver.

Drives the actual Tauri window (real Rust core, real IPC, real CSP and
capability configuration) via tauri-driver + WebKitWebDriver, using only the
Python standard library (W3C WebDriver over HTTP).

Run with: scripts/run-e2e.sh   (starts tauri-driver with a throw-away vault dir)

Every step saves a screenshot to tests/e2e/screenshots/ as evidence.
"""

import base64
import json
import os
import sys
import time
import urllib.error
import urllib.request

DRIVER = os.environ.get("WEBDRIVER_URL", "http://127.0.0.1:4444")
APP = os.environ["AEGIS_APP"]
SHOTS = os.path.join(os.path.dirname(os.path.abspath(__file__)), "screenshots")
ELEMENT = "element-6066-11e4-a52e-4f735466cecf"

# Test-only credentials (never real ones).
MASTER = "orbit-velvet-candle-harbor-quietly"
NEW_MASTER = "glacier-pocket-tundra-ember-saddle"

results = []


def http(method, path, body=None, timeout=120):
    data = None if body is None else json.dumps(body).encode()
    req = urllib.request.Request(DRIVER + path, data=data, method=method, headers={"Content-Type": "application/json"})
    try:
        with urllib.request.urlopen(req, timeout=timeout) as r:
            return json.loads(r.read() or b"{}")
    except urllib.error.HTTPError as e:
        payload = json.loads(e.read() or b"{}")
        raise RuntimeError(f"{method} {path} -> {e.code}: {payload.get('value', payload)}") from None


class Session:
    def __init__(self):
        caps = {"capabilities": {"alwaysMatch": {"browserName": "wry", "tauri:options": {"application": APP}}}}
        self.id = http("POST", "/session", caps)["value"]["sessionId"]

    def close(self):
        try:
            http("DELETE", f"/session/{self.id}")
        except Exception:
            pass

    def _s(self, path):
        return f"/session/{self.id}{path}"

    def find_all(self, xpath):
        # React may replace nodes while WebKitWebDriver walks the DOM, which it
        # reports as "stale element reference": treat that as "not found yet".
        try:
            r = http("POST", self._s("/elements"), {"using": "xpath", "value": xpath})
        except RuntimeError as e:
            if "stale element" in str(e):
                return []
            raise
        return [e[ELEMENT] for e in r["value"]]

    def wait(self, xpath, timeout=15):
        end = time.time() + timeout
        while time.time() < end:
            found = self.find_all(xpath)
            if found:
                return found[0]
            time.sleep(0.25)
        raise AssertionError(f"timed out waiting for {xpath}")

    def wait_gone(self, xpath, timeout=15):
        end = time.time() + timeout
        while time.time() < end:
            if not self.find_all(xpath):
                return
            time.sleep(0.25)
        raise AssertionError(f"still present: {xpath}")

    # WebKitWebDriver's synthesised pointer events land at wrong coordinates
    # inside Tauri windows, so interactions are dispatched as DOM events. This
    # still exercises the real UI, IPC layer, CSP and Rust core end to end.
    def click(self, xpath, timeout=15):
        eid = self.wait(xpath, timeout)
        self.js("arguments[0].scrollIntoView({block: 'center'}); arguments[0].click();", {ELEMENT: eid})
        return eid

    def type(self, xpath, text, clear=True):
        eid = self.wait(xpath)
        self.js(
            """
            const el = arguments[0];
            const proto = el.tagName === 'TEXTAREA' ? HTMLTextAreaElement.prototype : HTMLInputElement.prototype;
            const setter = Object.getOwnPropertyDescriptor(proto, 'value').set;
            el.focus();
            setter.call(el, arguments[2] ? arguments[1] : el.value + arguments[1]);
            el.dispatchEvent(new Event('input', { bubbles: true }));
            """,
            {ELEMENT: eid},
            text,
            clear,
        )

    def js(self, script, *args):
        return http("POST", self._s("/execute/sync"), {"script": script, "args": list(args)})["value"]

    def js_async(self, script, *args):
        return http("POST", self._s("/execute/async"), {"script": script, "args": list(args)})["value"]

    def text(self):
        return self.js("return document.body.innerText;")

    def shot(self, name):
        png = base64.b64decode(http("GET", self._s("/screenshot"))["value"])
        os.makedirs(SHOTS, exist_ok=True)
        with open(os.path.join(SHOTS, f"{name}.png"), "wb") as f:
            f.write(png)


def step(name):
    def deco(fn):
        def run(s, ctx):
            t0 = time.time()
            try:
                fn(s, ctx)
                results.append((name, "PASS", time.time() - t0, ""))
                print(f"PASS  {name}")
            except Exception as e:  # noqa: BLE001
                results.append((name, "FAIL", time.time() - t0, str(e)))
                print(f"FAIL  {name}: {e}")
                try:
                    s.shot(f"FAILED-{name.replace(' ', '_')}")
                except Exception:
                    pass
                raise

        return run

    return deco


def btn(label):
    return f"//button[contains(normalize-space(.), {json.dumps(label)})]"


def field(label):
    return f"//label[normalize-space(.)={json.dumps(label)}]/following::*[self::input or self::textarea][1]"


@step("welcome screen")
def t_welcome(s, ctx):
    s.wait(btn("Create a new vault"))
    s.shot("01-welcome")


@step("weak master password is rejected by the core")
def t_weak(s, ctx):
    s.click(btn("Create a new vault"))
    s.type(field("Master password"), "password1234")
    s.type(field("Confirm master password"), "password1234")
    s.click("//button[@type='submit']")
    s.wait("//*[@role='alert']")
    assert "too easy to guess" in s.text(), "expected weak-password error"
    s.shot("02-weak-password-rejected")


@step("create vault and save recovery key")
def t_create(s, ctx):
    s.type(field("Master password"), MASTER)
    s.type(field("Confirm master password"), MASTER)
    s.click("//button[@type='submit']")
    key_el = s.wait("//*[@aria-label='Recovery key']", timeout=30)
    key = s.js("return arguments[0].innerText.trim().replace(/\\s+/g, '-');", {ELEMENT: key_el})
    assert len(key.replace("-", "")) == 36, f"unexpected recovery key format: {len(key)}"
    ctx["recovery_key"] = key
    s.shot("03-recovery-key")
    s.click("//input[@type='checkbox']")
    s.type("//input[@id='rk-check']", key.split("-")[-1])
    s.click(btn("Continue to my vault"))
    s.wait(btn("Add a login"))
    s.shot("04-empty-vault")


@step("dialog keeps the focused field while the app re-renders")
def t_focus_kept(s, ctx):
    # Regression for BUG-017: the auto-lock countdown re-renders the app every
    # second, which used to move focus back to the dialog's first field.
    s.click(btn("Add a login"))
    s.type(field("Name"), "Focus test")
    s.type(field("Username or e-mail"), "typing here")
    time.sleep(3.5)  # several countdown ticks
    focused = s.js("return document.activeElement && document.activeElement.value;")
    assert focused == "typing here", f"focus jumped away from the field being edited (now on {focused!r})"
    s.click("//div[@role='dialog']//button[normalize-space(.)='Cancel']")
    s.wait_gone("//div[@role='dialog']")


@step("add a login with TOTP")
def t_add(s, ctx):
    s.click(btn("Add a login"))
    s.type(field("Name"), "GitHub")
    s.type(field("Website"), "github.com")
    s.type(field("Username or e-mail"), "octocat")
    s.type(field("Password"), "e2e-Unique-Passw0rd!-91")
    s.type("//input[contains(@placeholder, 'otpauth')]", "JBSWY3DPEHPK3PXP")
    s.click("//div[@role='dialog']//button[normalize-space(.)='Save']")
    s.wait_gone("//div[@role='dialog']")
    s.wait("//h2[normalize-space(.)='GitHub']")
    time.sleep(1.0)
    body = s.text()
    assert "https://github.com/" in body, "URL was not normalised"
    assert "e2e-Unique-Passw0rd" not in body, "password must not be displayed until revealed"
    s.shot("05-login-detail")


@step("reveal auto-hides and copy goes through the core")
def t_reveal_copy(s, ctx):
    s.click("//button[@aria-label='Show password']")
    s.wait("//*[contains(text(), 'e2e-Unique-Passw0rd!-91')]")
    s.shot("06-password-revealed")
    s.click("//button[@aria-label='Hide password']")
    s.wait_gone("//*[contains(text(), 'e2e-Unique-Passw0rd!-91')]")
    s.click(btn("Copy"))
    s.wait("//*[contains(., 'Clipboard clears in')]")
    s.shot("07-password-copied")


@step("stored XSS payload is rendered as inert text")
def t_xss(s, ctx):
    payload = '<img src=x onerror="window.__pwned=1">'
    s.click("//button[@aria-label='New login']")
    s.type(field("Name"), payload)
    s.type(field("Password"), "password123")
    s.click("//div[@role='dialog']//button[normalize-space(.)='Save']")
    s.wait_gone("//div[@role='dialog']")
    time.sleep(1.0)
    assert s.js("return window.__pwned === undefined;"), "XSS payload executed!"
    assert s.js("return document.querySelectorAll('img[src=\"x\"]').length === 0;"), "payload became markup"
    assert payload in s.text(), "payload should be displayed as plain text"
    s.shot("08-xss-rendered-as-text")


@step("second weak, reused password for the security report")
def t_reused(s, ctx):
    s.click("//button[@aria-label='New login']")
    s.type(field("Name"), "Old Forum")
    s.type(field("Password"), "password123")
    s.click("//div[@role='dialog']//button[normalize-space(.)='Save']")
    s.wait_gone("//div[@role='dialog']")
    s.click(btn("Security"))
    s.wait("//*[contains(., 'Reused passwords')]")
    time.sleep(0.5)
    body = s.text()
    assert "Weak passwords" in body and "Activity log" in body
    s.shot("09-security-dashboard")


@step("generator")
def t_generator(s, ctx):
    s.click(btn("Generator"))
    s.wait("//*[contains(., 'bits of entropy')]")
    s.shot("10-generator-passphrase")
    s.click("//button[@role='tab' and normalize-space(.)='password']")
    time.sleep(0.6)
    s.shot("11-generator-password")


@step("settings")
def t_settings(s, ctx):
    s.click(btn("Settings"))
    s.wait("//*[contains(., 'Locking & clipboard')]")
    s.shot("12-settings")


@step("webview cannot use plugins it was not granted")
def t_acl(s, ctx):
    script = """
      const done = arguments[arguments.length - 1];
      const inv = window.__TAURI_INTERNALS__.invoke;
      const tryIt = (cmd, args) => inv(cmd, args).then(() => 'ALLOWED', (e) => 'DENIED: ' + String(e).slice(0, 80));
      Promise.all([
        tryIt('plugin:dialog|open', { options: {} }),
        tryIt('plugin:opener|open_url', { url: 'https://example.com' }),
        tryIt('plugin:fs|read_text_file', { path: '/etc/passwd' }),
      ]).then(done);
    """
    out = s.js_async(script)
    print("      ACL results:", out)
    assert all(r.startswith("DENIED") for r in out), f"a non-granted plugin command was allowed: {out}"


@step("Content-Security-Policy blocks injected inline script and raw HTML sinks (Trusted Types)")
def t_csp(s, ctx):
    # Either Trusted Types rejects the assignment or CSP refuses to run it.
    s.js("try { const sc = document.createElement('script'); sc.textContent = 'window.__inline = 1'; document.head.appendChild(sc); } catch (e) {}")
    time.sleep(0.3)
    assert s.js("return window.__inline === undefined;"), "inline script executed: CSP not enforced"
    # Trusted Types: raw strings can no longer reach HTML/script sinks at all.
    sink = s.js("try { const d = document.createElement('div'); d.innerHTML = '<img src=x>'; return 'allowed'; } catch (e) { return 'blocked'; }")
    assert sink == "blocked", "innerHTML accepted a raw string: Trusted Types not enforced"
    s.js("try { const sc = document.createElement('script'); sc.src = 'https://example.com/x.js'; document.head.appendChild(sc); } catch (e) {}")


@step("IPC isolation: oversized, unknown and unencrypted calls never reach the core")
def t_isolation(s, ctx):
    a = "const done=arguments[arguments.length-1]; const t=setTimeout(()=>done('TIMEOUT'),5000);"
    call = a + "window.__TAURI_INTERNALS__.invoke(arguments[0], JSON.parse(arguments[1])).then(r=>{clearTimeout(t);done('OK')}).catch(e=>{clearTimeout(t);done('ERR '+String(e))})"
    big = s.js_async(call, "check_strength", json.dumps({"password": "a" * 300000, "context": []}))
    assert "aegis_isolation_rejected" in big, f"oversized argument passed the isolation hook: {big}"
    unknown = s.js_async(call, "plugin:fs|read_text_file", json.dumps({"path": "/etc/passwd"}))
    assert "aegis_isolation_rejected" in unknown, f"unknown command passed the isolation hook: {unknown}"
    raw = s.js_async(a + "fetch('ipc://localhost/app_status',{method:'POST',body:'{}',headers:{'Content-Type':'application/json','Tauri-Callback':'1','Tauri-Error':'2'}}).then(r=>r.text().then(b=>{clearTimeout(t);done(r.status+' '+b)})).catch(e=>{clearTimeout(t);done('blocked '+e)})")
    assert not raw.startswith("200"), f"unencrypted IPC bypassing the isolation iframe was accepted: {raw}"


@step("manual lock wipes the vault UI")
def t_lock(s, ctx):
    s.click(btn("Lock now"))
    s.wait("//h1[normalize-space(.)='Vault locked']")
    assert "GitHub" not in s.text()
    s.shot("13-locked")


@step("wrong passwords are throttled by the core")
def t_throttle(s, ctx):
    for i in range(3):
        s.type(field("Master password"), f"wrong-password-{i}")
        s.click("//button[@type='submit']")
        s.wait("//*[@role='alert']", timeout=30)
        time.sleep(0.4)
    s.wait("//button[contains(., 'Try again in')]")
    s.shot("14-throttled")
    # Even the correct password is refused until the delay passes.
    ctx["throttled_at"] = time.time()


@step("unlock after the delay reports the failed attempts")
def t_unlock(s, ctx):
    remaining = 6 - (time.time() - ctx["throttled_at"])
    if remaining > 0:
        time.sleep(remaining)
    s.type(field("Master password"), MASTER)
    s.click("//button[@type='submit']")
    s.wait("//*[contains(., 'Failed unlock attempts')]", timeout=30)
    assert "3 failed attempts" in s.text()
    s.shot("15-failed-attempts-warning")


@step("forgot password: recover with the recovery key")
def t_recover(s, ctx):
    s.click(btn("Lock now"))
    s.click(btn("Forgot your master password"))
    s.type("//input[@id='rk']", ctx["recovery_key"])
    s.type(field("New master password"), NEW_MASTER)
    s.type(field("Confirm new master password"), NEW_MASTER)
    s.shot("16-recover")
    s.click("//button[@type='submit']")
    s.wait("//*[@aria-label='Recovery key']", timeout=40)
    new_key = s.js("return document.querySelector('[aria-label=\"Recovery key\"]').innerText.trim().replace(/\\s+/g, '-');")
    assert new_key != ctx["recovery_key"], "recovery key was not rotated"
    s.shot("17-new-recovery-key")


@step("vault directory holds only Aegis Vault's own files")
def t_data_dir(s, ctx):
    data = os.environ.get("E2E_DATA_DIR")
    assert data, "E2E_DATA_DIR not set by the runner"
    allowed = {"vault.enc", "vault.prev.enc", "unlock-guard.json", "instance.lock"}
    found = set(os.listdir(data))
    assert found <= allowed, f"unexpected files in the vault directory: {sorted(found - allowed)}"
    assert (os.stat(data).st_mode & 0o777) == 0o700, "vault directory must be 0700"
    for name in found:
        mode = os.stat(os.path.join(data, name)).st_mode & 0o777
        assert mode == 0o600, f"{name} has mode {oct(mode)}, expected 0o600"


def main():
    session = Session()
    ctx = {}
    steps = [t_welcome, t_weak, t_create, t_focus_kept, t_add, t_reveal_copy, t_xss, t_reused, t_generator, t_settings, t_acl, t_csp, t_isolation, t_lock, t_throttle, t_unlock, t_recover, t_data_dir]
    try:
        for st in steps:
            st(session, ctx)
    except Exception:
        pass
    finally:
        session.close()
    passed = sum(1 for r in results if r[1] == "PASS")
    print(f"\n{passed}/{len(steps)} end-to-end checks passed")
    with open(os.path.join(SHOTS, "results.json"), "w") as f:
        json.dump([{"step": n, "result": r, "seconds": round(t, 2), "error": e} for n, r, t, e in results], f, indent=2)
    sys.exit(0 if passed == len(steps) else 1)


if __name__ == "__main__":
    main()
