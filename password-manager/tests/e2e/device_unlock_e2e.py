#!/usr/bin/env python3
"""End-to-end test of biometric / security-key unlock in the real app.

Runs a debug build with AEGIS_SIMULATED_BIOMETRIC=1, which swaps the hardware
provider (Windows Hello / security key) for a software stand-in. Everything
else is real: the UI, IPC, the Rust core's device slot, unlock rules and
key rotation.
"""

import os
import sys
import time

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import e2e  # noqa: E402

PROVIDER = "Simulated biometrics (test build)"
SECOND_PW = "glacier-pocket-tundra-ember-saddle"


def main():
    s = e2e.Session()
    checks = []

    def check(name, cond):
        checks.append((name, bool(cond)))
        print(("PASS  " if cond else "FAIL  ") + name)

    try:
        s.click(e2e.btn("Create a new vault"))
        s.type(e2e.field("Master password"), e2e.MASTER)
        s.type(e2e.field("Confirm master password"), e2e.MASTER)
        s.click("//button[@type='submit']")
        key_el = s.wait("//*[@aria-label='Recovery key']", timeout=30)
        key = s.js("return arguments[0].innerText.trim().replace(/\\s+/g, '-');", {e2e.ELEMENT: key_el})
        s.click("//input[@type='checkbox']")
        s.type("//input[@id='rk-check']", key.split("-")[-1])
        s.click(e2e.btn("Continue to my vault"))
        s.wait(e2e.btn("Add a login"))

        # --- set up (wrong password first)
        s.click("//button[@aria-label='Settings']")
        s.click(e2e.btn(f"Set up {PROVIDER}"))
        s.type(e2e.field("Current master password"), "not-the-password-123")
        s.click("//div[@role='dialog']//button[normalize-space(.)='Set up']")
        s.wait("//div[@role='dialog']//*[@role='alert']", timeout=30)
        check("set-up refuses a wrong master password", "not correct" in s.text())
        s.type(e2e.field("Current master password"), e2e.MASTER)
        s.click("//div[@role='dialog']//button[normalize-space(.)='Set up']")
        s.wait_gone("//div[@role='dialog']", timeout=30)
        time.sleep(0.5)
        check("device slot listed in Settings", s.find_all("//li[.//span[normalize-space(.)='" + PROVIDER + "']]//button[normalize-space(.)='Remove']"))

        # --- lock, then unlock with the device
        s.click("//button[@aria-label='Lock now']")
        btn = f"//button[contains(normalize-space(.), 'Unlock with {PROVIDER}') and not(@disabled)]"
        s.wait(btn, timeout=15)
        check("unlock screen offers the device", True)
        s.click(btn)
        s.wait("//button[@aria-label='Lock now']", timeout=30)
        check("vault unlocks with the device", True)

        # --- activity log records it
        s.click("//button[@aria-label='Security']")
        s.wait("//*[contains(normalize-space(.), 'Activity log')]")
        time.sleep(0.5)
        text = s.text()
        check("activity log shows set-up and device unlock", "Biometric unlock set up" in text and "Unlocked with biometrics" in text)

        # --- changing the master password removes device unlock
        s.click("//button[@aria-label='Settings']")
        s.click(e2e.btn("Change master password"))
        s.type(e2e.field("Current master password"), e2e.MASTER)
        s.type(e2e.field("New master password"), SECOND_PW)
        s.type(e2e.field("Confirm new master password"), SECOND_PW)
        s.click("//div[@role='dialog']//button[normalize-space(.)='Change password']")
        s.wait("//*[@aria-label='Recovery key']", timeout=40)
        key = s.js("return document.querySelector('[aria-label=\"Recovery key\"]').innerText.trim().replace(/\\s+/g, '-');")
        s.click("//input[@type='checkbox']")
        s.type("//input[@id='rk-check']", key.split("-")[-1])
        s.click(e2e.btn("Continue"))
        time.sleep(1.0)
        s.click("//button[@aria-label='Lock now']")
        s.wait("//*[contains(normalize-space(.), 'Set it up in Settings')]", timeout=15)
        disabled = s.find_all(f"//button[contains(normalize-space(.), 'Unlock with {PROVIDER}') and @disabled]")
        check("password change revoked device unlock", bool(disabled))
    finally:
        s.close()

    passed = sum(ok for _, ok in checks)
    print(f"{passed}/{len(checks)} device unlock checks passed")
    sys.exit(0 if passed == len(checks) else 1)


if __name__ == "__main__":
    main()
