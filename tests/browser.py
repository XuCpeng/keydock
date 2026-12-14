"""Run with playwright installed and an available Chromium browser."""

import os
import socket
import subprocess as sp
import tempfile
from pathlib import Path

from playwright.sync_api import sync_playwright

kd = str(Path("target/release/keydock").resolve())
with tempfile.TemporaryDirectory() as tmp, sync_playwright() as pw:
    root = Path(tmp)
    with socket.socket() as s:
        s.bind(("127.0.0.1", 0))
        addr = "127.0.0.1:" + str(s.getsockname()[1])
    url = "http://" + addr
    sp.run([kd, "init", "owner", url], cwd=root, check=True)
    sp.run(["ssh-keygen", "-q", "-t", "ed25519", "-N", "", "-f", "d"], cwd=root, check=True)
    p = sp.Popen([kd, "serve", "owner/trust.json", "test.db", "--listen", addr], cwd=root)
    try:
        browser = pw.chromium.launch(executable_path=os.getenv("CHROMIUM"))
        for w in (1280, 390):
            page = browser.new_page(viewport={"width": w, "height": 850}, locale="en-US")
            page.set_default_timeout(5000)
            errors = []
            page.on("pageerror", lambda e, errors=errors: errors.append(str(e)))
            page.goto(url)

            def login(page):
                page.fill("#token", (root / "owner/admin.token").read_text().strip())
                page.click("#login button")
                page.wait_for_selector("#console")

            page.fill("#token", "0" * 64)
            page.click("#login button")
            page.wait_for_selector("text=Invalid token")
            login(page)
            page.click("#addHost")
            page.fill("#fields input:first-of-type >> nth=0", "host-" + str(w))
            page.locator("#fields input").nth(1).fill("deploy")
            page.click("#save")
            page.wait_for_selector("#dialog", state="hidden")
            if w == 1280:
                page.click("#addKey")
                page.fill("#fields input[type=text], #fields input:not([type])", "laptop")
                page.fill("#fields textarea", (root / "d.pub").read_text())
                page.check("#fields input[type=checkbox]")
                page.click("#save")
                page.wait_for_selector("text=SHA256:")
            else:
                page.get_by_text("Grants", exact=True).click()
                page.get_by_text("Select all", exact=True).click()
                page.click("#save")
                page.wait_for_selector("text=host-1280 · host-390")
            page.click("#release summary")
            page.get_by_text("+ laptop → host-1280", exact=True).wait_for()
            page.click("#lang")
            page.wait_for_selector("text=授权总览")
            assert page.evaluate("document.documentElement.scrollWidth<=innerWidth")
            if os.getenv("SCREENSHOTS"):
                page.screenshot(
                    path=os.environ["SCREENSHOTS"] + "/ui-" + str(w) + ".png", full_page=True
                )
            if w == 390:
                page.get_by_text("授权", exact=True).click()
                page.get_by_text("取消全选", exact=True).click()
                page.click("#save")
                page.wait_for_selector("#release .warning")
                # A legal target ID can also be a property of Object.prototype.
                page.click("#addHost")
                page.locator("#fields input").nth(0).fill("constructor")
                login_name = "w" * 48
                page.locator("#fields input").nth(1).fill(login_name)
                page.click("#save")
                target = page.get_by_text(f"{login_name} @ constructor", exact=True)
                target.wait_for()
                with page.expect_response(url + "/v1/state"):
                    page.click("#refresh")
                page.wait_for_selector("#refresh:enabled")
                target.wait_for()
                assert page.evaluate("document.documentElement.scrollWidth<=innerWidth")
            page.click("#logout")
            page.wait_for_selector("#login")
            assert not errors, errors
            page.close()
            print("PASS: browser width", w)
        browser.close()
    finally:
        p.terminate()
        p.wait(5)
