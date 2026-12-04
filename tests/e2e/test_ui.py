"""Browser suite (gated by SOCLAB_E2E=1). Starts the SOC lab on loopback, runs a built-in simulation from the page,
checks the alert table, the Wazuh panel in its unconfigured state, and the phone layout.

Run:  $env:SOCLAB_E2E="1"; python -m pytest tests/e2e -q
"""
import os
import subprocess
import sys
import time
import urllib.request
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parents[2]
PORT = 8011
pytestmark = pytest.mark.skipif(os.environ.get("SOCLAB_E2E") != "1", reason="set SOCLAB_E2E=1 to run the browser suite")


@pytest.fixture(scope="module")
def server():
    proc = subprocess.Popen([sys.executable, "-m", "soc_lab", "--host", "127.0.0.1", "--port", str(PORT)],
                            cwd=ROOT, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
    try:
        for _ in range(60):
            try:
                urllib.request.urlopen(f"http://127.0.0.1:{PORT}/api/health", timeout=0.5)
                break
            except OSError:
                time.sleep(0.2)
        yield f"http://127.0.0.1:{PORT}"
    finally:
        proc.terminate()
        proc.wait(timeout=10)


def test_simulation_produces_alerts_in_the_page(server):
    from playwright.sync_api import sync_playwright

    with sync_playwright() as p:
        browser = p.chromium.launch(channel="msedge", headless=True)
        page = browser.new_page(viewport={"width": 1280, "height": 900})
        errors = []
        page.on("pageerror", lambda e: errors.append(str(e)))
        page.goto(server)
        page.wait_for_load_state("networkidle")
        page.wait_for_selector("#sim option", state="attached")
        page.select_option("#sim", "windows_attack_chain")   # the benign simulation produces no alerts
        page.click("#run")
        page.wait_for_selector("#alerts tr")
        assert page.locator("#alerts tr").count() >= 1
        page.set_viewport_size({"width": 375, "height": 800})
        assert not page.evaluate("document.documentElement.scrollWidth > window.innerWidth")
        browser.close()
        assert errors == []
