"""Browser suite (gated by COPILOT_E2E=1). Starts the copilot on loopback, runs one built-in sample through the page
with the local Ollama model, and checks that a grounded analysis is shown, that no script errors occur, and that the
layout fits a phone. Requires Ollama running on 127.0.0.1 with the configured model.

Run:  $env:COPILOT_E2E="1"; python -m pytest tests/e2e -q
"""
import os
import subprocess
import sys
import time
import urllib.request
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parents[2]
PORT = 8021
pytestmark = pytest.mark.skipif(os.environ.get("COPILOT_E2E") != "1", reason="set COPILOT_E2E=1 to run the browser suite")


@pytest.fixture(scope="module")
def server(tmp_path_factory):
    audit = tmp_path_factory.mktemp("copilot") / "audit.jsonl"
    # The product default (qwen2.5:7b-instruct) may not be installed; the suite uses COPILOT_MODEL if set,
    # otherwise qwen3.5:9b-q4_K_M, which the client validates with the same JSON call.
    env = {**os.environ, "COPILOT_AUDIT_LOG": str(audit), "COPILOT_MODEL": os.environ.get("COPILOT_MODEL", "qwen3.5:9b-q4_K_M")}
    proc = subprocess.Popen([sys.executable, "-m", "uvicorn", "copilot.app:create_app", "--factory",
                             "--host", "127.0.0.1", "--port", str(PORT)], cwd=ROOT, env=env,
                            stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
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


def test_sample_analysis_is_shown(server):
    from playwright.sync_api import sync_playwright

    with sync_playwright() as p:
        browser = p.chromium.launch(channel="msedge", headless=True)
        page = browser.new_page(viewport={"width": 1280, "height": 900})
        errors = []
        page.on("pageerror", lambda e: errors.append(str(e)))
        page.goto(server)
        page.wait_for_load_state("networkidle")
        page.wait_for_selector("#sample option", state="attached")
        options = page.locator("#sample option").all_text_contents()
        pick = next((o for o in options if o.strip() and "paste" not in o), None)
        assert pick, "no sample offered by the page"
        page.select_option("#sample", label=pick)
        page.click("#go")
        page.wait_for_selector("#out .evrow, #out .empty, #out .card", timeout=180000)
        text = page.text_content("#out") or ""
        assert "Choose a sample" not in text
        assert text.strip(), "analysis panel is empty"
        page.set_viewport_size({"width": 375, "height": 800})
        assert not page.evaluate("document.documentElement.scrollWidth > window.innerWidth")
        browser.close()
        assert errors == []
