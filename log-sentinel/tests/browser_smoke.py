"""Render the provisioned dashboard after soc_smoke.py has seeded both severities."""
import json
import os
from pathlib import Path

from playwright.sync_api import sync_playwright

ROOT = Path(__file__).resolve().parents[2]


def main():
    dashboard = json.loads((ROOT / "infra/grafana/dashboards/primary-overview.json").read_text())
    with sync_playwright() as playwright:
        browser = playwright.chromium.launch(channel=os.getenv("BROWSER_CHANNEL"))
        page = browser.new_page(viewport={"width": 1600, "height": 4400})
        page.goto("http://127.0.0.1:3000/d/primary-security-overview?from=now-1h&to=now")
        page.wait_for_function("""titles => {
            const body = document.body.innerText;
            const charts = body.split("Attack distribution").pop().split("Risk scores and detection reasons")[0];
            return titles.every(t => body.includes(t)) && charts.includes("SQL Injection")
                && charts.includes("Security Scanner") && charts.includes("INC-")
                && body.includes("matched-pattern");
        }""", arg=[panel["title"] for panel in dashboard["panels"]], timeout=60000)
        print("Rendered 13 panels, both categories, incident IDs and risk evidence")
        browser.close()


if __name__ == "__main__":
    main()
