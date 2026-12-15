"""Browser-level dashboard contract (reviewer REJECT regression).

Asserts real visibility, not just text: a correct-token open shows the summary and the
exposure rows, hides dashboard-error, enables Refresh and reloads on ecosystem change;
a wrong token shows dashboard-error with no fleet data; nothing fleet-related is
visible before a successful open; no page errors occur.

Needs Playwright with Chromium installed; skipped otherwise (the isolated harness
check runs the same contract in Docker).

Run: python -m unittest discover -s tests -v   (from stage-2/)
"""
from __future__ import annotations

import os
import sys
import unittest

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))

from test_stage2 import Stage2Test  # noqa: E402
from test_api import OPS  # noqa: E402

try:
    from playwright.sync_api import sync_playwright
    HAVE_PLAYWRIGHT = True
except ImportError:
    HAVE_PLAYWRIGHT = False


@unittest.skipUnless(HAVE_PLAYWRIGHT, "playwright is not installed")
class DashboardBrowserTests(Stage2Test):
    def setUp(self):
        super().setUp()
        # two ecosystems, three open exposures: d1/A1 (plain), d1/A2, d2/A2 (heron)
        self.release("plain", "libz", "1.0.0")
        self.release("plain", "libz", "2.0.0")
        self.advise("A1", "plain", "libz", "1.0.0", "2.0.0")
        self.release("heron", "libz", "1.0")
        self.release("heron", "libz", "2.0")
        self.advise("A2", "heron", "libz", "1.0", "2.0")
        self.scan("d1", [("plain", "libz", "1.0.0"), ("heron", "libz", "1.0")])
        self.scan("d2", [("heron", "libz", "1.0")])

    def test_open_refresh_and_filter_show_the_fleet(self):
        summary = self.api.get("/summary", OPS)[1]
        listed = self.api.get("/exposures?limit=50", OPS)[1]["exposures"]
        self.assertEqual(len(listed), 3)
        page_errors = []
        with sync_playwright() as p:
            browser = p.chromium.launch()
            try:
                page = browser.new_page()
                page.on("pageerror", lambda error: page_errors.append(str(error)))
                page.goto(f"http://127.0.0.1:{self.port}/dashboard")

                def visible(testid):
                    return page.is_visible(f'[data-testid="{testid}"]')

                def row_ids():
                    return page.eval_on_selector_all(
                        '[data-testid="exposures"] > [data-testid^="exposure-"]',
                        "rows => rows.map(r => r.getAttribute('data-testid'))")

                # before a successful open: no fleet element visible, no error
                self.assertFalse(visible("summary-day"))
                self.assertFalse(visible("exposures"))
                self.assertFalse(visible("dashboard-error"))
                self.assertEqual(row_ids(), [])
                self.assertTrue(page.is_disabled('[data-testid="dashboard-refresh"]'))

                # wrong token: visible error, still no fleet data
                page.fill('[data-testid="dashboard-token"]', "wrong-token")
                page.click('[data-testid="dashboard-open"]')
                page.wait_for_selector('[data-testid="dashboard-error"]:visible')
                self.assertTrue(visible("dashboard-error"))
                self.assertNotEqual(page.text_content('[data-testid="dashboard-error"]'), "")
                self.assertFalse(visible("summary-day"))
                self.assertFalse(visible("exposures"))
                self.assertEqual(row_ids(), [])
                self.assertTrue(page.is_disabled('[data-testid="dashboard-refresh"]'))

                # correct token: summary and rows visible, error hidden, refresh enabled
                page.fill('[data-testid="dashboard-token"]', OPS)
                page.click('[data-testid="dashboard-open"]')
                page.wait_for_selector('[data-testid="summary-day"]:visible')
                self.assertFalse(visible("dashboard-error"))
                self.assertTrue(visible("exposures"))
                self.assertFalse(page.is_disabled('[data-testid="dashboard-refresh"]'))
                for field in ("day", "open_exposures", "overdue", "exploited_open", "risk"):
                    testid = "summary-" + field.replace("_", "-")
                    self.assertTrue(visible(testid), testid)
                    self.assertEqual(page.text_content(f'[data-testid="{testid}"]'),
                                     str(summary[field]))
                self.assertEqual(row_ids(),
                                 [f"exposure-{e['deployment_id']}/{e['advisory_id']}"
                                  for e in listed])
                for exposure in listed:
                    base = f"exposure-{exposure['deployment_id']}/{exposure['advisory_id']}"
                    self.assertEqual(page.text_content(f'[data-testid="{base}-package"]'),
                                     f"{exposure['ecosystem']} {exposure['package']}")
                    self.assertEqual(page.text_content(f'[data-testid="{base}-version"]'),
                                     exposure["version"])
                    self.assertEqual(page.text_content(f'[data-testid="{base}-due"]'),
                                     str(exposure["fix_by"]))
                    self.assertEqual(page.text_content(f'[data-testid="{base}-state"]'),
                                     "open")

                # ecosystem filter reloads with only the matching exposures
                page.select_option('[data-testid="exposures-ecosystem"]', "heron")
                page.wait_for_function(
                    "document.querySelectorAll('[data-testid=\"exposures\"] > "
                    "[data-testid^=\"exposure-\"]').length === 2")
                heron = [e for e in listed if e["ecosystem"] == "heron"]
                self.assertEqual(row_ids(),
                                 [f"exposure-{e['deployment_id']}/{e['advisory_id']}"
                                  for e in heron])
                self.assertFalse(visible("dashboard-error"))

                # refresh keeps the token and the filter
                page.click('[data-testid="dashboard-refresh"]')
                page.wait_for_timeout(300)
                self.assertTrue(visible("summary-day"))
                self.assertFalse(visible("dashboard-error"))
                self.assertEqual(page.input_value('[data-testid="dashboard-token"]'), OPS)
                self.assertEqual(row_ids(),
                                 [f"exposure-{e['deployment_id']}/{e['advisory_id']}"
                                  for e in heron])

                # back to every ecosystem
                page.select_option('[data-testid="exposures-ecosystem"]', "")
                page.wait_for_function(
                    "document.querySelectorAll('[data-testid=\"exposures\"] > "
                    "[data-testid^=\"exposure-\"]').length === 3")
                self.assertEqual(page_errors, [])
            finally:
                browser.close()


if __name__ == "__main__":
    unittest.main()
