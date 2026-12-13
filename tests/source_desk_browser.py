"""Exercise the standalone file in Chrome with networking disabled."""
import json
import unittest
from pathlib import Path

from playwright.sync_api import sync_playwright


DESK = Path(__file__).resolve().parents[1] / "static" / "source-desk.html"


class SourceDesk(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        playwright = sync_playwright().start()
        cls.addClassCleanup(playwright.stop)
        cls.browser = playwright.chromium.launch(channel="chrome")
        cls.addClassCleanup(cls.browser.close)

    def setUp(self):
        self.page = self.browser.new_page(offline=True)
        self.addCleanup(self.page.close)
        self.page.set_default_timeout(4000)
        self.errors = []
        self.page.on("pageerror", lambda error: self.errors.append(str(error)))
        self.page.on("request", lambda request: self.errors.append(request.url)
                     if request.url != DESK.as_uri() else None)
        self.page.goto(DESK.as_uri())

    def tearDown(self):
        self.assertEqual(self.errors, [])

    def export(self, button):
        self.page.click("#save")
        with self.page.expect_download() as download:
            self.page.click(button)
        return download.value.path().read_text(encoding="utf-8")

    def open_file(self, content):
        self.page.set_input_files("#file", {
            "name": "test.json", "mimeType": "application/json", "buffer": content.encode()
        })

    def test_example_keeps_each_note_with_its_source(self):
        page = self.page
        self.assertEqual(page.locator(".source").count(), 4)
        page.fill("#note", "A more recent notice")
        page.click("#kinds [data-kind=Context]")
        page.locator(".source").first.click()
        self.assertIn("poster", page.inner_text("#source-title"))
        page.locator(".source").nth(1).click()
        self.assertEqual(page.input_value("#note"), "A more recent notice")
        self.assertEqual(page.inner_text("#totals [data-kind=Context] strong"), "2")
        self.assertIn("Fictional example", self.export("#markdown"))

    def test_create_export_reopen_and_delete(self):
        page = self.page
        page.click("#new")
        page.fill("#statement", "Library hours changed")
        page.click("#apply-claim")
        self.assertTrue(page.is_visible("#empty"))
        page.click("#first")
        page.fill("#title", "Minutes")
        page.fill("#reference", "Library board")
        page.fill("#date", "2026-02-10")
        page.fill("#quote", "Open until 7 pm.")
        page.click("#source-form .primary")
        page.click("#kinds [data-kind=Supports]")
        page.fill("#note", "Check next month")
        page.fill("#finding", "New hours confirmed.")
        content = self.export("#json")
        self.assertFalse(json.loads(content)["sample"])
        page.click("#reset")
        self.open_file(content)
        page.wait_for_selector("#sample", state="hidden")
        self.assertEqual(page.inner_text("#claim"), "Library hours changed")
        self.assertEqual(page.input_value("#note"), "Check next month")
        self.assertEqual(page.input_value("#finding"), "New hours confirmed.")
        report = self.export("#markdown")
        for phrase in ("Library board", "10 Feb 2026", "Supports", "Open until 7 pm.",
                       "New hours confirmed.", "Check next month"):
            self.assertIn(phrase, report)
        page.click("#edit")
        page.once("dialog", lambda dialog: dialog.accept())
        page.click("#remove")
        self.assertTrue(page.is_visible("#empty"))

    def test_invalid_import_preserves_work_and_markup_is_text(self):
        page = self.page
        source = json.loads(self.export("#json"))
        source["claim"] = "Archive <em>review</em>"
        source["sources"][0]["quote"] = "![image](https://example.invalid/image)"
        self.open_file(json.dumps(source))
        page.wait_for_selector("h1:has-text('Archive')")
        self.assertEqual(page.locator("h1 em, blockquote img").count(), 0)
        self.assertNotIn("![image](", self.export("#markdown"))
        page.fill("#finding", "This must survive")
        source["sources"][0]["date"] = "2026-02-31"
        warnings = []

        def accept(dialog):
            warnings.append(dialog.message)
            dialog.accept()

        page.once("dialog", accept)
        with page.expect_event("dialog"):
            self.open_file(json.dumps(source))
        self.assertIn("Could not open", warnings[0])
        self.assertEqual(page.input_value("#finding"), "This must survive")

    def test_print_includes_all_sources_and_current_edits(self):
        page = self.page
        page.fill("#note", "An updated note")
        page.fill("#finding", "1. Read both documents")
        page.evaluate("window.dispatchEvent(new Event('beforeprint'))")
        self.assertEqual(page.locator("#printout h2").count(), 5)
        self.assertIn("An updated note", page.text_content("#printout"))
        self.assertIn("1. Read both documents", page.text_content("#printout"))
        self.assertIn(r"1\. Read both documents", self.export("#markdown"))

    def test_small_screen_has_no_page_overflow(self):
        page = self.page
        page.set_viewport_size({"width": 360, "height": 760})
        page.reload()
        self.assertLessEqual(page.evaluate("document.documentElement.scrollWidth"), 360)
        page.locator(".source").last.click()
        self.assertIn("passenger log", page.inner_text("#source-title"))
        page.click("#save")
        self.assertTrue(page.is_visible("#json"))
