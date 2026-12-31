"""Tests for check_nav.py.

Run them from the repository root:

uv run --locked --project tools/docs python -I -m unittest discover -s tools/docs
"""

import contextlib
import io
import tempfile
import unittest
from pathlib import Path

import check_nav

NAV = """
[project]
site_name = "Test"
nav = [
  { "Get started" = ["index.md", { "Install" = "get-started/install.md" }] },
  { "Outside" = "https://example.com/" },
]
"""


class CheckNavTest(unittest.TestCase):
    def setUp(self) -> None:
        folder = tempfile.TemporaryDirectory()
        self.addCleanup(folder.cleanup)
        self.root = Path(folder.name)
        self.config = self.root / "zensical.toml"
        self.config.write_text(NAV, encoding="utf-8")
        self.write_page("index.md")
        self.write_page("get-started/install.md")

    def write_page(self, path: str) -> None:
        page = self.root / "docs" / path
        page.parent.mkdir(parents=True, exist_ok=True)
        page.write_text("# Page\n", encoding="utf-8")

    def run_main(self, arguments: list[str]) -> tuple[int, str]:
        errors = io.StringIO()
        with contextlib.redirect_stderr(errors):
            code = check_nav.main(arguments)
        return code, errors.getvalue()

    def test_passes_when_nav_and_pages_match(self) -> None:
        self.assertEqual(self.run_main([str(self.config)]), (0, ""))

    def test_fails_on_a_nav_entry_without_a_page(self) -> None:
        (self.root / "docs/get-started/install.md").unlink()
        code, errors = self.run_main([str(self.config)])
        self.assertEqual(code, 1)
        self.assertIn("get-started/install.md: listed in the nav", errors)

    def test_fails_on_a_page_missing_from_the_nav(self) -> None:
        self.write_page("connect/orphan.md")
        code, errors = self.run_main([str(self.config)])
        self.assertEqual(code, 1)
        self.assertIn("connect/orphan.md: not listed in the nav", errors)

    def test_allows_a_page_that_is_unlisted_on_purpose(self) -> None:
        self.write_page("connect/held.md")
        extra = '[project.extra]\nunlisted_pages = ["connect/held.md"]\n'
        self.config.write_text(NAV + extra, encoding="utf-8")
        self.assertEqual(self.run_main([str(self.config)]), (0, ""))

    def test_fails_on_a_stale_unlisted_page(self) -> None:
        for page in ("connect/gone.md", "index.md"):
            extra = f'[project.extra]\nunlisted_pages = ["{page}"]\n'
            self.config.write_text(NAV + extra, encoding="utf-8")
            code, errors = self.run_main([str(self.config)])
            self.assertEqual(code, 1)
            self.assertIn(f"{page}: in unlisted_pages", errors)

    def test_passes_when_llms_txt_lists_the_nav_pages(self) -> None:
        self.config.write_text(NAV + self.llms('"index.md", "get-started/install.md"'), "utf-8")
        self.assertEqual(self.run_main([str(self.config)]), (0, ""))

    def test_fails_when_llms_txt_differs_from_the_nav(self) -> None:
        for pages in ('"index.md"', '"get-started/install.md", "index.md"'):
            self.config.write_text(NAV + self.llms(pages), "utf-8")
            code, errors = self.run_main([str(self.config)])
            self.assertEqual(code, 1)
            self.assertIn("Get started: llmstxt sections in", errors)

    def test_fails_on_an_llms_txt_section_that_the_nav_lacks(self) -> None:
        extra = self.llms('"index.md", "get-started/install.md"') + '"Old" = ["index.md"]\n'
        self.config.write_text(NAV + extra, "utf-8")
        code, errors = self.run_main([str(self.config)])
        self.assertEqual(code, 1)
        self.assertIn("Old: llmstxt sections in", errors)

    def llms(self, pages: str) -> str:
        return f'[project.plugins.llmstxt.sections]\n"Get started" = [{pages}]\n'

    def test_reads_docs_dir_from_the_configuration(self) -> None:
        config = NAV.replace('site_name = "Test"', 'docs_dir = "pages"')
        self.config.write_text(config, encoding="utf-8")
        (self.root / "docs").rename(self.root / "pages")
        self.assertEqual(self.run_main([str(self.config)]), (0, ""))

    def test_refuses_a_nav_entry_that_is_not_a_path_or_a_list(self) -> None:
        config = NAV.replace('"get-started/install.md"', '{ "CLI" = "reference/cli.md" }')
        self.config.write_text(config, encoding="utf-8")
        code, errors = self.run_main([str(self.config)])
        self.assertEqual(code, 2)
        self.assertIn("neither a page path nor a list", errors)

    def test_refuses_a_configuration_without_a_project_table(self) -> None:
        self.config.write_text('site_name = "Test"\n', encoding="utf-8")
        code, errors = self.run_main([str(self.config)])
        self.assertEqual(code, 2)
        self.assertIn("has no [project] table", errors)

    def test_refuses_a_configuration_that_is_not_toml(self) -> None:
        self.config.write_text("[project\n", encoding="utf-8")
        self.assertEqual(self.run_main([str(self.config)])[0], 2)

    def test_refuses_a_missing_configuration(self) -> None:
        code, errors = self.run_main([str(self.root / "missing.toml")])
        self.assertEqual(code, 2)
        self.assertIn("cannot read the configuration", errors)

    def test_refuses_other_arguments(self) -> None:
        for arguments in ([], [str(self.config), str(self.config)]):
            code, errors = self.run_main(arguments)
            self.assertEqual(code, 2)
            self.assertIn("usage:", errors)


if __name__ == "__main__":
    unittest.main()
