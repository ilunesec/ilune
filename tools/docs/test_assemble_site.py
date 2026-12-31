"""Tests for assemble_site.py."""

import contextlib
import io
import tempfile
import unittest
from pathlib import Path

import assemble_site

PAGE = '<!doctype html><link rel="stylesheet" href="/styles.css"><a href="/docs/">Docs</a>'


class AssembleSiteTest(unittest.TestCase):
    def setUp(self) -> None:
        folder = tempfile.TemporaryDirectory()
        self.addCleanup(folder.cleanup)
        self.root = Path(folder.name)
        self.write("website/index.html", PAGE)
        self.write("website/404.html", PAGE)
        self.write("website/styles.css", 'a { src: url("/font.woff2") }')
        self.write("website/font.woff2", "")
        self.write("website/.well-known/security.txt", "Contact: mailto:a@example.test")
        self.write("site/index.html", '<a href="./guide/">Guide</a><a href="/">Home</a>')
        self.write("site/guide/index.html", '<a href="../">Back</a>')

    def write(self, path: str, content: str) -> None:
        file = self.root / path
        file.parent.mkdir(parents=True, exist_ok=True)
        file.write_text(content, encoding="utf-8")

    def run_main(self) -> tuple[int, str]:
        errors = io.StringIO()
        with contextlib.redirect_stderr(errors):
            code = assemble_site.main(self.root)
        return code, errors.getvalue()

    def assert_problem(self, message: str) -> None:
        code, errors = self.run_main()
        self.assertEqual(code, 1)
        self.assertIn(message, errors)

    def test_puts_the_docs_under_the_website(self) -> None:
        self.assertEqual(self.run_main(), (0, ""))
        for path in ("index.html", ".well-known/security.txt", "docs/guide/index.html"):
            self.assertTrue((self.root / "_site" / path).is_file(), path)

    def test_removes_what_an_earlier_build_left(self) -> None:
        self.write("_site/old.html", "")
        self.assertEqual(self.run_main(), (0, ""))
        self.assertFalse((self.root / "_site/old.html").exists())

    def test_fails_without_a_built_docs_site(self) -> None:
        (self.root / "site/guide/index.html").unlink()
        (self.root / "site/guide").rmdir()
        (self.root / "site/index.html").unlink()
        (self.root / "site").rmdir()
        self.assert_problem("cannot put the site together")

    def test_fails_on_a_broken_link(self) -> None:
        for link in (
            '<a href="/gone/">x</a>',
            '<a href="gone.html">x</a>',
            '<img src="/gone.png">',
            '<img srcset="/font.woff2 1x, /gone.png 2x">',
            '<meta property="og:image" content="https://ilune.dev/gone.png">',
        ):
            self.write("website/index.html", link)
            self.assert_problem("index.html: nothing at")

    def test_fails_on_a_broken_link_in_a_stylesheet_or_llms_txt(self) -> None:
        self.write("website/styles.css", "a { src: url(gone.woff2) }")
        self.assert_problem("styles.css: nothing at")
        self.write("website/styles.css", "")
        self.write("website/llms.txt", "- [Docs](https://ilune.dev/docs/llms.txt)")
        self.assert_problem("llms.txt: nothing at")

    def test_fails_when_a_page_loads_from_another_host(self) -> None:
        for tag in (
            '<script src="https://cdn.example.test/a.js"></script>',
            '<link rel="stylesheet" href="//cdn.example.test/a.css">',
            '<link rel="preconnect" href="https://cdn.example.test">',
            '<img src="http://ilune.dev/index.html">',
            "<style>a { background: url(https://cdn.example.test/a.png) }</style>",
            '<p style="background: url(https://cdn.example.test/a.png)">x</p>',
        ):
            self.write("website/index.html", tag)
            self.assert_problem("index.html: loads from another host")
        self.write("website/index.html", PAGE)
        self.write("website/styles.css", '@import "https://cdn.example.test/a.css";')
        self.assert_problem("styles.css: loads from another host")

    def test_allows_links_to_other_sites(self) -> None:
        self.write(
            "website/index.html",
            '<link rel="canonical" href="https://ilune.dev/"><a href="https://example.test/">x</a>'
            '<a href="mailto:a@example.test">m</a><a href="#main">s</a>',
        )
        self.assertEqual(self.run_main(), (0, ""))

    def test_fails_on_a_relative_address_in_the_404_page(self) -> None:
        # The page is served at whatever address was asked for, at any depth.
        self.write("website/404.html", '<link rel="stylesheet" href="styles.css">')
        self.assert_problem("404.html: relative address")

    def test_allows_the_downloaded_script_to_be_missing(self) -> None:
        self.write("site/index.html", '<script src="javascripts/mermaid/mermaid.min.js"></script>')
        self.assertEqual(self.run_main(), (0, ""))


if __name__ == "__main__":
    unittest.main()
