"""Puts the website together and checks it.

The home page is website/, as it is. The documentation that Zensical built in site/ goes under
docs/. The result, in _site/, is what GitHub Pages serves at https://ilune.dev/. Run it from the
repository root, after the docs are built:

    uv run --locked --project tools/docs python -I tools/docs/assemble_site.py

It fails if a page, a stylesheet or llms.txt links to something on the site that is not there, or
if a page or a stylesheet loads something from another host. It does not read scripts. Links that a
reader follows elsewhere are not checked.
"""

import re
import shutil
import sys
from html.parser import HTMLParser
from pathlib import Path
from urllib.parse import unquote, urljoin, urlsplit

ORIGIN = "https://ilune.dev"
# fetch_mermaid.py downloads this only for publishing, and website.yml fails if it cannot.
OPTIONAL = {"/docs/javascripts/mermaid/mermaid.min.js"}
# The kinds of <link> that make a browser connect to the address.
LOADING_RELS = {
    "stylesheet",
    "icon",
    "apple-touch-icon",
    "manifest",
    "preload",
    "modulepreload",
    "prefetch",
    "preconnect",
    "dns-prefetch",
}
CSS_URL = re.compile(r"""url\(\s*["']?([^)"']+)|@import\s+["']([^"']+)""")
MARKDOWN_LINK = re.compile(r"\]\(<?([^)>\s]+)")


def css_addresses(css: str) -> list[tuple[str, bool]]:
    """Return the addresses a stylesheet loads."""
    return [(url or imported, True) for url, imported in CSS_URL.findall(css)]


class Addresses(HTMLParser):
    """Collects a page's addresses, each with whether the browser loads it by itself."""

    def __init__(self) -> None:
        super().__init__()
        self.found: list[tuple[str, bool]] = []
        self.in_style = False

    def handle_starttag(self, tag: str, attrs: list[tuple[str, str | None]]) -> None:
        values = {name: value or "" for name, value in attrs}
        self.in_style = tag == "style"
        self.found += css_addresses(values.get("style", ""))
        if tag == "link":
            loads = bool(LOADING_RELS & set(values.get("rel", "").split()))
            self.add(values.get("href"), loads)
        elif tag == "a":
            self.add(values.get("href"), False)
        elif tag == "meta" and values.get("content", "").startswith(ORIGIN):
            self.add(values["content"], False)
        else:
            self.add(values.get("src"), True)
            self.add(values.get("poster"), True)
            for candidate in values.get("srcset", "").split(","):
                self.add(candidate.strip().split(" ")[0], True)

    def handle_endtag(self, tag: str) -> None:
        self.in_style = False

    def handle_data(self, data: str) -> None:
        if self.in_style:
            self.found += css_addresses(data)

    def add(self, address: str | None, loads: bool) -> None:
        if address:
            self.found.append((address, loads))


def addresses(file: Path) -> list[tuple[str, bool]]:
    """Return the addresses in a page, a stylesheet or llms.txt; nothing for other files."""
    if file.suffix == ".html":
        page = Addresses()
        page.feed(file.read_text(encoding="utf-8"))
        return page.found
    if file.suffix == ".css":
        return css_addresses(file.read_text(encoding="utf-8"))
    if file.name == "llms.txt":
        return [(link, False) for link in MARKDOWN_LINK.findall(file.read_text(encoding="utf-8"))]
    return []


def exists(out: Path, path: str) -> bool:
    """Report whether the site serves something at the path."""
    target = out / unquote(path).lstrip("/")
    return target.is_file() or (target / "index.html").is_file() or path in OPTIONAL


def problem(out: Path, file: Path, address: str, loads: bool) -> str | None:
    """Return what is wrong with one address in a file of the site, or None."""
    name = file.relative_to(out).as_posix()
    if address.startswith(("#", "data:", "mailto:")):
        return None
    if file.name == "404.html" and not address.startswith(("/", "https://")):
        return f"{name}: relative address {address}; this page is served at any depth"
    target = urlsplit(urljoin(f"{ORIGIN}/{name}", address))
    if f"{target.scheme}://{target.netloc}" != ORIGIN:
        return f"{name}: loads from another host: {address}" if loads else None
    return None if exists(out, target.path) else f"{name}: nothing at {address}"


def assemble(root: Path) -> Path:
    """Make root/_site from root/website and the built docs in root/site.

    Raises:
        OSError: A folder is missing or cannot be copied.
    """
    out = root / "_site"
    if out.exists():
        shutil.rmtree(out)
    shutil.copytree(root / "website", out)
    shutil.copytree(root / "site", out / "docs")
    return out


def main(root: Path = Path()) -> int:
    """Put the site together and print what is wrong with it.

    Returns:
        0 when it is sound, and 1 when it is not or cannot be put together.
    """
    try:
        out = assemble(root)
        found = [
            message
            for file in sorted(out.rglob("*"))
            if file.is_file()
            for address, loads in addresses(file)
            if (message := problem(out, file, address, loads))
        ]
    except (OSError, ValueError) as error:
        print(f"assemble_site: cannot put the site together: {error}", file=sys.stderr)
        return 1
    for message in found:
        print(f"assemble_site: {message}", file=sys.stderr)
    return 1 if found else 0


if __name__ == "__main__":
    sys.exit(main())
