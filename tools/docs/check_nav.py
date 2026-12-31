"""Checks that the site's navigation, its pages and its llms.txt match.

Zensical's strict build fails on a broken link, but it keeps a navigation entry whose page does
not exist, and it builds a page that no navigation entry lists, which readers then cannot find.
This check fails on both. A page that is left out on purpose is named in
`[project.extra] unlisted_pages`. Zensical makes llms.txt from a list of its own, which would
otherwise miss a new page, so this check also holds it to the navigation. Run it from the
repository root:

    uv run --locked --project tools/docs python -I tools/docs/check_nav.py zensical.toml
"""

import sys
import tomllib
from pathlib import Path


def nav_pages(entries: list) -> list[str]:
    """Return every page path that a navigation list names, in order, nested sections included.

    Args:
        entries: The `nav` list: page paths, or one-key tables of a title and a path or a list.

    Returns:
        The page paths, relative to the docs folder. Links to other sites are left out.

    Raises:
        ValueError: An entry is neither a page path nor a list of entries.
    """
    pages = []
    for entry in entries:
        targets = entry.values() if isinstance(entry, dict) else [entry]
        for target in targets:
            if isinstance(target, list):
                pages.extend(nav_pages(target))
            elif not isinstance(target, str):
                raise ValueError(f"nav entry {target!r} is neither a page path nor a list")
            elif "://" not in target:
                pages.append(target)
    return pages


def llms_problems(project: dict, config_path: Path) -> list[str]:
    """Return one message for each llms.txt section that differs from the navigation.

    Args:
        project: The [project] table.
        config_path: The file it was read from, to name in the messages.

    Returns:
        The problems found; empty when llms.txt is off or each section lists the pages of the
        navigation section with the same title, in the same order.

    Raises:
        ValueError: The navigation has an entry that is neither a page path nor a list.
    """
    sections = project.get("plugins", {}).get("llmstxt", {}).get("sections")
    if sections is None:
        return []
    expected = {}
    for entry in project.get("nav", []):
        titled = entry.items() if isinstance(entry, dict) else [(entry, entry)]
        for title, target in titled:
            if pages := nav_pages([target]):
                expected[title] = pages
    return [
        f"{title}: llmstxt sections in {config_path} differ from the nav; list the same pages"
        for title in sorted(expected.keys() | sections.keys())
        if expected.get(title) != sections.get(title)
    ]


def problems(config_path: Path) -> list[str]:
    """Return one message for each way the navigation, the pages and llms.txt differ.

    Args:
        config_path: The zensical.toml to check. Its docs_dir is read relative to its folder.

    Returns:
        The problems found, sorted by page path; empty when the navigation and pages match.

    Raises:
        OSError: The configuration cannot be read.
        ValueError: The configuration is not TOML, has no [project] table, or has a nav entry
            that is neither a page path nor a list.
    """
    project = tomllib.loads(config_path.read_text(encoding="utf-8")).get("project")
    if not isinstance(project, dict):
        raise ValueError(f"{config_path} has no [project] table")
    docs_dir = config_path.parent / project.get("docs_dir", "docs")
    listed = nav_pages(project.get("nav", []))
    unlisted_on_purpose = project.get("extra", {}).get("unlisted_pages", [])
    found = {page.relative_to(docs_dir).as_posix() for page in docs_dir.rglob("*.md")}
    missing = [
        f"{page}: listed in the nav of {config_path}, but no such page exists"
        for page in sorted(set(listed) - found)
    ]
    unlisted = [
        f"{page}: not listed in the nav of {config_path}; add it there"
        for page in sorted(found - set(listed) - set(unlisted_on_purpose))
    ]
    stale = [
        f"{page}: in unlisted_pages of {config_path}, but it is in the nav or does not exist"
        for page in sorted(set(unlisted_on_purpose))
        if page in listed or page not in found
    ]
    return missing + unlisted + stale + llms_problems(project, config_path)


def main(arguments: list[str]) -> int:
    """Print the problems in the configuration named by the one argument.

    Returns:
        0 when the navigation and pages match, 1 when they do not, and 2 when the arguments
        or the configuration cannot be used.
    """
    if len(arguments) != 1:
        print("usage: check_nav.py <zensical.toml>", file=sys.stderr)
        return 2
    try:
        found = problems(Path(arguments[0]))
    except (OSError, ValueError) as error:
        print(f"check_nav: cannot read the configuration: {error}", file=sys.stderr)
        return 2
    for message in found:
        print(f"check_nav: {message}", file=sys.stderr)
    return 1 if found else 0


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
