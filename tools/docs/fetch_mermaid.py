"""Downloads Mermaid, which draws the diagrams on the documentation site.

The site serves it itself, so that a reader's browser contacts no other host. The file is large, so
it is not in the repository: website.yml runs this before it publishes the site. Run it from the
repository root to see the diagrams in a local build:

    uv run --locked --project tools/docs python -I tools/docs/fetch_mermaid.py

To move to another version, change VERSION and SHA256 together, and check docs/javascripts/mermaid
/LICENSE.txt against the new package. Take the hash from dist/mermaid.min.js of the npm package,
after you check the package against the registry's integrity value. Stay on the major version that
Zensical's theme loads.
"""

import hashlib
import sys
import urllib.request
from pathlib import Path

VERSION = "12.4.1"
SHA256 = "9b5293fd4b93ee841010d1089147c585d2a29a7f9605070d2a0d8d3c32f90820"
URL = f"https://unpkg.com/mermaid@{VERSION}/dist/mermaid.min.js"
TARGET = Path("docs/javascripts/mermaid/mermaid.min.js")


def download() -> bytes:
    """Return the file at URL.

    Raises:
        OSError: It cannot be downloaded.
    """
    with urllib.request.urlopen(URL, timeout=60) as response:
        return response.read()


def fetch(target: Path) -> None:
    """Make target the pinned file, downloading it unless it is there already.

    Args:
        target: Where the file goes. A file there with other content is removed first, so that a
            failure never leaves it to be published.

    Raises:
        OSError: The file cannot be downloaded or written.
        ValueError: The download does not have the pinned hash.
    """
    if target.exists():
        if hashlib.sha256(target.read_bytes()).hexdigest() == SHA256:
            return
        target.unlink()
    content = download()
    found = hashlib.sha256(content).hexdigest()
    if found != SHA256:
        raise ValueError(f"{URL} has SHA-256 {found}, not the pinned {SHA256}")
    target.parent.mkdir(parents=True, exist_ok=True)
    target.write_bytes(content)


def main(target: Path = TARGET) -> int:
    """Fetch the file and print why if that fails.

    Returns:
        0 when the pinned file is in place, and 1 when it is not.
    """
    try:
        fetch(target)
    except (OSError, ValueError) as error:
        print(f"fetch_mermaid: cannot get Mermaid {VERSION}: {error}", file=sys.stderr)
        return 1
    return 0


if __name__ == "__main__":
    sys.exit(main())
