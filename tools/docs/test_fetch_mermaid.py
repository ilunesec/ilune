"""Tests for fetch_mermaid.py. They never use the network."""

import contextlib
import hashlib
import io
import tempfile
import unittest
import urllib.error
from pathlib import Path
from unittest import mock

import fetch_mermaid

SCRIPT = b"window.mermaid = {}"


class FetchMermaidTest(unittest.TestCase):
    def setUp(self) -> None:
        folder = tempfile.TemporaryDirectory()
        self.addCleanup(folder.cleanup)
        self.target = Path(folder.name) / "javascripts" / "mermaid.min.js"
        digest = hashlib.sha256(SCRIPT).hexdigest()
        self.patch("SHA256", digest)
        self.download = self.patch("download", mock.Mock(return_value=SCRIPT))

    def patch(self, name: str, value: object) -> mock.Mock:
        patcher = mock.patch.object(fetch_mermaid, name, value)
        self.addCleanup(patcher.stop)
        return patcher.start()

    def run_main(self) -> tuple[int, str]:
        errors = io.StringIO()
        with contextlib.redirect_stderr(errors):
            code = fetch_mermaid.main(self.target)
        return code, errors.getvalue()

    def test_writes_the_file_that_has_the_hash(self) -> None:
        self.assertEqual(self.run_main(), (0, ""))
        self.assertEqual(self.target.read_bytes(), SCRIPT)

    def test_does_not_download_a_file_that_is_already_there(self) -> None:
        self.run_main()
        self.download.reset_mock()
        self.assertEqual(self.run_main(), (0, ""))
        self.download.assert_not_called()

    def test_leaves_no_file_when_the_hash_is_wrong(self) -> None:
        self.download.return_value = b"tampered"
        code, errors = self.run_main()
        self.assertEqual(code, 1)
        self.assertIn("SHA-256", errors)
        self.assertEqual(list(self.target.parent.glob("*")), [])

    def test_removes_another_version_even_if_the_download_fails(self) -> None:
        self.target.parent.mkdir(parents=True)
        self.target.write_bytes(b"an older version")
        self.download.side_effect = urllib.error.URLError("no route to host")
        code, errors = self.run_main()
        self.assertEqual(code, 1)
        self.assertIn("no route to host", errors)
        self.assertFalse(self.target.exists())


if __name__ == "__main__":
    unittest.main()
