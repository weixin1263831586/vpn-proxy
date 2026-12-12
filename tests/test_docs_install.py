"""Default installation docs must point to the trusted shared runtime."""
from pathlib import Path
import unittest

ROOT = Path(__file__).resolve().parents[1]


class DocumentedDownloadPatterns(unittest.TestCase):
    def test_docs_prefer_local_signed_runtime_and_never_execute_http_download(self):
        for doc in (ROOT / "README.md", ROOT / "docs/operations.md"):
            with self.subTest(doc=doc.name):
                content = doc.read_text(encoding="utf-8")
                self.assertIn("client/mihomo-client.py service-install", content)
                self.assertIn("--public-key trusted-public.pem", content)
                self.assertNotIn("source <(", content)
                self.assertNotIn("| bash", content)
                self.assertNotIn("[scriptblock]::Create(($proxyScript", content)
                self.assertNotIn('source "$tmp"', content)
