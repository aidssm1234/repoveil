#!/usr/bin/env python3
"""Automated verification suite for upgraded Repoveil v1.0 (CLI, Redaction/Restore, .gitignore, --install-mcp, MCP stdio)."""

import json
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

REPOVEIL_PY = Path(__file__).resolve().parent / "repoveil.py"
sys.path.insert(0, str(REPOVEIL_PY.parent))
import repoveil  # noqa: E402


class TestRepoveilUpgraded(unittest.TestCase):
    def setUp(self) -> None:
        self.tmp = tempfile.TemporaryDirectory()
        self.root = Path(self.tmp.name)
        (self.root / ".gitignore").write_text("secrets_dump/\n*.log\n", encoding="utf-8")
        (self.root / "secrets_dump").mkdir()
        (self.root / "secrets_dump" / "ignored.py").write_text("x = 1\n", encoding="utf-8")
        (self.root / "debug.log").write_text("ignored log\n", encoding="utf-8")
        (self.root / "package-lock.json").write_text('{"lock": true}\n', encoding="utf-8")

        (self.root / "app").mkdir()
        (self.root / "app" / "config.py").write_text(
            'DB = "postgresql://admin:Secret99!@10.24.8.15:5432/prod"\n'
            'KEY = "sk-proj-9a8b7c6d5e4f3a2b1c0d9e8f7a6b5c4d"\n'
            'SIGNING_SECRET = "z9x8c7v6b5n4m3k2j1h0g9f8d7s6a5p4"\n'
            'OPAQUE_ID = "aB3dE5fG7hI9jK1lM3nO5pQ7rS9tU1vW"\n'
            'PEM = """-----BEGIN RSA PRIVATE KEY-----\n'
            'MIIEowIBAAKCAQEA7V5k9x2m8p1q4r6s8t0u2v4w6x8y0z2a4b6c8d0e2f4g6h8\n'
            '-----END RSA PRIVATE KEY-----"""\n'
            'EMAIL = "ops@acmepay-internal.io"\n'
            'NAME = "AcmePay"\n',
            encoding="utf-8",
        )
        (self.root / "app" / "main.py").write_text(
            'from app.config import DB, KEY, EMAIL\n'
            'def run():\n'
            '    return (DB, KEY, EMAIL, "AcmePay")\n',
            encoding="utf-8",
        )

    def tearDown(self) -> None:
        self.tmp.cleanup()

    def test_pem_env_and_entropy_roundtrip(self) -> None:
        engine = repoveil.VeilEngine(custom_terms=["AcmePay"])
        raw = (self.root / "app" / "config.py").read_text(encoding="utf-8")
        veiled = engine.redact(raw)

        self.assertIn("__PRIVATE_KEY_1__", veiled)
        self.assertIn("__DB_URI_1__", veiled)
        self.assertIn("__API_KEY_1__", veiled)
        self.assertIn("__SECRET_VAL_1__", veiled)
        self.assertIn("__HIGH_ENTROPY_1__", veiled)
        self.assertNotIn("MIIEowIBAAKCAQEA", veiled)
        self.assertNotIn("z9x8c7v6b5n4", veiled)
        self.assertNotIn("aB3dE5fG7hI9", veiled)

        restored, count = engine.restore(veiled)
        self.assertEqual(restored, raw)
        self.assertGreaterEqual(count, 6)

    def test_gitignore_and_lockfile_filtering(self) -> None:
        files = repoveil.scan_repo(self.root)
        paths = [f["path"] for f in files]
        self.assertIn("app/config.py", paths)
        self.assertIn("app/main.py", paths)
        self.assertNotIn("secrets_dump/ignored.py", paths)
        self.assertNotIn("debug.log", paths)
        self.assertNotIn("package-lock.json", paths)

    def test_install_mcp_merges_without_clobbering(self) -> None:
        fake_home = self.root / "fake_home"
        cursor_cfg = fake_home / ".cursor" / "mcp.json"
        cursor_cfg.parent.mkdir(parents=True)
        cursor_cfg.write_text(json.dumps({"mcpServers": {"other": {"command": "echo"}}}), encoding="utf-8")

        res = repoveil.install_mcp_config("all", self.root, home_dir=fake_home, dry_run=False)
        self.assertEqual(len(res), 2)

        claude_data = json.loads((self.root / ".mcp.json").read_text(encoding="utf-8"))
        self.assertIn("repoveil", claude_data["mcpServers"])

        cursor_data = json.loads(cursor_cfg.read_text(encoding="utf-8"))
        self.assertIn("other", cursor_data["mcpServers"])
        self.assertIn("repoveil", cursor_data["mcpServers"])

    def test_mcp_stdio_server(self) -> None:
        requests = [
            {"jsonrpc": "2.0", "id": 1, "method": "initialize", "params": {}},
            {"jsonrpc": "2.0", "id": 2, "method": "tools/list", "params": {}},
            {"jsonrpc": "2.0", "id": 3, "method": "tools/call", "params": {"name": "read_redacted_files", "arguments": {"paths": ["app/config.py"]}}},
            {"jsonrpc": "2.0", "id": 4, "method": "tools/call", "params": {"name": "restore_text", "arguments": {"text": "Key=__SECRET_VAL_1__"}}},
        ]
        stdin_payload = "\n".join(json.dumps(r) for r in requests) + "\n"
        proc = subprocess.run(
            [sys.executable, str(REPOVEIL_PY), str(self.root), "--mcp", "--custom", "AcmePay"],
            input=stdin_payload, capture_output=True, text=True, check=True, timeout=10
        )
        lines = [json.loads(line) for line in proc.stdout.strip().splitlines()]
        self.assertEqual(len(lines), 4)
        self.assertIn("__PRIVATE_KEY_1__", lines[2]["result"]["content"][0]["text"])
        self.assertIn("z9x8c7v6b5n4m3k2j1h0g9f8d7s6a5p4", lines[3]["result"]["content"][0]["text"])


if __name__ == "__main__":
    unittest.main(verbosity=2)
