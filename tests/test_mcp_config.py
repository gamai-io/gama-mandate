"""A generated MCP config must launch the gate, in the shape that client actually reads.

A config that looks plausible but points the agent at the ungated server is worse than no config: the
agent silently talks past the gate. Each client's document is therefore checked by key and by argv.
"""
from __future__ import annotations

import unittest

from mandate import mcp_config


class Shapes(unittest.TestCase):
    def test_claude_runs_the_command(self):
        doc = mcp_config.config("claude", ["mandate-mcp"])
        self.assertEqual(doc["mcpServers"]["mandate"], {"command": "mandate-mcp", "args": []})

    def test_vscode_marks_stdio(self):
        doc = mcp_config.config("vscode", ["mandate", "mcp", "gateway", "--cmd", "x"])
        entry = doc["servers"]["mandate"]
        self.assertEqual(entry["type"], "stdio")
        self.assertEqual(entry["command"], "mandate")
        self.assertEqual(entry["args"][:3], ["mcp", "gateway", "--cmd"])

    def test_opencode_takes_the_whole_argv(self):
        argv = ["mandate", "mcp", "gateway", "--cmd", "x"]
        doc = mcp_config.config("opencode", argv)
        self.assertEqual(doc["mcp"]["mandate"], {"type": "local", "command": argv, "enabled": True})

    def test_a_hosted_client_gets_a_url(self):
        doc = mcp_config.config("hosted", ["mandate"], url="http://127.0.0.1:8790/mcp")
        self.assertEqual(doc["mcpServers"]["mandate"], {"url": "http://127.0.0.1:8790/mcp"})

    def test_a_hosted_client_without_url_is_refused(self):
        with self.assertRaises(ValueError):
            mcp_config.config("hosted", ["mandate"])

    def test_an_unknown_client_is_refused(self):
        with self.assertRaises(ValueError):
            mcp_config.config("cursor", ["mandate"])


class Argv(unittest.TestCase):
    def test_server_mode_is_our_server(self):
        self.assertEqual(mcp_config.server_argv("server", ""), ["mandate-mcp"])

    def test_gateway_mode_carries_the_budget_and_lists(self):
        argv = mcp_config.server_argv("gateway", "npx -y thing", "led.jsonl",
                                      allow=["read", "write"], deny=["rm"], max_calls=5,
                                      window_s=30)
        self.assertEqual(argv[:3], ["mandate", "mcp", "gateway"])
        self.assertIn("--max-calls", argv)
        self.assertEqual(argv[argv.index("--max-calls") + 1], "5")
        self.assertEqual(argv[argv.index("--window-s") + 1], "30")
        self.assertEqual(argv.count("--allow"), 2)
        self.assertEqual(argv[argv.index("--deny") + 1], "rm")

    def test_a_gateway_without_a_server_is_refused(self):
        with self.assertRaises(ValueError):
            mcp_config.server_argv("gateway", "  ")

    def test_the_shell_line_quotes_spaces(self):
        line = mcp_config.shell_line(["mandate", "mcp", "gateway", "--cmd", "npx -y thing"])
        self.assertIn("'npx -y thing'", line)


if __name__ == "__main__":
    unittest.main()
