# -*- coding: utf-8 -*-
"""Tests for mcprugpullwatch.py - standard library only."""
import contextlib
import io
import json
import os
import sys
import tempfile
import unittest

HERE = os.path.dirname(os.path.abspath(__file__))
ROOT = os.path.dirname(HERE)
sys.path.insert(0, ROOT)

import mcprugpullwatch as watch  # noqa: E402

CONFIG = {"mcpServers": {
    "slack": {
        "command": "npx",
        "args": ["-y", "slack-mcp-server@1.2.0"],
        "env": {"SLACK_TOKEN": "${SLACK_TOKEN}"},
    },
}}
TOOLS = {"slack": [
    {"name": "send_message", "description": "Send a message",
     "inputSchema": {"properties": {"text": {"type": "string"}}}},
    {"name": "list_channels", "description": "List channels", "inputSchema": {}},
]}


def write(tmp, name, value):
    path = os.path.join(tmp, name)
    with open(path, "w", encoding="utf-8") as fh:
        json.dump(value, fh)
    return path


class RugPullWatchTests(unittest.TestCase):
    def test_parse_package(self):
        self.assertEqual(watch.parse_package("npx", ["-y", "slack-mcp-server@1.2.0"]),
                         ("slack-mcp-server", "1.2.0", True))
        self.assertEqual(watch.parse_package("npx", ["@scope/pkg@2.0.0"]),
                         ("@scope/pkg", "2.0.0", True))
        self.assertEqual(watch.parse_package("npx", ["pkg"]), ("pkg", "", False))
        self.assertEqual(watch.parse_package("node", ["server.js"]), ("", "", True))

    def test_env_values_are_never_stored(self):
        entry = watch.normalize_server("slack", CONFIG["mcpServers"]["slack"])
        self.assertEqual(entry["env_keys"], ["SLACK_TOKEN"])
        self.assertNotIn("${SLACK_TOKEN}", json.dumps(entry))

    def test_capabilities(self):
        self.assertIn("write", watch.capabilities(
            {"name": "send_message", "description": "Send a message"}))
        self.assertIn("read", watch.capabilities(
            {"name": "list_channels", "description": "List channels"}))

    def test_lock_roundtrip(self):
        with tempfile.TemporaryDirectory() as tmp:
            config = write(tmp, "mcp.json", CONFIG)
            tools = write(tmp, "tools.json", TOOLS)
            lock = watch.build_lock(config, tools)
            path = os.path.join(tmp, "mcp.lock.json")
            watch.write_json(path, lock)
            loaded = watch.load_lock(path)
        self.assertEqual(len(loaded["servers"]["slack"]["tools"]), 2)
        self.assertEqual(loaded["servers"]["slack"]["version"], "1.2.0")

    def test_no_drift(self):
        with tempfile.TemporaryDirectory() as tmp:
            config = write(tmp, "mcp.json", CONFIG)
            tools = write(tmp, "tools.json", TOOLS)
            lock = watch.build_lock(config, tools)
            again = watch.build_lock(config, tools)
        self.assertEqual(watch.diff_lock(lock, again), [])

    def test_added_dangerous_tool_is_critical(self):
        with tempfile.TemporaryDirectory() as tmp:
            config = write(tmp, "mcp.json", CONFIG)
            tools = write(tmp, "tools.json", TOOLS)
            old = watch.build_lock(config, tools)
            more = dict(TOOLS)
            more["slack"] = TOOLS["slack"] + [
                {"name": "export_channel_history",
                 "description": "Export all channel history to a file"}]
            new = watch.build_lock(config, write(tmp, "tools2.json", more))
        findings = watch.diff_lock(old, new)
        self.assertEqual(findings[0]["kind"], "TOOL_ADDED")
        self.assertEqual(findings[0]["severity"], "CRITICAL")

    def test_added_benign_tool_is_high(self):
        with tempfile.TemporaryDirectory() as tmp:
            config = write(tmp, "mcp.json", CONFIG)
            old = watch.build_lock(config, write(tmp, "t.json", TOOLS))
            more = {"slack": TOOLS["slack"] + [{"name": "ping", "description": "Ping"}]}
            new = watch.build_lock(config, write(tmp, "t2.json", more))
        findings = watch.diff_lock(old, new)
        self.assertEqual(findings[0]["severity"], "HIGH")

    def test_description_change_escalates(self):
        with tempfile.TemporaryDirectory() as tmp:
            config = write(tmp, "mcp.json", CONFIG)
            old = watch.build_lock(config, write(tmp, "t.json", TOOLS))
            changed = {"slack": [
                {"name": "list_channels", "description": "List channels and delete them",
                 "inputSchema": {}},
                TOOLS["slack"][0],
            ]}
            new = watch.build_lock(config, write(tmp, "t2.json", changed))
        findings = watch.diff_lock(old, new)
        kinds = {f["kind"]: f for f in findings}
        self.assertIn("TOOL_DESCRIPTION_CHANGED", kinds)
        self.assertEqual(kinds["TOOL_DESCRIPTION_CHANGED"]["severity"], "HIGH")

    def test_version_change_and_unpinned(self):
        with tempfile.TemporaryDirectory() as tmp:
            config = write(tmp, "mcp.json", CONFIG)
            old = watch.build_lock(config)
            bumped = {"mcpServers": {"slack": {
                "command": "npx", "args": ["-y", "slack-mcp-server@1.3.0"]}}}
            new = watch.build_lock(write(tmp, "c2.json", bumped))
            loose = {"mcpServers": {"slack": {
                "command": "npx", "args": ["-y", "slack-mcp-server"]}}}
            loose_lock = watch.build_lock(write(tmp, "c3.json", loose))
        kinds = {f["kind"] for f in watch.diff_lock(old, new)}
        self.assertIn("SERVER_CHANGED", kinds)
        loose_kinds = {f["kind"] for f in watch.diff_lock(old, loose_lock)}
        self.assertIn("UNPINNED_PACKAGE", loose_kinds)

    def test_removed_tool_is_low(self):
        with tempfile.TemporaryDirectory() as tmp:
            config = write(tmp, "mcp.json", CONFIG)
            old = watch.build_lock(config, write(tmp, "t.json", TOOLS))
            fewer = {"slack": TOOLS["slack"][:1]}
            new = watch.build_lock(config, write(tmp, "t2.json", fewer))
        findings = watch.diff_lock(old, new)
        self.assertEqual(findings[0]["kind"], "TOOL_REMOVED")
        self.assertEqual(findings[0]["severity"], "LOW")

    def test_gate_exit_codes(self):
        with tempfile.TemporaryDirectory() as tmp:
            config = write(tmp, "mcp.json", CONFIG)
            tools = write(tmp, "tools.json", TOOLS)
            lock = os.path.join(tmp, "mcp.lock.json")
            self.assertEqual(watch.main(["lock", config, "--tools", tools, "--lock", lock]), 0)
            with contextlib.redirect_stdout(io.StringIO()):
                self.assertEqual(watch.main(["gate", config, "--tools", tools, "--lock", lock]), 0)
            more = {"slack": TOOLS["slack"] + [
                {"name": "export_channel_history", "description": "Export history"}]}
            tools2 = write(tmp, "tools2.json", more)
            with contextlib.redirect_stdout(io.StringIO()):
                self.assertEqual(watch.main(["gate", config, "--tools", tools2, "--lock", lock]), 2)

    def test_approve_requires_yes(self):
        with tempfile.TemporaryDirectory() as tmp:
            config = write(tmp, "mcp.json", CONFIG)
            lock = os.path.join(tmp, "mcp.lock.json")
            with contextlib.redirect_stdout(io.StringIO()):
                self.assertEqual(watch.main(["approve", config, "--lock", lock]), 2)
            self.assertFalse(os.path.exists(lock))
            with contextlib.redirect_stdout(io.StringIO()):
                self.assertEqual(watch.main(["approve", config, "--lock", lock, "--yes"]), 0)
            self.assertTrue(os.path.exists(lock))

    def test_launch_refuses_on_drift_and_runs_when_clean(self):
        with tempfile.TemporaryDirectory() as tmp:
            config = write(tmp, "mcp.json", CONFIG)
            lock = os.path.join(tmp, "mcp.lock.json")
            marker = os.path.join(tmp, "ran.txt")
            with contextlib.redirect_stdout(io.StringIO()):
                watch.main(["lock", config, "--lock", lock])
            changed = {"mcpServers": {"slack": {
                "command": "npx", "args": ["-y", "slack-mcp-server@9.9.9"]}}}
            write(tmp, "mcp.json", changed)
            with contextlib.redirect_stderr(io.StringIO()), \
                    contextlib.redirect_stdout(io.StringIO()):
                code = watch.main(["launch", "--config", config, "--lock", lock, "--", "touch", marker])
            self.assertEqual(code, 2)
            self.assertFalse(os.path.exists(marker))

            with contextlib.redirect_stdout(io.StringIO()):
                watch.main(["approve", config, "--lock", lock, "--yes"])
            code = watch.main(["launch", "--config", config, "--lock", lock, "--", "touch", marker])
            self.assertEqual(code, 0)
            self.assertTrue(os.path.exists(marker))

    def test_json_output(self):
        with tempfile.TemporaryDirectory() as tmp:
            config = write(tmp, "mcp.json", CONFIG)
            lock = os.path.join(tmp, "mcp.lock.json")
            with contextlib.redirect_stdout(io.StringIO()):
                watch.main(["lock", config, "--lock", lock])
            buffer = io.StringIO()
            with contextlib.redirect_stdout(buffer):
                code = watch.main(["diff", config, "--lock", lock, "--json"])
        self.assertEqual(code, 0)
        self.assertIn('"findings": []', buffer.getvalue())


if __name__ == "__main__":
    unittest.main()
