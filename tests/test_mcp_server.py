from __future__ import annotations

import io
import json
import sys
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
import lab as lab_module
import mcp_server


def _config(**overrides) -> lab_module.LabConfig:
    from dataclasses import asdict
    values = asdict(lab_module.LabConfig())
    values.update(overrides)
    return lab_module.LabConfig(**values)


class BuildToolsSecurityBoundaryTests(unittest.TestCase):
    """The whole point of this server is what it refuses to expose -- these
    tests pin that boundary down so a future change can't quietly widen it."""

    DESTRUCTIVE_NAMES = {
        "lab_create", "lab_start", "lab_stop", "lab_destroy", "lab_restore",
        "lab_snapshot", "lab_transfer_in", "lab_cape_submit", "lab_attach_iso",
    }

    def test_read_only_mode_exposes_no_action_tools(self):
        tools = mcp_server.build_tools(_config(), allow_actions=False)
        self.assertNotIn("lab_panic", tools)
        self.assertNotIn("lab_quarantine_file", tools)
        self.assertEqual(self.DESTRUCTIVE_NAMES & set(tools), set())

    def test_allow_actions_adds_only_panic_and_quarantine(self):
        before = set(mcp_server.build_tools(_config(), allow_actions=False))
        after = set(mcp_server.build_tools(_config(), allow_actions=True))
        self.assertEqual(after - before, {"lab_panic", "lab_quarantine_file"})

    def test_no_mode_ever_exposes_destructive_tools(self):
        tools = mcp_server.build_tools(_config(), allow_actions=True)
        self.assertEqual(self.DESTRUCTIVE_NAMES & set(tools), set())

    def test_every_tool_has_a_schema_and_description(self):
        tools = mcp_server.build_tools(_config(), allow_actions=True)
        for tool in tools.values():
            self.assertTrue(tool.description)
            self.assertEqual(tool.schema.get("type"), "object")


class ToolHandlerTests(unittest.TestCase):
    def test_lab_verify_isolation_reads_empty_runs_dir(self):
        with tempfile.TemporaryDirectory() as tmp:
            original_root = lab_module.ROOT
            lab_module.ROOT = Path(tmp)
            try:
                tools = mcp_server.build_tools(_config(), allow_actions=False)
                result = tools["lab_verify_isolation"].handler({})
            finally:
                lab_module.ROOT = original_root
        self.assertNotIn("isError", result)
        payload = json.loads(result["content"][0]["text"])
        self.assertEqual(payload, [])

    def test_lab_network_profiles_lists_known_profiles(self):
        tools = mcp_server.build_tools(_config(), allow_actions=False)
        result = tools["lab_network_profiles"].handler({})
        payload = json.loads(result["content"][0]["text"])
        self.assertIn("isolated-intnet", payload)
        self.assertIn("monitored-nat", payload)

    def test_lab_triage_file_requires_file_path(self):
        tools = mcp_server.build_tools(_config(), allow_actions=False)
        result = tools["lab_triage_file"].handler({})
        self.assertTrue(result.get("isError"))

    def test_lab_triage_file_reports_missing_file_as_tool_error_not_exception(self):
        tools = mcp_server.build_tools(_config(), allow_actions=False)
        result = tools["lab_triage_file"].handler({"file_path": "/no/such/file/anywhere"})
        self.assertTrue(result.get("isError"))

    def test_lab_triage_file_triages_a_real_file(self):
        with tempfile.TemporaryDirectory() as tmp:
            sample = Path(tmp) / "sample.txt"
            sample.write_bytes(b"hello world")
            # allowlist root: triage only accepts files under file_root
            tools = mcp_server.build_tools(_config(), allow_actions=False, file_root=Path(tmp))
            result = tools["lab_triage_file"].handler({"file_path": str(sample)})
        self.assertNotIn("isError", result)
        payload = json.loads(result["content"][0]["text"])
        self.assertEqual(payload["size_bytes"], 11)
        self.assertNotIn("virustotal", payload)  # vt_lookup not requested

    def test_lab_quarantine_file_only_available_with_allow_actions(self):
        tools = mcp_server.build_tools(_config(), allow_actions=False)
        self.assertNotIn("lab_quarantine_file", tools)

    def test_lab_quarantine_file_requires_file_path(self):
        tools = mcp_server.build_tools(_config(), allow_actions=True)
        result = tools["lab_quarantine_file"].handler({})
        self.assertTrue(result.get("isError"))


class DispatchProtocolTests(unittest.TestCase):
    def setUp(self):
        self.tools = mcp_server.build_tools(_config(), allow_actions=False)

    def test_initialize_returns_server_info(self):
        response = mcp_server._dispatch(self.tools, {"jsonrpc": "2.0", "id": 1, "method": "initialize"})
        self.assertEqual(response["id"], 1)
        self.assertEqual(response["result"]["serverInfo"]["name"], "sandbox-lab")
        self.assertIn("tools", response["result"]["capabilities"])

    def test_tools_list_includes_descriptions_and_schemas(self):
        response = mcp_server._dispatch(self.tools, {"jsonrpc": "2.0", "id": 2, "method": "tools/list"})
        names = {t["name"] for t in response["result"]["tools"]}
        self.assertIn("lab_network_profiles", names)
        for entry in response["result"]["tools"]:
            self.assertIn("inputSchema", entry)

    def test_tools_call_dispatches_to_handler(self):
        response = mcp_server._dispatch(self.tools, {
            "jsonrpc": "2.0", "id": 3, "method": "tools/call",
            "params": {"name": "lab_network_profiles", "arguments": {}},
        })
        self.assertEqual(response["id"], 3)
        self.assertNotIn("isError", response["result"])

    def test_tools_call_unknown_tool_returns_jsonrpc_error(self):
        response = mcp_server._dispatch(self.tools, {
            "jsonrpc": "2.0", "id": 4, "method": "tools/call",
            "params": {"name": "lab_nonexistent", "arguments": {}},
        })
        self.assertIn("error", response)
        self.assertEqual(response["error"]["code"], -32602)

    def test_unknown_method_returns_method_not_found(self):
        response = mcp_server._dispatch(self.tools, {"jsonrpc": "2.0", "id": 5, "method": "bogus/method"})
        self.assertEqual(response["error"]["code"], -32601)

    def test_notification_without_id_gets_no_response(self):
        response = mcp_server._dispatch(self.tools, {"jsonrpc": "2.0", "method": "notifications/initialized"})
        self.assertIsNone(response)

    def test_unknown_notification_without_id_is_silently_ignored(self):
        response = mcp_server._dispatch(self.tools, {"jsonrpc": "2.0", "method": "whatever/unknown"})
        self.assertIsNone(response)

    def test_handler_exception_becomes_tool_error_not_a_crash(self):
        def boom(_args):
            raise RuntimeError("kaboom")
        self.tools["boom_tool"] = mcp_server.Tool("boom_tool", "test", {"type": "object", "properties": {}}, boom)
        response = mcp_server._dispatch(self.tools, {
            "jsonrpc": "2.0", "id": 6, "method": "tools/call",
            "params": {"name": "boom_tool", "arguments": {}},
        })
        self.assertTrue(response["result"]["isError"])
        self.assertIn("kaboom", response["result"]["content"][0]["text"])

    def test_stray_print_from_a_handler_is_captured_not_leaked(self):
        def noisy(_args):
            print("I should not be on real stdout")
            return mcp_server._text_result({"ok": True})
        self.tools["noisy_tool"] = mcp_server.Tool("noisy_tool", "test", {"type": "object", "properties": {}}, noisy)
        captured_stdout = io.StringIO()
        with patch("sys.stdout", captured_stdout):
            response = mcp_server._dispatch(self.tools, {
                "jsonrpc": "2.0", "id": 7, "method": "tools/call",
                "params": {"name": "noisy_tool", "arguments": {}},
            })
        self.assertEqual(captured_stdout.getvalue(), "")  # nothing leaked onto the real stream
        texts = [c["text"] for c in response["result"]["content"]]
        self.assertTrue(any("should not be on real stdout" in t for t in texts))


class RunServerLoopTests(unittest.TestCase):
    def test_processes_a_request_and_writes_one_json_line(self):
        config = _config()
        requests = [
            json.dumps({"jsonrpc": "2.0", "id": 1, "method": "initialize"}),
            json.dumps({"jsonrpc": "2.0", "method": "notifications/initialized"}),  # no reply expected
            json.dumps({"jsonrpc": "2.0", "id": 2, "method": "tools/list"}),
        ]
        in_stream = io.StringIO("\n".join(requests) + "\n")
        out_stream = io.StringIO()
        mcp_server.run_server(config, allow_actions=False, in_stream=in_stream, out_stream=out_stream)
        lines = [line for line in out_stream.getvalue().splitlines() if line.strip()]
        self.assertEqual(len(lines), 2)  # notification produced no line
        first = json.loads(lines[0])
        self.assertEqual(first["id"], 1)
        second = json.loads(lines[1])
        self.assertEqual(second["id"], 2)

    def test_malformed_json_line_gets_a_parse_error_not_a_crash(self):
        in_stream = io.StringIO("not json at all\n")
        out_stream = io.StringIO()
        mcp_server.run_server(_config(), allow_actions=False, in_stream=in_stream, out_stream=out_stream)
        response = json.loads(out_stream.getvalue().strip())
        self.assertEqual(response["error"]["code"], -32700)


if __name__ == "__main__":
    unittest.main()
