import json
import sys
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
from guest_monitor import (bash_monitor_script, monitor_instructions,
                           parse_monitor_log, powershell_monitor_script)


SAMPLE_LOG = {
    "schema": "wicked-guest-monitor/1",
    "guest_os": "windows",
    "observed_processes": [
        {"pid": 100, "ppid": 4, "name": "sample.exe",
         "path": "C:\\Users\\u\\Desktop\\sample.exe",
         "cmdline": "sample.exe"},
        {"pid": 101, "ppid": 100, "name": "powershell.exe",
         "path": "C:\\Windows\\System32\\WindowsPowerShell\\v1.0\\powershell.exe",
         "cmdline": "powershell -enc aQBmAA=="},
        {"pid": 102, "ppid": 9999, "name": "orphan.exe", "path": "",
         "cmdline": "orphan.exe"},
    ],
    "changes": {
        "dropped_files": [
            {"path": "C:\\Users\\u\\AppData\\Local\\Temp\\dropper.dll",
             "size": 1234},
            {"path": "C:\\Users\\u\\Desktop\\notes.txt", "size": 10},
        ],
        "persistence_changes": [
            {"type": "registry_run_key",
             "key": "HKCU:\\Software\\Microsoft\\Windows\\CurrentVersion\\Run",
             "name": "Updater", "value": "C:\\Users\\u\\AppData\\evil.exe"},
        ],
        "registry_changes": [
            {"key": "HKCU:\\Software\\Microsoft\\Windows\\CurrentVersion\\Run",
             "name": "Updater", "value": "C:\\Users\\u\\AppData\\evil.exe"},
        ],
        "network_connections": [
            {"local_address": "10.0.2.15", "local_port": 50000,
             "remote_address": "45.155.204.10", "remote_port": 4444,
             "state": "Established", "pid": 101},
            {"local_address": "10.0.2.15", "local_port": 50001,
             "remote_address": "192.168.1.1", "remote_port": 53,
             "state": "Established", "pid": 100},
        ],
        "services_changes": [
            {"name": "EvilSvc", "start_mode": "Auto",
             "path_name": "C:\\evil.exe"},
        ],
        "tasks_changes": [
            {"name": "EvilTask", "task_path": "\\", "actions": "evil.exe"},
        ],
    },
}


class PowerShellScriptTests(unittest.TestCase):
    def test_script_has_params_and_default_log_path(self):
        script = powershell_monitor_script()
        self.assertIn("$DurationSeconds = 120", script)
        self.assertIn("$OutFile", script)
        self.assertIn("Desktop\\wicked-monitor-log.json", script)

    def test_script_snapshots_everything_required(self):
        script = powershell_monitor_script()
        for needle in ("Win32_Process", "CurrentVersion\\Run", "RunOnce",
                       "Win32_Service", "Get-ScheduledTask",
                       "Programs\\Startup", "Get-NetTCPConnection",
                       "ConvertTo-Json", "Start-Sleep -Seconds 2"):
            self.assertIn(needle, script)

    def test_script_is_read_only_and_never_runs_sample(self):
        script = powershell_monitor_script()
        self.assertIn("read-only", script)
        self.assertIn("never", script.lower())
        for forbidden in ("Start-Process", "Invoke-Expression",
                          "Remove-Item", "Set-ItemProperty",
                          "New-Service", "Register-ScheduledTask"):
            self.assertNotIn(forbidden, script)


class BashScriptTests(unittest.TestCase):
    def test_script_has_collectors_and_params(self):
        script = bash_monitor_script()
        for needle in ("--duration", "--out", "wicked-monitor-log.json",
                       "ps -eo", "ss -tunap", "netstat", "crontab -l",
                       "systemctl", "autostart", "sleep 2"):
            self.assertIn(needle, script)

    def test_script_json_via_python3_with_text_fallback(self):
        script = bash_monitor_script()
        self.assertIn("python3", script)
        self.assertIn("text fallback", script)


class ParseMonitorLogTests(unittest.TestCase):
    def test_parses_sample_log(self):
        result = parse_monitor_log(SAMPLE_LOG)
        self.assertEqual(len(result["processes"]), 3)
        self.assertEqual(result["processes"][0]["name"], "sample.exe")
        self.assertEqual(len(result["dropped_files"]), 2)
        self.assertEqual(len(result["persistence_changes"]), 1)
        self.assertEqual(len(result["registry_changes"]), 1)
        self.assertEqual(len(result["network_connections"]), 2)
        self.assertEqual(len(result["services_changes"]), 1)
        self.assertEqual(len(result["tasks_changes"]), 1)
        self.assertIn("3 new process", result["summary"])

    def test_process_tree_nesting_and_orphan_roots(self):
        result = parse_monitor_log(SAMPLE_LOG)
        roots = {node["name"]: node for node in result["process_tree"]}
        self.assertIn("sample.exe", roots)
        self.assertIn("orphan.exe", roots)  # parent 9999 not observed
        children = roots["sample.exe"]["children"]
        self.assertEqual([c["name"] for c in children], ["powershell.exe"])
        self.assertEqual(roots["sample.exe"]["depth"], 0)
        self.assertEqual(children[0]["depth"], 1)

    def test_findings_flag_persistence_drop_and_c2(self):
        result = parse_monitor_log(SAMPLE_LOG)
        titles = {(f["title"], f["severity"]) for f in result["findings"]}
        self.assertIn(("Persistence change in guest", "high"), titles)
        self.assertIn(("Executable/script file dropped in guest", "high"),
                      titles)
        self.assertIn(("Suspicious command line observed", "high"), titles)
        self.assertIn(("Outbound connection to external IP", "medium"),
                      titles)

    def test_accepts_json_string_and_bytes(self):
        text = json.dumps(SAMPLE_LOG)
        self.assertEqual(len(parse_monitor_log(text)["processes"]), 3)
        self.assertEqual(
            len(parse_monitor_log(text.encode("utf-8"))["processes"]), 3)

    def test_derives_changes_from_before_after_diff(self):
        log = {
            "before": {
                "processes": [{"pid": 1, "ppid": 0, "name": "init"}],
                "registry_run_keys": [],
                "files": [{"path": "C:\\Temp\\old.txt"}],
                "tcp_connections": [],
            },
            "after": {
                "processes": [{"pid": 1, "ppid": 0, "name": "init"},
                              {"pid": 2, "ppid": 1, "name": "evil.exe",
                               "cmdline": "evil.exe"}],
                "registry_run_keys": [
                    {"key": "HKCU:\\...\\Run", "name": "X",
                     "value": "evil.exe"}],
                "files": [{"path": "C:\\Temp\\old.txt"},
                          {"path": "C:\\Temp\\new.exe"}],
                "tcp_connections": [
                    {"remote_address": "198.51.100.9", "remote_port": 80,
                     "pid": 2}],
            },
        }
        result = parse_monitor_log(log)
        self.assertEqual([p["name"] for p in result["processes"]],
                         ["evil.exe"])
        self.assertEqual(len(result["dropped_files"]), 1)
        self.assertEqual(len(result["registry_changes"]), 1)
        self.assertEqual(len(result["persistence_changes"]), 1)
        self.assertEqual(len(result["network_connections"]), 1)

    def test_malformed_input_never_raises(self):
        for bad in ("not json {{{", b"\xff\xfe garbage", "[]", "42",
                    None, 42, [], {"processes": "nope"},
                    {"observed_processes": [None, 42, {"pid": "x"}],
                     "changes": {"dropped_files": [None, {"path": 5}]}}):
            result = parse_monitor_log(bad)  # type: ignore[arg-type]
            self.assertIn("processes", result)
            self.assertIn("summary", result)
            self.assertIsInstance(result["findings"], list)

    def test_empty_log_summary_notes_no_activity(self):
        result = parse_monitor_log({})
        self.assertEqual(result["processes"], [])
        self.assertIn("No guest activity", result["summary"])

    def test_process_cycle_does_not_hang(self):
        log = {"observed_processes": [
            {"pid": 1, "ppid": 2, "name": "a.exe"},
            {"pid": 2, "ppid": 1, "name": "b.exe"},
        ]}
        result = parse_monitor_log(log)
        self.assertEqual(len(result["processes"]), 2)
        self.assertTrue(result["process_tree"])


class InstructionsTests(unittest.TestCase):
    def test_windows_instructions(self):
        text = monitor_instructions("windows")
        self.assertIn("wicked-monitor.ps1", text)
        self.assertIn("-DurationSeconds 120", text)
        self.assertIn("guestcontrol", text)
        self.assertIn("copyfrom", text)
        self.assertIn("Guest Additions", text)
        self.assertIn("shared folder", text)
        self.assertIn("WARNING", text)

    def test_linux_instructions(self):
        text = monitor_instructions("linux")
        self.assertIn("wicked-monitor.sh", text)
        self.assertIn("--duration 120", text)
        self.assertIn("copyfrom", text)

    def test_unknown_os_still_explains(self):
        text = monitor_instructions("plan9")
        self.assertIn("windows", text)
        self.assertIn("linux", text)


if __name__ == "__main__":
    unittest.main()
