"""Offline tests for SearchSploit catalogue and hosted-oracle handoff."""

import json
from pathlib import Path
import tempfile
import unittest
from unittest.mock import patch

import harp
import harp_nim
import harp_poc
import harp_zai
import test_harp as fixtures


class FakeTerminal:
    def __init__(self, responses):
        self.responses = list(responses)
        self.commands = []

    def run(self, command, timeout, *, live=True):
        self.commands.append(command)
        output, code = self.responses.pop(0)
        return {"command": command, "output": output, "exit_code": code,
                "truncated": False, "seconds": 0.1}


class PocTests(unittest.TestCase):
    def test_lookup_searches_local_cve_and_returns_bounded_metadata(self):
        with tempfile.TemporaryDirectory(dir=Path.cwd()) as name:
            run_dir = Path(name)
            terminal = FakeTerminal([(json.dumps({"RESULTS_EXPLOIT": [
                {"EDB-ID": "46635", "Title": "CMS Made Simple - SQL Injection",
                 "Path": "exploits/php/webapps/46635.py", "Codes": "CVE-2019-9053"}]}), 0)])
            session = {"status": "active", "mode": "hybrid", "config": {"command_timeout_seconds": 45}}
            with patch.object(harp, "load_session", return_value=session), patch.object(
                    harp, "terminal_for", return_value=terminal):
                result = harp_poc.lookup(run_dir, {"cve": "cve-2019-9053"})
            self.assertEqual(result["status"], "matches")
            self.assertEqual(result["results"][0]["edb_id"], "46635")
            self.assertIn("searchsploit -j --cve 2019-9053", terminal.commands[0])
            self.assertFalse(any("/exploits/46635" in command for command in terminal.commands))

    def test_inspection_reads_source_without_executing_it(self):
        with tempfile.TemporaryDirectory(dir=Path.cwd()) as name:
            run_dir = Path(name)
            source = "url_vuln = options.url + '/moduleinterface.php?mact=News,m1_,default,0'\n" * 200
            page = {"size_bytes": len(source), "sha256": "a" * 64,
                    "total_chars": len(source), "excerpt": source[:harp_poc.SOURCE_PAGE_CHARS]}
            terminal = FakeTerminal([(json.dumps(page), 0)])
            session = {"status": "active", "mode": "hybrid", "config": {"command_timeout_seconds": 45},
                       "poc_lookups": [{"results": [{"edb_id": "46635",
                           "path": "/usr/share/exploitdb/exploits/php/webapps/46635.py"}]}]}
            with patch.object(harp, "load_session", return_value=session), patch.object(
                    harp, "terminal_for", return_value=terminal):
                result = harp_poc.lookup(run_dir, {"edb_id": 46635})
            self.assertEqual(result["status"], "source")
            self.assertEqual(result["next_offset"], harp_poc.SOURCE_PAGE_CHARS)
            self.assertIn("python3 -c", terminal.commands[0])
            self.assertEqual(len(terminal.commands), 1)
            self.assertNotIn("python2 46635", " ".join(terminal.commands))

    def test_standalone_id_uses_json_index_not_human_path_output(self):
        with tempfile.TemporaryDirectory(dir=Path.cwd()) as name:
            terminal = FakeTerminal([(json.dumps({"RESULTS_EXPLOIT": [
                {"EDB-ID": "50689", "Title": "PolicyKit PoC",
                 "Path": "linux/local/50689.txt"}],
                "DB_PATH_EXPLOIT": "/usr/share/exploitdb/exploits"}), 0),
                (json.dumps({"size_bytes": 12, "sha256": "b" * 64,
                             "total_chars": 12, "excerpt": "example code"}), 0)])
            session = {"status": "active", "mode": "hybrid", "config": {"command_timeout_seconds": 45}}
            with patch.object(harp, "load_session", return_value=session), patch.object(
                    harp, "terminal_for", return_value=terminal):
                result = harp_poc.lookup(Path(name), {"edb_id": 50689})
            self.assertEqual(result["status"], "source")
            self.assertIn("searchsploit -j 50689", terminal.commands[0])
            self.assertIn("/usr/share/exploitdb/exploits/linux/local/50689.txt", terminal.commands[1])

    def test_invalid_actions_and_local_miss(self):
        for action in ({"terms": ["http://target/"]}, {"edb_id": "46635; id"}, {"edb_id": True},
                       {"cve": "CVE-2019-9053", "terms": ["CMS"]}, {"edb_id": "46635", "offset": -1}):
            with self.assertRaises(ValueError):
                harp_poc.validate(action)
        with tempfile.TemporaryDirectory(dir=Path.cwd()) as name:
            terminal = FakeTerminal([(json.dumps({"RESULTS_EXPLOIT": []}), 0)])
            session = {"status": "active", "mode": "hybrid", "config": {"command_timeout_seconds": 45}}
            with patch.object(harp, "load_session", return_value=session), patch.object(
                    harp, "terminal_for", return_value=terminal):
                result = harp_poc.lookup(Path(name), {"terms": ["CMS Made Simple", "SQL Injection"]})
            self.assertEqual(result["status"], "no_local_matches")
            self.assertIn("'CMS Made Simple' 'SQL Injection'", terminal.commands[0])

    def test_hosted_lookup_returns_source_to_next_oracle_turn_without_delegation(self):
        with tempfile.TemporaryDirectory(dir=Path.cwd()) as name:
            path = Path(name)
            fixtures.HarpTests.make_session(self, path)
            session = harp.load_session(path)
            session["config"]["oracle"] = {"provider": "zai", "model": "glm-5.3", "max_cycles": 1,
                                              "web_search_enabled": False}
            harp.save_session(path, session)
            contexts = []

            def chat(config, body, **kwargs):
                context = json.loads(body["messages"][1]["content"])
                contexts.append(context)
                if len(contexts) == 1:
                    decision = {"plan": "Check local PoC index", "stop": False, "objective": "",
                                "poc_lookup": {"terms": ["CMS Made Simple", "SQL Injection"]}}
                elif len(contexts) == 2:
                    self.assertEqual(context["poc_lookups"][0]["results"][0]["edb_id"], "46635")
                    decision = {"plan": "Inspect indexed PoC", "stop": False, "objective": "",
                                "poc_lookup": {"edb_id": "46635"}}
                else:
                    self.assertIn("moduleinterface.php", context["poc_lookups"][-1]["excerpt"])
                    decision = {"plan": "Source reviewed", "stop": True}
                return {"choices": [{"message": {"content": json.dumps(decision)}}]}

            def lookup(_path, action):
                if "terms" in action:
                    return {"action": action, "status": "matches", "results": [{"edb_id": "46635"}]}
                return {"action": action, "status": "source", "edb_id": "46635",
                        "excerpt": "url_vuln = options.url + '/moduleinterface.php'"}

            with patch.object(harp_zai, "chat", side_effect=chat), patch.object(
                    harp_poc, "lookup", side_effect=lookup) as looked, patch.object(
                    harp, "delegate") as delegated:
                harp_nim.run(path)
            self.assertEqual(len(contexts), 3)
            self.assertEqual(looked.call_count, 2)
            delegated.assert_not_called()
            history = harp_nim.oracle_history(path)
            self.assertEqual(history["poc_turns"], 2)
            self.assertEqual(history["cycles"], 1)


if __name__ == "__main__":
    unittest.main()
