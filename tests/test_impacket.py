"""Local tool discovery and prompt context; no target commands or model requests."""

import json
from pathlib import Path
import tempfile
import unittest
from unittest.mock import Mock, patch

import harp
import harp_impacket
import harp_nim
import harp_resources
import harp_zai
import test_harp as fixtures


class ImpacketTests(unittest.TestCase):
    def test_resolved_entrypoint_map_is_parsed_without_version_assumptions(self):
        card = harp_impacket.card({"getnpusers": "/usr/bin/impacket-GetNPUsers"})
        self.assertEqual(card["tools"]["getnpusers"], "/usr/bin/impacket-GetNPUsers")
        self.assertTrue(card["available"])
        self.assertNotIn("__version__", harp_resources.CHECK_COMMAND)
        compile(harp_resources.SECLISTS_PROBE, "<runtime-check>", "exec")

    def test_discovery_runs_once_per_session_and_is_logged(self):
        with tempfile.TemporaryDirectory(dir=Path.cwd()) as name:
            path = Path(name)
            fixtures.HarpTests.make_session(self, path)
            session = harp.load_session(path)
            terminal = Mock(recon_mode=True)
            terminal.run.return_value = {"command": harp_resources.CHECK_COMMAND, "exit_code": 0,
                                         "output": json.dumps({"available": False, "roots": [],
                                             "categories": [], "impacket": {
                                                 "secretsdump": "/usr/bin/impacket-secretsdump"}})}
            harp.ensure_seclists(path, session, terminal)
            harp.ensure_seclists(path, session, terminal)
            terminal.run.assert_called_once()
            self.assertTrue(terminal.recon_mode)
            self.assertEqual(harp.load_session(path)["impacket"]["tools"]["secretsdump"],
                             "/usr/bin/impacket-secretsdump")
            events = [json.loads(line) for line in (path / "events.jsonl").read_text().splitlines()]
            self.assertEqual(sum(event["type"] == "seclists_availability" for event in events), 1)

    def test_missing_or_malformed_check_is_not_reported_as_installed(self):
        card = harp_impacket.card(None)
        self.assertFalse(card["available"])
        self.assertEqual(card["tools"], {})
        self.assertIn("error", card)

    def test_guidance_uses_runtime_map_and_requires_observed_identities(self):
        session = {"mode": "hybrid", "runtime": "native", "workspace": "/workspace",
                   "config": {"local": {}, "oracle": {}}}
        prompt = harp.system_prompt(session)
        self.assertIn("impacket.tools", prompt)
        self.assertIn("names in target output", prompt)
        self.assertIn("not a discovered account", harp_nim.harp_strategy.GUIDANCE)

    def test_both_hybrid_models_receive_the_same_discovered_tool_map(self):
        with tempfile.TemporaryDirectory(dir=Path.cwd()) as name:
            path = Path(name)
            fixtures.HarpTests.make_session(self, path)
            card = {"available": True, "tools": {"getnpusers": "/usr/bin/impacket-GetNPUsers"}}
            session = harp.load_session(path)
            session["impacket"] = card
            session["config"]["oracle"] = {"provider": "zai", "model": "glm-5.3",
                                               "max_cycles": 2, "web_search_enabled": False}
            harp.save_session(path, session)
            oracle_contexts = []
            def oracle_reply(_cfg, body, **_kwargs):
                oracle_contexts.append(json.loads(body["messages"][1]["content"]))
                return {"choices": [{"message": {"content":
                    '{"plan":"Complete","objective":"","stop":true}'}}]}
            with patch.object(harp_zai, "chat", side_effect=oracle_reply):
                harp_nim.run(path)
            self.assertEqual(oracle_contexts[0]["impacket"], card)
            proxy_contexts = []
            def proxy_reply(_model, _system, user, ledger, **_kwargs):
                proxy_contexts.append(json.loads(user))
                ledger.append({"finish_reason": "stop", "prompt_tokens": 0,
                               "completion_tokens": 0, "seconds": 0})
                return '{"thought":"Complete","done":true,"finding":"No action needed"}'
            with patch.object(harp, "terminal_for", return_value=fixtures.DummyTerminal()), \
                 patch.object(harp, "model_context_tokens", return_value=8192), \
                 patch.object(harp, "count_chat_tokens", return_value=300), \
                 patch.object(harp, "api_chat", side_effect=proxy_reply):
                harp.delegate(path, "Inspect one capability", 1, quiet=True)
            self.assertEqual(proxy_contexts[0]["impacket"], card)


if __name__ == "__main__":
    unittest.main()
