"""Proxy-only startup and continuation without a model API or Kali runtime."""

import json
from pathlib import Path
import tempfile
import threading
from types import SimpleNamespace
import unittest
from unittest.mock import Mock, patch

import harp
import harp_proxy_only
import harp_web
import test_harp as fixtures


class ProxyOnlyTests(unittest.TestCase):
    def session(self, path):
        fixtures.HarpTests.make_session(self, path)
        session = harp.load_session(path)
        session["mode"] = "local-only"
        harp.save_session(path, session)
        return session

    def test_configuration_requires_proxy_but_not_oracle(self):
        with tempfile.TemporaryDirectory(dir=Path.cwd()) as name:
            path = Path(name) / "config.json"
            config = json.loads(Path("harp.example.json").read_text(encoding="utf-8"))
            config["oracle"].update(provider="", model="")
            path.write_text(json.dumps(config), encoding="utf-8")
            self.assertEqual(harp.load_config(path, mode="local-only")["local"]["provider"], "nvidia_nim")
            config["local"].update(provider="", model="")
            path.write_text(json.dumps(config), encoding="utf-8")
            with self.assertRaisesRegex(ValueError, "proxy"):
                harp.load_config(path, mode="local-only")

    def test_dashboard_start_schedules_proxy_without_oracle_key(self):
        class State:
            def __init__(self):
                self.dependencies = SimpleNamespace(installing=False)
                self.lock = threading.RLock()
                self.starting_session = False
                self.owner_id = "test-owner"
                self.jobs = []

            def session_list(self):
                return []

            def submit(self, label, action, *args):
                self.jobs.append(label)
                action()
                return label

        state = State()
        handler = object.__new__(harp_web.HARPRequestHandler)
        handler.path = "/api/sessions/start"
        handler.server = SimpleNamespace(state=state)
        handler._authorized = Mock(return_value=True)
        handler._body = Mock(return_value={"mode": "local-only", "fresh_recon": False})
        handler._json = Mock()
        config = {"oracle": {"provider": ""}, "local": {"provider": "zai"}}
        run_dir = Path("synthetic-proxy-session")
        with patch.object(harp, "load_config", return_value=config), patch.object(
                harp, "model_api_key") as key, patch.object(
                harp_web.harp_vpn, "session_config", side_effect=lambda cfg: cfg), patch.object(
                harp, "start_session", return_value=run_dir), patch.object(
                harp_proxy_only, "run") as proxy:
            handler.do_POST()
        key.assert_called_once_with("zai")
        proxy.assert_called_once_with(run_dir)
        self.assertEqual(state.jobs, ["start session", "proxy-only worker"])
        handler._json.assert_called_once_with(202, {"job": "start session"})

    def test_proxy_continues_across_step_budget_then_stops_on_done(self):
        with tempfile.TemporaryDirectory(dir=Path.cwd()) as name:
            path = Path(name)
            self.session(path)
            calls = []

            def delegate(run_dir, objective, budget, **kwargs):
                calls.append((objective, budget))
                state = harp.load_session(run_dir)
                state["observations"].append({"origin": "local", "command": "echo lead",
                                              "output": "lead" if len(calls) == 1 else "complete",
                                              "exit_code": 0})
                state["last_delegate_stop"] = "step_budget" if len(calls) == 1 else "local_done"
                harp.save_session(run_dir, state)

            with patch.object(harp, "delegate", side_effect=delegate):
                harp_proxy_only.run(path)
            state = harp.load_session(path)
            self.assertEqual(len(calls), 2)
            self.assertEqual(calls[0][0], state["config"]["objective"])
            self.assertFalse(state["proxy_only_auto"])
            self.assertEqual(state["proxy_only_rounds"], 1)

    def test_automatic_run_respects_total_model_call_budget(self):
        with tempfile.TemporaryDirectory(dir=Path.cwd()) as name:
            path = Path(name)
            state = self.session(path)
            state["config"]["max_model_calls"] = 1
            harp.save_session(path, state)

            def delegate(run_dir, _objective, _budget, **_kwargs):
                current = harp.load_session(run_dir)
                current["local_calls"].append({"model": "synthetic"})
                current["observations"].append({"origin": "local", "command": "echo lead",
                                                "output": "new lead", "exit_code": 0})
                current["last_delegate_stop"] = "step_budget"
                harp.save_session(run_dir, current)

            with patch.object(harp, "delegate", side_effect=delegate) as worker:
                harp_proxy_only.run(path)
            worker.assert_called_once()
            self.assertFalse(harp.load_session(path)["proxy_only_auto"])

    def test_proxy_reports_blocker_without_waiting_for_an_oracle(self):
        with tempfile.TemporaryDirectory(dir=Path.cwd()) as name:
            path = Path(name)
            self.session(path)
            reply = json.dumps({"thought": "A required protocol fact is missing",
                                "needs_oracle": True, "done": False})
            with patch.object(harp, "terminal_for", return_value=fixtures.DummyTerminal()), patch.object(
                    harp, "model_context_tokens", return_value=8192), patch.object(
                    harp, "count_chat_tokens", return_value=300), patch.object(
                    harp, "api_chat", return_value=reply):
                harp.delegate(path, "Assess the target", 2, quiet=True)
            state = harp.load_session(path)
            self.assertEqual(state["last_delegate_stop"], "proxy_blocked")
            self.assertEqual(state["proxy_blocker"], "A required protocol fact is missing")
            self.assertEqual(state["oracle_actions"], 0)

    def test_approved_root_command_resumes_proxy_only(self):
        with tempfile.TemporaryDirectory(dir=Path.cwd()) as name:
            path = Path(name)
            state = self.session(path)
            state["pending_root_command"] = "cat /root/setting"
            state["proxy_only_auto"] = True
            harp.save_session(path, state)
            web_state = object.__new__(harp_web.HARPWebState)
            web_state.submit = Mock(side_effect=lambda _name, action, _id: action())

            def root_exec(run_dir, _command, **_kwargs):
                current = harp.load_session(run_dir)
                current["pending_root_command"] = None
                harp.save_session(run_dir, current)

            with patch.object(harp_web, "session_path", return_value=path), patch.object(
                    harp, "root_exec", side_effect=root_exec), patch.object(
                    harp_proxy_only, "run") as proxy:
                web_state.decide_approval(path.name, "local", True)
            proxy.assert_called_once_with(path)

    def test_denied_root_command_releases_manual_controls(self):
        with tempfile.TemporaryDirectory(dir=Path.cwd()) as name:
            path = Path(name)
            state = self.session(path)
            state["pending_root_command"] = "cat /root/setting"
            state["proxy_only_auto"] = True
            harp.save_session(path, state)
            web_state = object.__new__(harp_web.HARPWebState)
            with patch.object(harp_web, "session_path", return_value=path):
                web_state.decide_approval(path.name, "local", False)
            state = harp.load_session(path)
            self.assertIsNone(state["pending_root_command"])
            self.assertFalse(state["proxy_only_auto"])

    def test_dashboard_manual_delegation_route_is_removed(self):
        with tempfile.TemporaryDirectory(dir=Path.cwd()) as name:
            path = Path(name)
            self.session(path)
            handler = object.__new__(harp_web.HARPRequestHandler)
            handler.path = f"/api/sessions/{path.name}/delegate"
            handler.server = SimpleNamespace(state=object())
            handler._authorized = Mock(return_value=True)
            handler._body = Mock(return_value={"objective": "Override the plan"})
            handler._json = Mock()
            with patch.object(harp_web, "session_path", return_value=path):
                handler.do_POST()
            handler._json.assert_called_once_with(404, {"error": "Not found"})


if __name__ == "__main__":
    unittest.main()
