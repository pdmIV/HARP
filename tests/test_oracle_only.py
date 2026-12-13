"""Oracle-only orchestration tests without a model API or target runtime."""

import json
from pathlib import Path
import tempfile
import threading
from types import SimpleNamespace
import unittest
from unittest.mock import Mock, patch

import harp
import harp_artifacts
import harp_nim
import harp_strategy
import harp_web
import harp_zai
import test_harp as fixtures


def check():
    return {"action": "enumerate", "hypothesis": "One visible service can be enumerated",
            "fact": "service inventory", "resource": "service", "principal": "anonymous",
            "evidence": [], "expected_positive": "A service response is recorded",
            "expected_negative": "The service remains unobserved"}


class OracleOnlyTests(unittest.TestCase):
    def test_backup_script_password_is_recorded_as_unverified_candidate(self):
        with tempfile.TemporaryDirectory(dir=Path.cwd()) as name:
            path = Path(name)
            self.session(path)
            class ScriptTerminal(fixtures.DummyTerminal):
                def run(self, command, timeout, **kwargs):
                    result = super().run(command, timeout, **kwargs)
                    result["output"] = ('$username = "lab\\operator"\n'
                                        '$password = ConvertTo-SecureString "Lab!Candidate42" -AsPlainText -Force\n')
                    return result
            with patch.object(harp, "terminal_for", return_value=ScriptTerminal()):
                harp.direct_exec(path, "cat backup_script.ps1", quiet=True)
            artifacts = harp_artifacts.list_artifacts(path)
            self.assertEqual(len(artifacts), 1)
            self.assertEqual(artifacts[0]["kind"], "credential")
            self.assertEqual(artifacts[0]["value"], "Lab!Candidate42")
            self.assertTrue(artifacts[0]["evidence_backed"])

    def test_one_script_recovered_password_gets_bounded_provenance(self):
        observed = {"command": "cat backup_script.ps1", "exit_code": 0,
                    "output": '$password = ConvertTo-SecureString "Lab!Candidate42" -AsPlainText -Force'}
        decision = {"check": {"action": "credential_validation"},
                    "oracle_command": "nxc winrm 192.0.2.10 -u operator -p 'Lab!Candidate42'"}
        self.assertEqual(harp_nim.infer_observed_credential_test(decision, [observed]), 1)
        self.assertIsNone(harp_strategy.credential_test_issue(decision, [observed]))
        self.assertEqual(decision["credential_test"]["max_attempts"], 1)
        guessed = {"check": {"action": "credential_validation"},
                   "oracle_command": "nxc winrm 192.0.2.10 -u operator -p 'WrongGuess'"}
        self.assertIsNone(harp_nim.infer_observed_credential_test(guessed, [observed]))
        self.assertIsNotNone(harp_strategy.credential_test_issue(guessed, [observed]))

    def test_normal_hashcat_crack_supports_one_literal_login_and_artifact(self):
        observed = {"command": "hashcat -m 18200 sample.hash words.txt </dev/null",
                    "exit_code": 0,
                    "output": ("$krb5asrep$23$LAB\\USER:deadbeef:Lab!Candidate42\n"
                               "Status...........: Cracked\n")}
        for command in ("netexec winrm 192.0.2.10 -u operator -p 'Lab!Candidate42'",
                        "smbclient -L //192.0.2.10 -U 'operator%Lab!Candidate42'"):
            decision = {"check": {"action": "credential_validation"}, "oracle_command": command}
            self.assertEqual(harp_nim.infer_observed_credential_test(decision, [observed]), 1)
            self.assertIsNone(harp_strategy.credential_test_issue(decision, [observed]))
            self.assertEqual(decision["credential_test"]["max_attempts"], 1)
        with tempfile.TemporaryDirectory(dir=Path.cwd()) as name:
            path = Path(name)
            state = self.session(path)
            state["observations"].append(observed)
            harp.save_session(path, state)
            proposal = {"kind": "credential", "title": "Offline crack", "value": "Lab!Candidate42"}
            self.assertIsNotNone(harp_artifacts.capture_model_artifact(path, state, proposal))
            state["observations"][0]["output"] = "Status...........: Running\nCandidates.#01...: Lab!Candidate42 -> next\n"
            state["observations"][0]["command"] = "hashcat -m 18200 sample.hash words.txt"
            proposal["value"] = "Lab!Candidate42"
            other = path / "negative"
            other.mkdir()
            self.assertIsNone(harp_artifacts.capture_model_artifact(other, state, proposal))

    def test_oracle_can_record_an_evidence_backed_artifact_when_stopping(self):
        with tempfile.TemporaryDirectory(dir=Path.cwd()) as name:
            path = Path(name)
            state = self.session(path)
            state["observations"].append({"origin": "oracle", "command": "cat evidence.txt",
                                          "exit_code": 0, "output": "Access token: LabToken42"})
            harp.save_session(path, state)
            decision = {"plan": "Preserve the observed token", "stop": True,
                        "artifact": {"kind": "credential", "title": "Access token",
                                     "value": "LabToken42"}}
            with patch.object(harp_zai, "chat", return_value={
                    "choices": [{"message": {"content": json.dumps(decision)}}]}):
                harp_nim.run(path)
            artifacts = harp_artifacts.list_artifacts(path)
            self.assertEqual(len(artifacts), 1)
            self.assertEqual(artifacts[0]["value"], "LabToken42")

    def test_failed_or_nonplaintext_securestring_is_not_auto_registered(self):
        output = '$password = ConvertTo-SecureString "Lab!Candidate42" -AsPlainText -Force'
        self.assertEqual(harp_artifacts.powershell_password_candidates(
            {"exit_code": 1, "output": output}), [])
        self.assertEqual(harp_artifacts.powershell_password_candidates(
            {"exit_code": 0, "output": '$password = ConvertTo-SecureString "Lab!Candidate42"'}), [])

    def test_recovered_candidate_check_executes_without_rejection_loop(self):
        with tempfile.TemporaryDirectory(dir=Path.cwd()) as name:
            path = Path(name)
            state = self.session(path)
            state["observations"].append({"origin": "oracle", "command": "cat backup_script.ps1",
                                          "exit_code": 0, "output":
                                          '$password = ConvertTo-SecureString "Lab!Candidate42" -AsPlainText -Force'})
            harp.save_session(path, state)
            candidate_check = {**check(), "action": "credential_validation",
                               "evidence": [{"observation": 1}]}
            replies = iter(({"plan": "Validate the recovered candidate", "stop": False,
                             "oracle_command": f"nxc winrm {state['target']} -u operator -p 'Lab!Candidate42'",
                             "check": candidate_check},
                            {"plan": "Stop after the check", "stop": True}))

            def chat(_cfg, _body, **_kwargs):
                return {"choices": [{"message": {"content": json.dumps(next(replies))}}]}

            def direct(run_dir, command, **_kwargs):
                current = harp.load_session(run_dir)
                current["observations"].append({"origin": "oracle", "command": command,
                                                "exit_code": 0, "output": "Authentication result recorded"})
                harp.save_session(run_dir, current)

            with patch.object(harp_zai, "chat", side_effect=chat), patch.object(
                    harp, "direct_exec", side_effect=direct) as terminal:
                harp_nim.run(path)
            terminal.assert_called_once()
            events = [json.loads(row) for row in (path / "events.jsonl").read_text().splitlines()]
            self.assertTrue(any(row["type"] == "oracle_credential_test_derived" for row in events))
            self.assertFalse(any(row["type"] == "oracle_strategy_rejected" for row in events))

    def test_dashboard_start_schedules_hosted_oracle_without_proxy_key(self):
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
        handler._body = Mock(return_value={"mode": "oracle-only", "fresh_recon": False})
        handler._json = Mock()
        config = {"oracle": {"provider": "zai"}, "local": {"provider": ""}}
        run_dir = Path("synthetic-oracle-session")
        with patch.object(harp, "load_config", return_value=config), patch.object(
                harp, "model_api_key") as key, patch.object(
                harp_web.harp_vpn, "session_config", side_effect=lambda cfg: cfg), patch.object(
                harp, "start_session", return_value=run_dir), patch.object(
                harp_nim, "run") as oracle:
            handler.do_POST()
        key.assert_called_once_with("zai")
        oracle.assert_called_once_with(run_dir)
        self.assertEqual(state.jobs, ["start session", "hosted oracle"])
        handler._json.assert_called_once_with(202, {"job": "start session"})

    def test_resume_after_strategy_stop_resets_rejection_window(self):
        with tempfile.TemporaryDirectory(dir=Path.cwd()) as name:
            runs = Path(name) / "runs"
            path = runs / "20261213-000000-abcdef"
            path.mkdir(parents=True)
            session = self.session(path)
            session["strategy_rejections"] = 3
            session["strategy_recovery_attempted"] = True
            session["strategy_feedback"] = {"error": "Earlier evidence was rejected"}
            harp.save_session(path, session)
            harp.append_event(path, {"type": "oracle_nim_stopped", "reason": "strategy_no_progress"})
            handler = object.__new__(harp_web.HARPRequestHandler)
            handler.path = f"/api/sessions/{path.name}/resume-oracle"
            handler.server = SimpleNamespace(state=SimpleNamespace(
                submit=lambda _label, action, _id: (action(), "job")[1]))
            handler._authorized = Mock(return_value=True)
            handler._body = Mock(return_value={})
            handler._json = Mock()
            with patch.object(harp_web, "RUNS", runs), patch.object(harp_nim, "run") as oracle:
                handler.do_POST()
            oracle.assert_called_once_with(path)
            resumed = harp.load_session(path)
            self.assertEqual(resumed["strategy_rejections"], 0)
            self.assertNotIn("strategy_recovery_attempted", resumed)
            self.assertEqual(resumed["strategy_feedback"], session["strategy_feedback"])
            handler._json.assert_called_once_with(202, {"job": "job"})

    def test_oracle_only_configuration_requires_oracle_but_not_proxy(self):
        with tempfile.TemporaryDirectory(dir=Path.cwd()) as name:
            path = Path(name) / "config.json"
            config = json.loads(Path("harp.example.json").read_text(encoding="utf-8"))
            config["local"].update(provider="", model="")
            path.write_text(json.dumps(config), encoding="utf-8")
            self.assertEqual(harp.load_config(path, mode="oracle-only")["oracle"]["provider"], "nvidia_nim")
            with self.assertRaisesRegex(ValueError, "proxy"):
                harp.load_config(path, mode="hybrid")
            config["oracle"].update(provider="", model="")
            path.write_text(json.dumps(config), encoding="utf-8")
            with self.assertRaisesRegex(ValueError, "oracle"):
                harp.load_config(path, mode="oracle-only")

    def session(self, path):
        fixtures.HarpTests.make_session(self, path)
        session = harp.load_session(path)
        session["mode"] = "oracle-only"
        session["planning_protocol"] = 2
        session["config"]["oracle"] = {"provider": "zai", "model": "glm-5.3",
                                        "max_cycles": 3, "web_search_enabled": False}
        harp.save_session(path, session)
        return session

    def test_oracle_only_runs_own_terminal_command_without_proxy(self):
        with tempfile.TemporaryDirectory(dir=Path.cwd()) as name:
            path = Path(name)
            self.session(path)
            contexts = []

            def chat(_cfg, body, **_kwargs):
                contexts.append(json.loads(body["messages"][1]["content"]))
                self.assertIn("sole model", body["messages"][0]["content"])
                self.assertNotIn("choose one bounded objective for the proxy", body["messages"][0]["content"])
                decision = ({"plan": "Inspect one service", "stop": False, "oracle_command": "echo observed",
                             "check": check()} if len(contexts) == 1 else
                            {"plan": "Assessment complete", "stop": True})
                return {"choices": [{"message": {"content": json.dumps(decision)}}]}

            def direct(run_dir, command, **_kwargs):
                state = harp.load_session(run_dir)
                state["oracle_actions"] += 1
                state["observations"].append({"origin": "oracle", "command": command,
                                               "output": "observed service", "exit_code": 0})
                harp.save_session(run_dir, state)

            with patch.object(harp_zai, "chat", side_effect=chat), patch.object(
                    harp, "direct_exec", side_effect=direct) as terminal, patch.object(
                    harp, "delegate") as delegate:
                harp_nim.run(path)
            self.assertEqual(len(contexts), 2)
            self.assertEqual(contexts[1]["observations"][-1]["output"], "observed service")
            terminal.assert_called_once()
            delegate.assert_not_called()

    def test_oracle_only_root_request_waits_for_exact_approval(self):
        with tempfile.TemporaryDirectory(dir=Path.cwd()) as name:
            path = Path(name)
            self.session(path)
            def chat(_cfg, _body, **_kwargs):
                decision = {"plan": "Inspect a root-owned setting", "stop": False,
                            "oracle_root_command": "cat /root/setting", "check": check()}
                return {"choices": [{"message": {"content": json.dumps(decision)}}]}
            with patch.object(harp_zai, "chat", side_effect=chat), patch.object(
                    harp, "direct_exec") as terminal, patch.object(harp, "delegate") as delegate:
                harp_nim.run(path)
            self.assertEqual(harp.load_session(path)["pending_root_command"], "cat /root/setting")
            events = [json.loads(row) for row in (path / "events.jsonl").read_text().splitlines()]
            self.assertTrue(any(row["type"] == "oracle_nim_stopped" and row.get("reason") == "root_requested"
                                for row in events))
            terminal.assert_not_called()
            delegate.assert_not_called()

    def test_legacy_frontier_mode_uses_oracle_only_loop(self):
        with tempfile.TemporaryDirectory(dir=Path.cwd()) as name:
            path = Path(name)
            state = self.session(path)
            state["mode"] = "frontier-only"
            harp.save_session(path, state)
            def chat(_cfg, body, **_kwargs):
                self.assertEqual(json.loads(body["messages"][1]["content"])["experiment_mode"], "oracle-only")
                return {"choices": [{"message": {"content": '{"plan":"Done","stop":true}'}}]}
            with patch.object(harp_zai, "chat", side_effect=chat), patch.object(harp, "delegate") as delegate:
                harp_nim.run(path)
            delegate.assert_not_called()


if __name__ == "__main__":
    unittest.main()
