"""Crash recovery uses synthetic sessions and never starts a Kali runtime."""
import json
import os
from pathlib import Path
import tempfile
import unittest
from unittest.mock import patch

import harp
import harp_web


class RecoveryTests(unittest.TestCase):
    def test_stale_owner_recovers_but_live_owner_is_left_alone(self):
        with tempfile.TemporaryDirectory(dir=Path.cwd()) as temp:
            root = Path(temp)
            run = root / "runs" / "session-one"
            run.mkdir(parents=True)
            owner = "a" * 32
            harp.save_session(run, {"status": "active", "owner_id": owner,
                                    "started_epoch": 100, "runtime": "wsl"})
            heartbeat = root / (".session-owner-" + owner + ".heartbeat")
            heartbeat.write_text('{"pid":99999}', encoding="utf-8")
            os.utime(heartbeat, (120, 120))
            with patch.object(harp_web.os, "kill", return_value=None), \
                 patch.object(harp, "recover_interrupted_session") as recover:
                self.assertEqual(harp_web.recover_interrupted_sessions(root / "runs", root,
                                                                        now_epoch=200), 0)
                recover.assert_not_called()
            with patch.object(harp_web.os, "kill", side_effect=ProcessLookupError), \
                 patch.object(harp, "recover_interrupted_session") as recover:
                self.assertEqual(harp_web.recover_interrupted_sessions(root / "runs", root,
                                                                        now_epoch=200), 1)
                recover.assert_called_once_with(run, 120)

    def test_recovery_preserves_evidence_and_excludes_offline_time(self):
        with tempfile.TemporaryDirectory(dir=Path.cwd()) as temp:
            run = Path(temp)
            harp.save_session(run, {"status": "active", "runtime": "wsl", "started_epoch": 100,
                                    "success_epoch": None, "success": "unknown", "recon_stage": "Complete",
                                    "observations": [{"command": "read evidence", "output": "saved"}]})
            with patch.object(harp, "terminal_for") as terminal:
                harp.recover_interrupted_session(run, 125)
            terminal.assert_not_called()
            state = harp.load_session(run)
            self.assertEqual(state["status"], "finished")
            self.assertEqual(state["termination_reason"], "host_interrupted")
            self.assertEqual(state["duration_seconds"], 25)
            self.assertEqual(state["observations"][0]["output"], "saved")
            events = [json.loads(line) for line in (run / "events.jsonl").read_text().splitlines()]
            self.assertIn("session_recovered_after_host_interrupt", [event["type"] for event in events])
            self.assertTrue(all(event["at"] == state["finished_at"] for event in events))
            harp.recover_interrupted_session(run, 200)
            self.assertEqual(len((run / "events.jsonl").read_text().splitlines()), len(events))


if __name__ == "__main__":
    unittest.main()
