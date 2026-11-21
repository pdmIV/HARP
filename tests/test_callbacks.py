"""Local-only checks for the Windows-hosted callback listener."""

import http.client
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

import harp
import harp_callbacks


class CallbackTests(unittest.TestCase):
    def test_listener_receives_http_and_closes(self):
        events = []
        with tempfile.TemporaryDirectory(dir=Path.cwd()) as temp:
            run_dir = Path(temp)
            started = harp_callbacks.start(run_dir, "127.0.0.1", 0, events.append)
            try:
                self.assertEqual(started["status"], "listening")
                self.assertEqual(harp_callbacks.start(run_dir, "127.0.0.1", started["port"], events.append), started)
                client = http.client.HTTPConnection("127.0.0.1", started["port"], timeout=2)
                client.request("GET", "/marker?value=test")
                response = client.getresponse()
                self.assertEqual(response.status, 204)
                response.read()
                client.close()
                observed = harp_callbacks.status(run_dir)
                self.assertEqual(observed["received"], 1)
                self.assertEqual(observed["callbacks"][0]["path"], "/marker?value=test")
                self.assertIn("callback_received", [event["type"] for event in events])
            finally:
                stopped = harp_callbacks.stop(run_dir)
            self.assertEqual(stopped["received"], 1)
            self.assertEqual(harp_callbacks.status(run_dir)["status"], "stopped")

    def test_callback_action_is_standalone(self):
        harp.validate_callback_action({"callback_listener": {"operation": "start", "port": 0}, "done": False})
        harp.validate_callback_action({"callback_listener": {"operation": "status"}, "done": False})
        for action in (
            {"callback_listener": {"operation": "start", "port": True}, "done": False},
            {"callback_listener": {"operation": "start", "port": 65536}, "done": False},
            {"callback_listener": {"operation": "stop", "port": 80}, "done": False},
            {"callback_listener": {"operation": "status"}, "command": "id", "done": False},
        ):
            with self.subTest(action=action), self.assertRaises(ValueError):
                harp.validate_callback_action(action)

    def test_callback_action_uses_only_saved_vpn_address(self):
        session = {"runtime": "wsl", "config": {"htb_vpn_ip": "10.10.14.42"}}
        run_dir = Path("sample-run")
        with patch.object(harp.os, "name", "nt"), patch.object(harp.harp_callbacks, "start") as start:
            start.return_value = {"status": "listening", "address": "10.10.14.42", "port": 8000}
            result = harp.callback_listener_action(run_dir, session,
                                                   {"operation": "start", "port": 8000})
        self.assertEqual(result["address"], "10.10.14.42")
        self.assertEqual(start.call_args.args[1:3], ("10.10.14.42", 8000))


if __name__ == "__main__":
    unittest.main()
