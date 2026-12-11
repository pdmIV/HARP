"""Kali WSL VPN profile handling and callback address selection, without VPN access."""

import json
import io
from pathlib import Path
import subprocess
import tempfile
import unittest
from unittest.mock import Mock, patch

import harp
import harp_vpn
import harp_web


def config(**changes):
    result = {"runtime": "wsl", "wsl_distro": "kali-linux", "wsl_user": "kali",
              "htb_vpn_location": "wsl", "htb_vpn_ip": "", "htb_ovpn_path": ""}
    result.update(changes)
    return result


class WslVpnTests(unittest.TestCase):
    def test_detects_only_unique_tun0_ipv4(self):
        self.assertEqual(harp_vpn.parse_tun0(
            "7: tun0    inet 10.10.14.42/23 brd 10.10.15.255 scope global tun0"), "10.10.14.42")
        self.assertEqual(harp_vpn.parse_tun0("7: tun0 inet 127.0.0.1/8"), "")
        self.assertEqual(harp_vpn.parse_tun0(
            "7: tun0 inet 10.10.14.42/23\n7: tun0 inet 10.10.14.43/23"), "")

    def test_profile_upload_uses_wsl_stdin_and_managed_mode(self):
        payload = b"client\nremote vpn.example.test 1194\n"
        with patch.object(harp_vpn, "_wsl", return_value=subprocess.CompletedProcess([], 0, b"", b"")) as run:
            path = harp_vpn.store_profile(config(), payload)
        self.assertTrue(path.startswith("/home/kali/.local/share/harp/vpn/htb-"))
        self.assertTrue(path.endswith(".ovpn"))
        self.assertEqual(run.call_args.kwargs["input_bytes"], payload)
        self.assertIn("O_NOFOLLOW", run.call_args.args[3])
        harp_vpn.validate_profile_ref(config(htb_ovpn_path=path))
        with self.assertRaises(ValueError):
            harp_vpn.validate_profile_ref(config(htb_ovpn_path="/tmp/other.ovpn"))
        with self.assertRaisesRegex(ValueError, "script"):
            harp_vpn.store_profile(config(), b"client\nscript-security 2\nup /tmp/run-me\n")

    def test_connect_uses_selected_profile_and_noninteractive_sudo(self):
        path = "/home/kali/.local/share/harp/vpn/htb-0123456789abcdef01234567.ovpn"
        with patch.object(harp_vpn, "status", side_effect=[
                {"connected": False, "detected_ip": ""},
                {"connected": True, "detected_ip": "10.10.14.42"}]), \
             patch.object(harp_vpn, "_wsl", return_value=subprocess.CompletedProcess([], 0, b"", b"")) as run:
            result = harp_vpn.connect(config(htb_ovpn_path=path))
        self.assertEqual(result["detected_ip"], "10.10.14.42")
        self.assertEqual(run.call_args.args[1:6], ("sudo", "-n", "--", "openvpn", "--config"))
        self.assertEqual(run.call_args.args[6], path)

    def test_session_uses_detected_ip_before_manual_fallback(self):
        draft = config(htb_vpn_ip="10.10.14.99")
        with patch.object(harp_vpn, "status", return_value={"detected_ip": "10.10.14.42"}):
            selected = harp_vpn.session_config(draft)
        self.assertEqual(selected["htb_vpn_ip"], "10.10.14.42")
        self.assertEqual(selected["htb_vpn_ip_source"], "wsl_tun0")
        self.assertEqual(draft["htb_vpn_ip"], "10.10.14.99")
        with patch.object(harp_vpn, "status", return_value={"detected_ip": ""}):
            selected = harp_vpn.session_config(draft)
        self.assertEqual(selected["htb_vpn_ip"], "10.10.14.99")
        self.assertEqual(selected["htb_vpn_ip_source"], "manual_wsl")
        with patch.object(harp_vpn, "status") as status:
            legacy = harp_vpn.session_config(config(htb_vpn_location="windows",
                                                    htb_vpn_ip="10.10.14.99"))
        status.assert_not_called()
        self.assertEqual(legacy["htb_vpn_ip"], "10.10.14.99")

    def test_new_wsl_config_defaults_to_kali_tunnel(self):
        cfg = json.loads(Path("harp.htb.example.json").read_text(encoding="utf-8"))
        cfg.pop("htb_vpn_location", None)
        cfg["target"] = "10.129.1.1"
        cfg["htb_vpn_ip"] = "10.10.14.99"  # legacy Windows adapter address
        with tempfile.TemporaryDirectory(dir=Path.cwd()) as temp:
            path = Path(temp) / "config.json"
            path.write_text(json.dumps(cfg), encoding="utf-8")
            loaded = harp.load_config(path, mode=None)
        self.assertEqual(loaded["htb_vpn_location"], "wsl")
        self.assertEqual(loaded["htb_vpn_ip"], "")

    def test_windows_listener_is_unavailable_for_wsl_tunnel(self):
        session = {"runtime": "wsl", "config": config(htb_vpn_ip="10.10.14.42")}
        with self.assertRaisesRegex(ValueError, "Kali WSL"):
            harp.callback_listener_action(Path("sample-run"), session,
                                          {"operation": "start", "port": 8000})

    def test_profile_upload_endpoint_passes_bytes_without_logging_them(self):
        content = b"client\nremote vpn.example.test 1194\n"
        handler = object.__new__(harp_web.HARPRequestHandler)
        handler.path = "/api/vpn/profile"
        handler.headers = {"Content-Type": "application/x-openvpn-profile",
                           "Content-Length": str(len(content))}
        handler.rfile = io.BytesIO(content)
        handler._authorized = Mock(return_value=True)
        handler._json = Mock()
        with patch.object(harp_web, "draft_config", return_value=config()), \
             patch.object(harp_web.harp_vpn, "store_profile", return_value="/home/kali/profile.ovpn") as store:
            handler.do_POST()
        store.assert_called_once_with(config(), content)
        self.assertEqual(handler._json.call_args.args[0], 200)
        self.assertNotIn(content.decode(), str(handler._json.call_args))


if __name__ == "__main__":
    unittest.main()
