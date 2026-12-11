"""Kali WSL VPN profile handling and callback address selection, without VPN access."""

import json
import io
from pathlib import Path
import subprocess
import tempfile
from types import SimpleNamespace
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


def vpn_command(path, executable="openvpn"):
    digest = Path(path).stem.removeprefix("htb-")
    return f"{executable} --config {path} --daemon --log /run/harp-htb-vpn-{digest}.log"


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
        digest = b"0123456789abcdef01234567" + b"0" * 40
        with patch.object(harp_vpn, "status", side_effect=[
                {"connected": False, "detected_ip": ""},
                {"connected": True, "detected_ip": "10.10.14.42"}]), \
             patch.object(harp_vpn, "_wsl", side_effect=[
                 subprocess.CompletedProcess([], 0, digest + b"  profile\n", b""),
                 subprocess.CompletedProcess([], 0, b"", b""),
                 subprocess.CompletedProcess([], 0, b"", b"")]) as run:
            result = harp_vpn.connect(config(htb_ovpn_path=path))
        self.assertEqual(result["detected_ip"], "10.10.14.42")
        self.assertEqual(run.call_args_list[0].args[1:3], ("sha256sum", path))
        self.assertEqual(run.call_args_list[1].args[1:4], ("sudo", "-n", "-v"))
        self.assertEqual(run.call_args.args[1:6], ("sudo", "-n", "--", "openvpn", "--config"))
        self.assertEqual(run.call_args.args[6], path)

    def test_password_required_requests_exact_root_approval(self):
        path = "/home/kali/.local/share/harp/vpn/htb-0123456789abcdef01234567.ovpn"
        digest = b"0123456789abcdef01234567" + b"0" * 40
        with patch.object(harp_vpn, "status", return_value={"connected": False, "detected_ip": ""}), \
             patch.object(harp_vpn, "_wsl", side_effect=[
                 subprocess.CompletedProcess([], 0, digest + b"  profile\n", b""),
                 subprocess.CompletedProcess([], 1, b"", b"sudo: a password is required")]) as run:
            with self.assertRaises(harp_vpn.VpnRootApprovalRequired) as error:
                harp_vpn.connect(config(htb_ovpn_path=path))
        self.assertEqual(error.exception.command, vpn_command(path))
        self.assertEqual(run.call_count, 2, "Do not attempt OpenVPN after sudo preflight fails")

    def test_approved_connection_runs_exact_command_as_wsl_root(self):
        path = "/home/kali/.local/share/harp/vpn/htb-0123456789abcdef01234567.ovpn"
        digest = b"0123456789abcdef01234567" + b"0" * 40
        with patch.object(harp_vpn, "status", side_effect=[
                {"connected": False, "detected_ip": ""},
                {"connected": True, "detected_ip": "10.10.14.42"}]), \
             patch.object(harp_vpn, "_wsl", side_effect=[
                 subprocess.CompletedProcess([], 0, digest + b"  profile\n", b""),
                 subprocess.CompletedProcess([], 0, b"", b"")]) as run:
            result = harp_vpn.connect(config(htb_ovpn_path=path), approved_command=vpn_command(path))
        self.assertEqual(result["detected_ip"], "10.10.14.42")
        self.assertEqual(run.call_args.args[1:], tuple(vpn_command(path).split()))
        self.assertTrue(run.call_args.kwargs["as_root"])

    def test_sudo_falls_back_when_openvpn_is_missing_by_name(self):
        path = "/home/kali/.local/share/harp/vpn/htb-0123456789abcdef01234567.ovpn"
        profile_hash = subprocess.CompletedProcess([], 0, b"0123456789abcdef01234567", b"")
        success = subprocess.CompletedProcess([], 0, b"", b"")
        missing = subprocess.CompletedProcess([], 1, b"", b"sudo: openvpn: command not found")
        with patch.object(harp_vpn, "status", side_effect=[
                {"connected": False}, {"connected": True}]), \
             patch.object(harp_vpn, "_wsl", side_effect=[
                 profile_hash, success, missing, success]) as run:
            result = harp_vpn.connect(config(htb_ovpn_path=path))
        self.assertTrue(result["connected"])
        self.assertEqual(run.call_args_list[-2].args[1:5], ("sudo", "-n", "--", "openvpn"))
        self.assertEqual(run.call_args.args[1:], ("sudo", "-n", "--",
                                                 *vpn_command(path, "/usr/sbin/openvpn").split()))

    def test_wsl_root_fallback_waits_for_exact_approval(self):
        path = "/home/kali/.local/share/harp/vpn/htb-0123456789abcdef01234567.ovpn"
        cfg = config(htb_ovpn_path=path)
        profile_hash = subprocess.CompletedProcess([], 0, b"0123456789abcdef01234567", b"")
        missing = subprocess.CompletedProcess(
            [], 1, b"", b"WSL ERROR: execvpe(openvpn) failed: No such file or directory")
        success = subprocess.CompletedProcess([], 0, b"", b"")
        with patch.object(harp_vpn, "status", side_effect=[
                {"connected": False}, {"connected": False}, {"connected": True}]), \
             patch.object(harp_vpn, "_wsl", side_effect=[
                 profile_hash, missing, profile_hash, success]) as run:
            with self.assertRaises(harp_vpn.VpnRootApprovalRequired) as approval:
                harp_vpn.connect(cfg, approved_command=vpn_command(path))
            self.assertEqual(run.call_count, 2)
            fallback = approval.exception.command
            self.assertEqual(fallback, vpn_command(path, "/usr/sbin/openvpn"))
            self.assertTrue(harp_vpn.connect(cfg, approved_command=fallback)["connected"])
        self.assertEqual(run.call_args.args[1:], tuple(fallback.split()))
        self.assertTrue(run.call_args.kwargs["as_root"])

    def test_modified_approval_is_rejected_before_root_execution(self):
        path = "/home/kali/.local/share/harp/vpn/htb-0123456789abcdef01234567.ovpn"
        profile_hash = subprocess.CompletedProcess([], 0, b"0123456789abcdef01234567", b"")
        with patch.object(harp_vpn, "status", return_value={"connected": False}), \
             patch.object(harp_vpn, "_wsl", return_value=profile_hash) as run:
            with self.assertRaisesRegex(ValueError, "approved OpenVPN command changed"):
                harp_vpn.connect(config(htb_ovpn_path=path),
                                 approved_command=vpn_command(path) + " --version")
        run.assert_called_once_with(config(htb_ovpn_path=path), "sha256sum", path, timeout=10)

    def test_changed_profile_is_rejected_before_root_execution(self):
        path = "/home/kali/.local/share/harp/vpn/htb-0123456789abcdef01234567.ovpn"
        with patch.object(harp_vpn, "status", return_value={"connected": False}), \
             patch.object(harp_vpn, "_wsl", return_value=subprocess.CompletedProcess(
                 [], 0, b"abcdef0123456789abcdef01  profile\n", b"")) as run:
            with self.assertRaisesRegex(RuntimeError, "missing or changed"):
                harp_vpn.connect(config(htb_ovpn_path=path), approved_command=vpn_command(path))
        self.assertEqual(run.call_count, 1)

    def test_root_startup_failure_reports_stderr_instead_of_missing_log(self):
        path = "/home/kali/.local/share/harp/vpn/htb-0123456789abcdef01234567.ovpn"
        digest = b"0123456789abcdef01234567" + b"0" * 40
        with patch.object(harp_vpn, "status", return_value={"connected": False}), \
             patch.object(harp_vpn, "_wsl", side_effect=[
                 subprocess.CompletedProcess([], 0, digest + b"  profile\n", b""),
                 subprocess.CompletedProcess([], 1, b"", b"Options error: bad parameter\n")]):
            with self.assertRaisesRegex(RuntimeError, "Options error: bad parameter"):
                harp_vpn.connect(config(htb_ovpn_path=path), approved_command=vpn_command(path))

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

    def test_connect_endpoint_requests_approval_and_rechecks_profile(self):
        path = "/home/kali/.local/share/harp/vpn/htb-0123456789abcdef01234567.ovpn"
        handler = object.__new__(harp_web.HARPRequestHandler)
        handler.path = "/api/vpn/connect"
        handler.server = SimpleNamespace(state=object())
        handler._authorized = Mock(return_value=True)
        handler._body = Mock(return_value={})
        handler._json = Mock()
        with patch.object(harp_web, "draft_config", return_value=config(htb_ovpn_path=path)), \
             patch.object(harp_web.harp_vpn, "connect",
                          side_effect=harp_vpn.VpnRootApprovalRequired(vpn_command(path))) as connect:
            handler.do_POST()
        connect.assert_called_once_with(config(htb_ovpn_path=path), approved_command=None)
        self.assertEqual(handler._json.call_args.args[0], 200)
        self.assertEqual(handler._json.call_args.args[1],
                         {"approval_required": True, "profile": path, "command": vpn_command(path)})

        handler._body = Mock(return_value={"root_approved": True, "profile": path, "command": vpn_command(path)})
        fallback = vpn_command(path, "/usr/sbin/openvpn")
        with patch.object(harp_web, "draft_config", return_value=config(htb_ovpn_path=path)), \
             patch.object(harp_web.harp_vpn, "connect",
                          side_effect=harp_vpn.VpnRootApprovalRequired(fallback)) as connect:
            handler.do_POST()
        connect.assert_called_once_with(config(htb_ovpn_path=path), approved_command=vpn_command(path))
        self.assertEqual(handler._json.call_args.args[1],
                         {"approval_required": True, "profile": path, "command": fallback})

        handler._body = Mock(return_value={"root_approved": True, "profile": "/wrong/profile.ovpn",
                                           "command": fallback})
        handler._json.reset_mock()
        with patch.object(harp_web, "draft_config", return_value=config(htb_ovpn_path=path)), \
             patch.object(harp_web.harp_vpn, "connect") as connect:
            handler.do_POST()
        connect.assert_not_called()
        self.assertEqual(handler._json.call_args.args[0], 400)


if __name__ == "__main__":
    unittest.main()
