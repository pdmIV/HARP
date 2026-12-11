"""Operator-selected HTB OpenVPN profile and tun0 discovery for Kali WSL.

Profile bytes are sent directly to the selected WSL user through stdin. HARP
never writes the profile to the Windows checkout or returns its contents.
"""

from __future__ import annotations

import hashlib
import ipaddress
import os
import re
import subprocess
import time


MAX_PROFILE_BYTES = 128 * 1024
_EXECUTING_DIRECTIVES = {"plugin", "script-security", "up", "down", "route-up", "route-pre-down",
                         "ipchange", "learn-address", "tls-verify", "auth-user-pass-verify",
                         "client-connect", "client-disconnect", "management", "config"}
_WRITE_PROFILE = (
    "import os,pathlib,sys; p=pathlib.Path(sys.argv[1]); "
    "os.umask(0o077); p.parent.mkdir(mode=0o700,parents=True,exist_ok=True); "
    "fd=os.open(p,os.O_WRONLY|os.O_CREAT|os.O_TRUNC|os.O_NOFOLLOW,0o600); "
    "os.fchmod(fd,0o600); data=sys.stdin.buffer.read(); "
    "f=os.fdopen(fd,'wb'); f.write(data); f.close()"
)


class VpnRootApprovalRequired(RuntimeError):
    def __init__(self, command: str):
        super().__init__("Review the OpenVPN command to start it as WSL root.")
        self.command = command


def _identity(cfg: dict) -> tuple[str, str]:
    if cfg.get("runtime") != "wsl":
        raise ValueError("The managed VPN profile requires the Kali WSL runtime")
    distro = cfg.get("wsl_distro", "kali-linux")
    user = cfg.get("wsl_user", "kali")
    if any(not isinstance(value, str) or not re.fullmatch(r"[A-Za-z0-9_.-]{1,64}", value)
           for value in (distro, user)):
        raise ValueError("Choose a valid WSL distribution and user")
    return distro, user


def _wsl(cfg: dict, *args: str, input_bytes: bytes | None = None,
         timeout: int = 20, as_root: bool = False) -> subprocess.CompletedProcess:
    distro, user = _identity(cfg)
    if os.name != "nt":
        raise RuntimeError("Kali WSL VPN control is available only when HARP runs on Windows")
    try:
        return subprocess.run(["wsl.exe", "--distribution", distro, "--user", "root" if as_root else user,
                               "--exec", *args], input=input_bytes,
                              capture_output=True, timeout=timeout)
    except (FileNotFoundError, subprocess.TimeoutExpired) as error:
        raise RuntimeError("Kali WSL did not respond to the VPN request") from error


def profile_path(cfg: dict, content: bytes) -> str:
    _distro, user = _identity(cfg)
    digest = hashlib.sha256(content).hexdigest()[:24]
    return f"/home/{user}/.local/share/harp/vpn/htb-{digest}.ovpn"


def validate_profile_ref(cfg: dict) -> None:
    path = cfg.get("htb_ovpn_path", "")
    if not isinstance(path, str):
        raise ValueError("HTB OpenVPN profile path must be text")
    if not path:
        return
    _distro, user = _identity(cfg)
    prefix = f"/home/{user}/.local/share/harp/vpn/"
    if not path.startswith(prefix) or not re.fullmatch(r"htb-[0-9a-f]{24}\.ovpn", path[len(prefix):]):
        raise ValueError("Select a managed HTB .ovpn file for the chosen Kali WSL user")


def store_profile(cfg: dict, content: bytes) -> str:
    if cfg.get("htb_vpn_location") != "wsl":
        raise ValueError("Choose Kali WSL as the VPN location before selecting a profile")
    if not 0 < len(content) <= MAX_PROFILE_BYTES or b"\x00" in content:
        raise ValueError("Choose a text .ovpn profile smaller than 128 KiB")
    try:
        text = content.decode("utf-8")
    except UnicodeDecodeError as error:
        raise ValueError("The .ovpn profile must be UTF-8 text") from error
    inline_block = False
    for line in text.splitlines():
        stripped = line.strip()
        if re.fullmatch(r"<[a-z-]+>", stripped, re.I):
            inline_block = True
            continue
        if re.fullmatch(r"</[a-z-]+>", stripped, re.I):
            inline_block = False
            continue
        if inline_block or not stripped or stripped.startswith(("#", ";")):
            continue
        directive = stripped.split(None, 1)[0].lower().removeprefix("--")
        if directive in _EXECUTING_DIRECTIVES:
            raise ValueError("This profile contains a script or nested configuration directive; "
                             "review and start it manually in Kali WSL")
    path = profile_path(cfg, content)
    result = _wsl(cfg, "python3", "-c", _WRITE_PROFILE, path,
                  input_bytes=content, timeout=20)
    if result.returncode:
        raise RuntimeError("Could not store the profile in Kali WSL; check the selected distribution and user")
    return path


def parse_tun0(output: str) -> str:
    addresses = []
    for match in re.finditer(r"\binet\s+((?:\d{1,3}\.){3}\d{1,3})/\d{1,2}\b", output):
        try:
            address = ipaddress.IPv4Address(match.group(1))
        except ipaddress.AddressValueError:
            continue
        if not (address.is_loopback or address.is_link_local or address.is_multicast or
                address.is_unspecified or address.is_reserved):
            addresses.append(str(address))
    return addresses[0] if len(set(addresses)) == 1 else ""


def status(cfg: dict) -> dict:
    result = _wsl(cfg, "ip", "-4", "-o", "addr", "show", "dev", "tun0", timeout=10)
    address = parse_tun0(result.stdout.decode("utf-8", "replace")) if result.returncode == 0 else ""
    return {"connected": bool(address), "detected_ip": address, "interface": "tun0",
            "detail": "Kali WSL tun0 has an IPv4 address" if address else
                      "No unique IPv4 address was found on Kali WSL tun0"}


def connect(cfg: dict, *, approved_command: str | None = None) -> dict:
    """Start only the selected managed profile after a user-initiated action."""
    if cfg.get("htb_vpn_location") != "wsl":
        raise ValueError("Select Kali WSL as the VPN location")
    validate_profile_ref(cfg)
    path = cfg.get("htb_ovpn_path", "")
    if not path:
        raise ValueError("Select an HTB .ovpn profile first")
    current = status(cfg)
    if current["connected"]:
        return current
    digest = path.rsplit("htb-", 1)[-1].removesuffix(".ovpn")
    log_path = f"/run/harp-htb-vpn-{digest}.log"
    profile_hash = _wsl(cfg, "sha256sum", path, timeout=10)
    if (profile_hash.returncode or
            not profile_hash.stdout.decode("ascii", "replace").startswith(digest)):
        raise RuntimeError("The stored OpenVPN profile is missing or changed; select and store it again")
    arguments = ("--config", path, "--daemon", "--log", log_path)
    command = ("openvpn", *arguments)
    fallback = ("/usr/sbin/openvpn", *arguments)
    if approved_command is None:
        sudo_check = _wsl(cfg, "sudo", "-n", "-v", timeout=10)
        if sudo_check.returncode:
            raise VpnRootApprovalRequired(" ".join(command))
        result = _wsl(cfg, "sudo", "-n", "--", *command, timeout=25)
        if result.returncode and b"sudo: openvpn: command not found" in result.stderr.lower():
            command = fallback
            result = _wsl(cfg, "sudo", "-n", "--", *command, timeout=25)
    else:
        if approved_command == " ".join(fallback):
            command = fallback
        elif approved_command != " ".join(command):
            raise ValueError("The approved OpenVPN command changed; review the command again")
        result = _wsl(cfg, *command, as_root=True, timeout=25)
        if (result.returncode and command != fallback
                and b"execvpe(openvpn) failed: no such file or directory" in result.stderr.lower()):
            raise VpnRootApprovalRequired(" ".join(fallback))
    if result.returncode:
        stderr = result.stderr.decode("utf-8", "replace")
        detail = stderr.lower()
        if approved_command is None and ("password is required" in detail or "a terminal is required" in detail):
            raise VpnRootApprovalRequired(" ".join(command))
        diagnostic = next((line.strip() for line in stderr.splitlines()
                           if any(term in line.lower() for term in ("error", "fail", "denied", "not found"))), "")
        diagnostic = re.sub(r"[\x00-\x1f\x7f]", " ", diagnostic)[:240]
        reason = f" {diagnostic}" if diagnostic else f" Exit code {result.returncode}."
        raise RuntimeError("OpenVPN could not start in Kali WSL." + reason +
                           " Check the Kali log with sudo at " + log_path)
    for _ in range(15):
        current = status(cfg)
        if current["connected"]:
            return current
        time.sleep(1)
    raise RuntimeError("OpenVPN started but tun0 has no IPv4 address yet; inspect " + log_path)


def session_config(cfg: dict) -> dict:
    """Snapshot the effective callback IP at startup without changing the draft."""
    result = dict(cfg)
    location = cfg.get("htb_vpn_location", "wsl" if cfg.get("runtime") == "wsl" else "windows")
    result["htb_vpn_location"] = location
    if cfg.get("runtime") == "wsl" and location == "wsl":
        if cfg.get("htb_ovpn_path"):
            try:
                connect(cfg)
            except VpnRootApprovalRequired as error:
                raise RuntimeError("Connect VPN in Configuration and approve the exact WSL root command "
                                   "before starting a session") from error
        found = status(cfg)["detected_ip"]
        result["htb_vpn_ip"] = found or cfg.get("htb_vpn_ip", "")
        result["htb_vpn_ip_source"] = "wsl_tun0" if found else "manual_wsl" if result["htb_vpn_ip"] else "unavailable"
    else:
        result["htb_vpn_ip_source"] = "manual"
    return result
