# Install dependencies

Installed packages expose the same installer as `harp-ai deps`. For example,
use `sudo -v` then `harp-ai deps --runtime native` on Kali, or
`harp-ai deps --runtime wsl --distro kali-linux --user kali` on Windows.
See [package installation](packaging.md) for pipx setup and distribution builds.

## Native Kali Linux

For a source checkout, run setup as your ordinary user from a Kali terminal in the repository root.

```bash
sudo -v
python3 scripts/install_dependencies.py --runtime native
python3 scripts/install_dependencies.py --runtime native --check
```

Native terminal setup elevates only apt with noninteractive sudo after `sudo -v`, then installs pipx tools as the current user. The dashboard instead uses Kali's system authentication dialog (polkit) for the apt stage, so the password never passes through HARP's web page. If no system dialog is available, use the terminal commands above. Open a new login shell afterward. No hypervisor-specific configuration is required. See [native Kali setup](setup.md#native-kali-linux).

## Dashboard checks

The command center checks the saved Kali runtime in the background without contacting lab targets. Save runtime changes in **Configuration** first. If the dashboard reports missing tools or cannot reach Kali, open the warning to review the details. **Recheck** requests a fresh check after you make changes outside HARP.

On restart, HARP can reuse a saved result that matches the runtime, WSL distribution and user where applicable, and the versions of the check and installer scripts. It accepts a **ready** result less than 12 hours old or a **warning** less than five minutes old. A missing, unreadable, or outdated cache triggers a background check. The file is `.dependency-check-cache.json` in the [HARP data directory](packaging.md#terminal-commands-and-saved-data).

Choose **Install dependencies** to watch the installer output. The pane reports success only after installation and offline verification pass. Click **Done** to close it. HARP blocks installation during active sessions and blocks new sessions during installation.

## Existing Kali WSL

For a Windows source checkout, install Python 3.10 or newer and prepare Kali WSL. Run the following command in PowerShell from the repository root. HARP uses the Python standard library on the host.

Use the exact distribution and nonroot user you will select in HARP:

```powershell
python scripts/install_dependencies.py --runtime wsl --distro kali-linux --user kali
```

Replace both names if your installation differs. The wrapper installs apt
packages as root in that distribution, then installs Python tools with pipx as
the selected user. It does not change the default distribution or install tools
on Windows. It adds `~/.local/bin` to that user's `.profile`, which HARP's login
shell reads. No root password prompt is needed through the WSL wrapper.

## Included tools

| Tools | Purpose |
| --- | --- |
| Whippet with its `analysis` extra | AD graph queries, batch protocol, NetworkX ranked paths |
| `bloodhound-ce` | BloodHound-compatible collection through `bloodhound-ce-python` |
| `certipy-ad` | AD CS collection/assessment through `certipy` |
| Nmap, NetExec, Impacket, SMB/LDAP/DNS tools, enum4linux-ng, Evil-WinRM | Reconnaissance and Windows/AD lab work |
| curl, WhatWeb, Gobuster, SSH, netcat, coreutils | Existing service/terminal workflows |
| Python, venv, pipx, Git, certificates | Isolated tool installation |

Whippet, BloodHound CE's collector and Certipy have separate pipx environments.
They are not imported into HARP's Python environment. Installation needs Internet
access to Kali repositories, GitHub and Python package indexes. Re-running
updates/reinstalls Whippet without touching HARP session data. An existing
`bloodhound-ce-python` or `bloodhound-python` collector and an existing
`certipy-ad` or `certipy` executable are reused. Missing collectors are installed
through pipx. The checks and models receive the detected executable names.

`bloodhound-python` is the legacy collector, with its own flags and output
coverage. It is accepted for Whippet-compatible legacy collection rather than
treated as the CE executable. `certipy-ad` is preferred when both Certipy command
names are present. `enum4linux` is a different legacy tool; the installer still
provides and checks `enum4linux-ng` separately.
The oracle, proxy and Codex guidance explicitly prefer `enum4linux-ng` whenever
available, even when both tools are installed. Legacy `enum4linux` is a fallback
for missing NG or an observed limitation, with the reason stated. This preference
does not cause HARP to repeat completed reconnaissance.

Whippet defaults to its `main` branch. Select a reviewed commit/tag for repeatable
experiments:

```powershell
python scripts/install_dependencies.py --runtime wsl --distro kali-linux --user kali --whippet-ref COMMIT_OR_TAG
```

Apt and other Python dependencies track their
repositories/indexes; this is not a fully locked environment.

## Offline verification

Both installation paths finish with checks for required executables, a synthetic
Whippet batch handshake/query, a NetworkX ranked-path query, and collector help
commands. No lab target is contacted. Verify again without installing/downloading:

```powershell
python scripts/install_dependencies.py --runtime wsl --distro kali-linux --user kali --check
```

For direct use inside Kali, run `bash scripts/install-dependencies.sh` as the configured
session user. It uses sudo only for apt. Add `--check` for offline verification.

The scripts do not provision WSL, a VPN, or API keys.
Restart HARP after installation and select the same runtime/distribution/user.
