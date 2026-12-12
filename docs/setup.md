# Setup

For installation without a checkout, see [package installation](packaging.md).
The installed `harp-ai` command launches the dashboard from any directory;
`harp-ai deps` runs the same dependency setup described below.

[Home](../README.md) · [Setup](setup.md) · [Configuration](configuration.md) · [Running sessions](running-sessions.md) · [Host protection](host-protection.md) · [Evaluation](evaluation.md)

The dashboard defaults to Kali WSL on Windows and native Kali on Linux. Existing settings keep their saved runtime. HARP uses the Python standard library and hosted APIs for inference.

For dashboard startup checks, see [cached dependency results](dependencies.md#dashboard-checks).

## Existing Kali WSL

First run the [dependency installer](dependencies.md) for your selected runtime.
It installs Whippet with NetworkX, BloodHound CE's collector, Certipy, and the
existing Kali tools, then verifies them offline. For example, from PowerShell:

```powershell
python scripts/install_dependencies.py --runtime wsl --distro kali-linux --user kali
```

Replace the distribution and user with the exact values configured below.

For the existing Kali WSL runtime, select **Kali WSL (Windows)** in Configuration, set the distribution and user (default `kali-linux` and `kali`), then click **Save configuration**. HARP checks for `nmap`, `nxc`, `timeout`, and `python3` before starting. HARP uses TCP connect scans there so nonroot Kali can perform deterministic reconnaissance. Document capture accepts files in the session workspace shown in the session record.

## Native Kali Linux

Run HARP inside Kali as your ordinary nonroot user. Clone the repository there, then run these commands from its root:

```bash
sudo -v
python3 scripts/install_dependencies.py --runtime native
python3 scripts/install_dependencies.py --runtime native --check
python3 harp_web.py
```

The terminal installer elevates only the apt stage with `sudo -n`; Python tools are installed with pipx as your current user. The dashboard's **Install dependencies** button uses Kali's system authentication dialog for apt instead. Enter your administrator password in that system dialog; HARP never asks for it in the web page. If a system dialog is unavailable, run setup from your Kali terminal as shown above. Open a new login shell after installation so pipx tools are on PATH.

In **Configuration**, select **Native Kali Linux** and set the exact authorized target IP. A fresh Linux dashboard already selects this runtime. For headless configuration, copy `harp.native.example.json` to `harp.json`, replace the target placeholder, and configure your models.

Connect the HTB VPN inside Kali, or supply another working route from Kali to the target. Native mode leaves the hypervisor, VM adapter, and VPN configuration to you. The dashboard VPN profile controls are specific to WSL. Run the browser and MCP server inside the same Kali environment. For Codex MCP, use `python3` and the absolute Linux path to `harp_mcp.py`; Windows executable paths do not apply. Keep the dashboard bound to loopback.

Commands run in `~/.local/share/harp/runs/<runtime-session>/`. Images, documents, Whippet captures, and managed batch queries use that workspace. HARP logs commands through the same terminal interface, uses nonroot Nmap TCP connect scans, and preserves files when the session finishes. Native mode does not invoke WSL or delete your VM.

Root commands still require the exact-command HARP approvals. Approved native commands use `sudo -n` and fail if local sudo authorization is unavailable. HARP never prompts for, stores, or pipes your sudo password. Do not launch the whole application with sudo. Native mode runs with your user's host permissions, not a filesystem sandbox, so use a dedicated lab VM where appropriate.

API keys can be imported in the dashboard or provided as environment variables. Windows imports use DPAPI. On Linux, imports are stored unencrypted in owner-only mode-600 files under a mode-700 `.secrets` directory. Windows encrypted key files cannot be transferred to Linux; reimport them. Session evidence may contain recovered secrets, so protect the repository and session workspace as well.

## Optional MCP access

For optional MCP access, configure Codex using the [MCP settings example](packaging.md#terminal-commands-and-saved-data), then restart it to load your local configuration. `.codex/` is ignored by Git; each operator supplies their own executable and workspace paths. `codex mcp get harp` shows whether the server is enabled. The MCP adapter uses only Python's standard library.

Codex can then call `launch_control_center`, `wait_for_session`, `inspect_session`, `terminal`, `delegate_local`, `mark_success`, and `finish_session`. `start_session` remains available for an explicitly requested headless run.

## Launch the command center

```powershell
python harp_web.py
```

Import credentials in **API Keys**, choose the planner in **Oracle model**, configure the worker in **Proxy model**, and set the runtime and authorized target in **Configuration**. See [running sessions](running-sessions.md) for the first run.

## References

- [Codex MCP configuration](https://learn.chatgpt.com/docs/extend/mcp)
