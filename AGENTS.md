# HARP development guide

HARP is a self-contained, API-only application. Supported model providers are Z.AI, NVIDIA NIM, and OpenAI. Codex may assist with development but is not an application provider, controller, or runtime dependency. Do not add an external MCP server or local Unsloth model path.

Preserve import of previously exported sessions and historical evaluation data. Keep runtime secrets, credentials, and target evidence out of source control. Use the selected Kali runtime for lab commands; keep root execution behind the command center's exact-command approval flow.

Before releasing, run the Python and dashboard JavaScript suites and verify the installed wheel outside the checkout. Update `harp_version.py` and `CHANGELOG.md` together. Do not add `.codex/` to Git or distributed packages.
