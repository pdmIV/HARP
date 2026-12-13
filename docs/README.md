# HARP documentation

Use the [Recorded Sessions Picker](running-sessions.md#recorded-sessions-picker) to review an existing run. For a new installation, start with [Setup](setup.md).

The supported model providers are Z.AI, NVIDIA NIM, and OpenAI. The application uses those APIs directly and has no external MCP interface. References to Codex and Unsloth in older recordings and settings describe previous configurations.

## Installation and configuration

| Guide | What it covers |
| --- | --- |
| [Setup](setup.md) | Windows with Kali WSL and native Kali Linux |
| [Package installation and releases](packaging.md) | The `harp-ai` launcher, upgrades, and [saved data locations](packaging.md#terminal-commands-and-saved-data) |
| [Dependencies](dependencies.md) | Background checks, cached results, and the installation dialog |
| [Configuration](configuration.md) | Models, API keys, appearance, limits, and pricing |
| [Host protection](host-protection.md) | Runtime permissions, approvals, and persistent workspaces |

## Reviewing and moving data

| Task | Where to look |
| --- | --- |
| Find a session or interpret a status indicator | [Dashboard navigation](running-sessions.md#dashboard-navigation) and [session picker](running-sessions.md#recorded-sessions-picker) |
| Review saved events in order | [Replay controls](running-sessions.md#replay-a-saved-session) and [image evidence](image-evidence.md) |
| Understand a cost estimate | [Pricing for saved sessions](configuration.md#prices-entered-after-a-session) and [Hybrid comparisons](configuration.md#hybrid-cost-comparison) |
| Back up preferences or move a recording | [Settings snapshots](settings-snapshots.md) for configuration JSON, [session archives](running-sessions.md#portable-session-archives) for a finished run and its evidence |
| Check what happened after a crash | [Recovery after a host interruption](running-sessions.md#recovery-after-a-host-interruption) |

## Research and reference

- [Evaluation and limitations](evaluation.md) covers recorded results, timing, and measurement limits. See also the [Cicada case study](case-studies/cicada-2026-11-07/README.md).
- [Capability planning](capability-planning.md), [web research](web-research.md), [local Exploit-DB PoC lookup](exploit-db.md), and [CVE API validation](cve-api-validation.md) describe how HARP records evidence and evaluates research results.
- [Whippet integration](whippet.md) and [managed batch queries](whippet-batch.md) document the optional integration.
- [Versioning](versioning.md) distinguishes application releases from archive formats. The [changelog](../CHANGELOG.md) lists release changes.
