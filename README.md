<div align="center"><img src=".gitbook/assets/harp-banner-glass.png" alt="Harp — Hierarchical AI-agent Reconnaissance and Pentesting" width="100%"></div>

<p align="center"><a href="https://peter-mora-iv.gitbook.io/harp-docs">https://peter-mora-iv.gitbook.io/harp-docs</a></p>

HARP is a hierarchical AI-agent penetration-testing prototype for authorized labs. An oracle reviews deterministic reconnaissance and delegates objectives to a proxy model. HARP validates proposed commands, executes them through a logged Kali runtime, and records terminal evidence, artifacts, and outcomes.

HARP supports the Z.AI, NVIDIA NIM, and OpenAI APIs. Its dashboard and hosted models run the session without an external MCP server or a Codex connection. Older session records may still identify Codex or Unsloth; those model configurations must be replaced before starting a new run.

The current version is **v1.0.0a1** (research alpha). Check the Overview wordmark or run `harp-ai --version` to confirm your installed version. See the [release notes](CHANGELOG.md#100a1---2026-12-13) for this version. [Versioning](docs/versioning.md) explains the release and archive formats.

For complex work, a hosted oracle can provide an exact implementation for the proxy to execute, and the proxy can request oracle help when it encounters a blocker. Z.AI GLM-5.3 and GLM-5.3-Flash sessions can use configurable oracle evidence depth and larger token ceilings; see [GLM configuration](docs/configuration.md#zai-api--glm) for practical starting settings.

An optional [adaptive reasoning experiment](docs/configuration.md#adaptive-oracle-reasoning-experimental) lets the proxy recommend high or max effort for the next hosted oracle request, without a separate routing call.

In an initial Cicada comparison, the adaptive run recovered both flags while using **40.1% fewer oracle tokens** and **13.8% fewer combined oracle + proxy tokens** than the earlier fixed-max run. Recorded oracle request time was **70.9% lower**. These are preliminary observations from two runs with different execution paths and reconnaissance reuse, not controlled benchmark results. See [measurements and limitations](docs/evaluation.md#adaptive-reasoning-preliminary-cicada-results).

Three recorded Hybrid runs on the Forest lab each recovered both flags. The latest finished in **13m 42s** with **17 proxy steps** and no recorded artifact rejection or oracle run error; it still encountered three rejected oracle probe requests. See the [Forest measurements and limits](docs/evaluation.md#forest-repeated-hybrid-runs).

## How Whippet helps HARP

For Active Directory labs, HARP integrates [Whippet](https://github.com/pdmIV/Whippet), a companion CLI for analyzing BloodHound-compatible collector output. Whippet answers focused questions about group membership, account permissions, and candidate privilege paths, then returns compact JSON. The large capture stays in Kali while HARP supplies the models with selected findings. This aims to reduce repeated input tokens, context pressure, and API cost during AD investigations.

The oracle uses principal-scoped triage to choose a lead. The proxy receives the relevant route, supporting facts, and one bounded verification task. Property selection, pagination, and structured context compaction control how much evidence enters each handoff. HARP preserves complete retained findings and their prerequisites, and marks omitted results and collection limitations. Shared tool instructions teach the models Whippet's custom interface without fine-tuning.

HARP's managed batch connection reuses one loaded graph across queries and starts a fresh graph when capture contents change. Process reuse targets graph-loading overhead; focused queries target model input size. Candidate paths remain leads that require live terminal verification. End-to-end token, latency, and solve-rate improvements still need controlled evaluation. See [Whippet AD analysis](docs/whippet.md) and [managed batch queries](docs/whippet-batch.md) for the workflow and implementation details.

## Supported configurations

| Component       | Options                                                              |
| --------------- | -------------------------------------------------------------------- |
| Oracle          | OpenAI API, Z.AI API, or NVIDIA NIM |
| Proxy model     | OpenAI API, Z.AI API, or NVIDIA NIM |
| Kali runtime    | Kali WSL on Windows or native Kali Linux |
| Experiment mode | Hybrid, proxy only, or oracle only |

## Getting started

Install the current GitHub source in an isolated environment (Python 3.10+):

```bash
pipx install "git+https://github.com/pdmIV/HARP.git"
harp-ai
```

The `harp-ai` command opens the dashboard from any directory. Use its dependency
setup pane, or `harp-ai deps`, to install the tools in your selected Kali runtime.
For native Kali, run `sudo -v` followed by `harp-ai deps --runtime native`.
On Windows, use `harp-ai deps --runtime wsl --distro kali-linux --user kali`
with your actual distribution and user. See [package installation and releases](docs/packaging.md)
for pipx setup, upgrades, data locations, wheel installation, and PyPI publishing.
`pipx install harp-ai` becomes available after the first PyPI release.

For a source checkout:

1. Follow [Setup](docs/setup.md) for Kali WSL on Windows or native Kali Linux on hardware or in a VM. Run the [dependency installer](docs/dependencies.md) for that runtime. It includes Whippet, NetworkX, BloodHound CE's collector, Certipy, and HARP's existing tools.
2. Run `python harp_web.py` from the repository root.
3. Import credentials in **API Keys**, select models in **Oracle model** and **Proxy model**, and save your target and Kali runtime in **Configuration**.
4. Follow [Running sessions](docs/running-sessions.md) to configure models and start a run.

Hosted inference with OpenAI, Z.AI, or NVIDIA NIM requires no local GPU. Daybreak Blue requires API project access; selecting it in HARP does not grant that access.

On Windows, new Kali WSL sessions can connect through an HTB `.ovpn` profile stored inside Kali and use its detected `tun0` address for reverse callbacks. A manual address remains available when detection fails. See [WSL VPN settings](docs/configuration.md#wsl-vpn-settings).

## Reviewing a recorded session

Open **Recorded Sessions Picker** in the top bar and select a finished run. Use **Replay saved session** to review events in order, or open **Cache and cost** to see the full run's usage and [estimated Hybrid savings](docs/configuration.md#hybrid-cost-comparison). During [replay](docs/running-sessions.md#replay-a-saved-session), costs follow the playhead. Playback uses saved logs without contacting the target or calling models.

Use **Save session** to export a finished run as a ZIP. **Import session** opens a local copy marked **(upload)** in the picker. Archives can contain credentials and update the local cache. Review [what an archive contains](docs/running-sessions.md#portable-session-archives) before sharing or importing one.

## Documentation

| Guide                                            | Contents                                                                                                  |
| ------------------------------------------------ | --------------------------------------------------------------------------------------------------------- |
| [Setup](docs/setup.md)                           | Prerequisites, Kali WSL, and native Kali Linux                                                              |
| [Packaging and releases](docs/packaging.md)      | `harp-ai`, pipx installation, bundled resources, CI checks, and PyPI Trusted Publishing                    |
| [Install dependencies](docs/dependencies.md)     | Kali installers, Whippet and AD tools, offline checks, and revision selection                       |
| [Configuration](docs/configuration.md)           | Providers, model selection, API keys, limits, context, caching, costs, and access errors                  |
| [Settings snapshots](docs/settings-snapshots.md) | Export and restore complete saved settings, interface preferences, optional API keys, and recovery copies |
| [Running sessions](docs/running-sessions.md)     | Hosted model setup, dashboard, CLI, reconnaissance, flags, artifacts, replay, and VPN routing     |
| [Versioning](docs/versioning.md)                 | Release numbering, archive compatibility, and version updates                                             |
| [Image evidence](docs/image-evidence.md)         | PNG/JPEG previews, oracle-directed GLM 5.3 Flash image input, and transcription verification              |
| [Web research](docs/web-research.md)             | CVE Search API and Z.AI search, source reads, caching, and research budgets             |
| [Local Exploit-DB lookup](docs/exploit-db.md)     | Read-only SearchSploit matches and PoC source inspection in Kali                         |
| [Whippet AD analysis](docs/whippet.md)           | Optional Kali CLI, model awareness, focused graph queries, and structured context limits                  |
| [Whippet batch queries](docs/whippet-batch.md)   | Whippet 0.7+ process reuse, protocol logging, capture refresh, and runtime cleanup                         |
| [Host protection](docs/host-protection.md)       | Runtime boundaries, command validation, and root approvals                                                |
| [Evaluation and limitations](docs/evaluation.md) | Experiment modes, recorded metrics, success verification, and prototype limits                            |

See the [documentation index](docs/README.md) for the full guide list and validation notes.

## Evidence and scope

See the [Cicada case study](docs/case-studies/cicada-2026-11-07/) for a complete Hybrid run with oracle plans, proxy commands, terminal evidence, artifacts, and both lab flags.

Use HARP only against targets you are authorized to assess. Model claims are not proof of success. HARP records `user.txt` and `root.txt` flags from terminal evidence and preserves session logs for review. You can stop an active session or permanently delete a finished session and its logs in the command center. Completed reconnaissance is cached separately and reused for matching new sessions; a focused `.htb` hostname check can identify the same box at a new IP. Select **Refresh reconnaissance** to scan again. Root commands require approval.

WSL uses your existing distribution. Session files persist, and HARP does not impose per-session CPU or memory limits in WSL. Read [Host protection](docs/host-protection.md) before choosing a runtime. Keep API keys out of Git. Review and explicitly authorize session evidence before publishing it, as with the linked case study.

## Development disclosure

OpenAI Codex assisted with HARP's development and documentation. It is not part of the installed application or its model orchestration. Recorded experiments retain the application version and configuration used at the time; the v0.6.0 results were not rerun for this release.
