# Evaluation and limitations

[Home](../README.md) · [Setup](setup.md) · [Configuration](configuration.md) · [Running sessions](running-sessions.md) · [Host protection](host-protection.md) · [Evaluation](evaluation.md)

Run the same target snapshot and objective under three modes:

| Mode | Tactical controller | Tool access |
| --- | --- | --- |
| `oracle-only` | Selected hosted oracle | Direct logged Kali commands; proxy delegation disabled |
| `local-only` | Selected proxy model | Starts automatically after reconnaissance; logged proxy commands and approved root requests |
| `hybrid` | Selected oracle delegates and reviews | Oracle and proxy terminal paths |

The deterministic scan is identical in all modes. Record the provider, model ID, reasoning settings, and whether each run reused saved data. Hold the time limit, command limit, context budget, and starting target state constant across comparable runs. Repeat each target and mode, and record target OS, difficulty, and a predeclared success criterion. Verify success outside the model's self report, then call `mark_success` immediately with a short evidence description or a hash. `finish_session` stops the clock and closes managed helpers. The Kali installation and session workspace remain on disk. `mark_human_intervention` is for tactical hints only; approving a root command does not trigger it.

Kali commands run as the selected nonroot user. Nmap scan behavior depends on that user's permissions and the selected Kali runtime.

Each session stores elapsed time, wall time to verified success, active time to success excluding command-review waiting, review wait time, success before human tactical intervention, proxy input and output tokens reported by the selected provider, model latency, proxy step count, oracle action count, and root approval count. `python harp.py report` prints one JSON record per run. A command review does not consume a proxy step or count as tactical human help. Use active time when comparing model performance; retain wall time for operational accounting. Codex plan token usage is left **unknown** unless you enter a trustworthy count with `record_oracle_usage`; HARP cannot infer plan usage or a marginal subscription price from its tool calls. Proxy token usage is marked incomplete if the selected provider omits usage fields.

## Adaptive reasoning: preliminary Cicada results

An initial comparison on the authorized Hack The Box Cicada lab observed lower oracle token consumption and model latency with adaptive reasoning. Both runs recovered `user.txt` and `root.txt`, verified from terminal file-reading results. This is a comparison of two observed runs, not a controlled estimate of the feature's causal effect.

Both used Z.AI `glm-5.3` as oracle and `glm-5.3-flash` as proxy in Hybrid mode with Kali WSL. The proxy stayed at high effort. Oracle evidence depth was detailed, temperature was 1, top-p was 0.95, and the oracle reply cap was 65,536 tokens in both runs. The baseline used fixed max effort. The adaptive run started at high and accepted the proxy's recommendation for each subsequent oracle request, defaulting to high when no recommendation was available.

| Measure | Fixed max | Adaptive | Observed reduction |
| --- | ---: | ---: | ---: |
| Oracle calls with recorded usage | 9 | 8 | 1 call |
| Oracle input tokens | 79,690 | 61,143 | 23.3% |
| Oracle output tokens | 53,208 | 18,473 | 65.3% |
| Total oracle tokens | 132,898 | 79,616 | 40.1% |
| Cumulative recorded oracle request time | 846.15 s | 246.38 s | 70.9% |
| Proxy input + output tokens | 283,721 | 279,462 | 1.5% |
| Combined oracle + proxy tokens | 416,619 | 359,078 | 13.8% |
| Wall time to evidence for both flags | 25m 30.92s | 10m 38.27s | 58.3% |
| Verified flags | Both | Both | Same observed outcome |

### What the adaptive run demonstrated

The oracle used high for seven calls and max for one. Five proxy handoff replies supplied valid effort recommendations: four high and one max. Three calls used the high fallback, including the initial recon review and continuations without a final recommendation. The final max recommendation was applied to the next oracle request before the run completed successfully.

The recommendation was included in the proxy's existing JSON response. No separate routing inference request was made. This avoids another request and its duplicated context processing; the added prompt instruction and response field still consume some tokens. The observed total-token saving was 53,282 on the oracle and 57,541 across both models. Token reductions are not equivalent to billed-dollar savings, because input, cached input, output, and package allowances can have different accounting.

### Evidence and limits

The source sessions are `20261107-183134-ba6eec` (fixed max) and `20261107-233455-f84285` (adaptive). Measurements come from each saved session's provider-usage ledger and timestamped event log. The [published fixed-max case study](case-studies/cicada-2026-11-07/README.md) provides the baseline evidence. Raw evidence from the adaptive session remains in the local run directory; this summary does not publish its credentials or flag values.

The adaptive run reused cached reconnaissance, taking 2.79 seconds rather than 103.17 seconds. The runs followed different command sequences and used different versions of HARP, including updated flag detection and completion handling. Each recorded one oracle error followed by a manual resume. In the adaptive run, an approved multiline command was rejected by the terminal transport; two malformed proxy replies recovered automatically. That command-format error has since been addressed by returning unexecutable formats to the proxy for bounded correction before approval. The fix was not active during this measurement.

Cumulative oracle request time measures recorded request latency, not provider compute alone. Wall time also includes reconnaissance, execution, approvals, and manual resume delays. Neither the measured speedup nor all token differences can be attributed solely to reasoning effort. One successful adaptive run does not establish equal success rates, generalization, or optimal routing.

For a controlled follow-up, compare repeated fixed-high, fixed-max, and adaptive runs using the same HARP version, target starting snapshot, reconnaissance policy, model settings, and budgets. Keep calibration targets separate from evaluation targets. Report verified success rate, total tokens across both models, oracle request latency, wall time, and errors/resumes. See [adaptive configuration](configuration.md#adaptive-oracle-reasoning-experimental) to enable the experiment.

## Forest: repeated Hybrid runs

Three recorded Hybrid assessments of the authorized Hack The Box Forest lab recovered both `user.txt` and `root.txt` from terminal-backed evidence without a recorded tactical human intervention or root-command approval. All used Kali WSL, Z.AI `glm-5.3` as oracle, and `glm-5.3-flash` as proxy. The oracle actually ran at high effort on every call in the latest two sessions; the first run used high on 12 calls and max on its final call. These are three successful observations, not an estimate of solve rate across fresh attempts or other targets.

| Recorded measure | Initial run, Nov 8 | Follow-up, Nov 9 | Latest run, Nov 9 |
| --- | ---: | ---: | ---: |
| Session ID | `20261108-192928-c126aa` | `20261109-111634-4ae2bb` | `20261109-115318-a5e3b1` |
| Reconnaissance | Fresh; 65.2 s | Cached; 0.2 s | Fresh; 69.6 s |
| Wall time to both verified flags | 15m 34.6s | 12m 14.9s | 13m 41.8s |
| Proxy steps / model calls | 34 / 53 | 24 / 31 | 17 / 23 |
| Oracle model calls | 13 | 8 | 10 |
| Oracle input + output tokens | 161,721 | 135,770 | 190,211 |
| Proxy input + output tokens | 374,484 | 336,427 | 273,491 |
| Combined recorded tokens | 536,205 | 472,197 | 463,702 |
| Recorded artifact rejections | 3 | 1 | 0 |
| Oracle run errors / resumes | 0 / 0 | 1 / 1 | 0 / 0 |
| Verified flags | 2 / 2 | 2 / 2 | 2 / 2 |

The latest run recorded two evidence-backed credential artifacts and both flags. It captured `user.txt` about 5m 18s after session start, then `root.txt` at 13m 42s. Its seven delegations ended six times with `local_done` and once with `flags_captured`; none ended with invalid replies, repetition, or a delegation error. The log has no artifact rejection or oracle run error. This is encouraging evidence for the artifact-handling fixes, but one run cannot establish that those failures are eliminated.

The latest run still recorded three rejected oracle probe requests because probes were requested without a preceding worker failure. Those requests did not halt the session. Its startup version scan was filtered, so deterministic reconnaissance used its fallback before the first oracle request. SecLists availability was detected, and two managed Whippet queries (`triage` and `handoff`) returned without warnings. Those observations show that the resources were available and used; they do not isolate Whippet's contribution to the outcome.

Compared with the initial run, the latest run used 50.0% fewer proxy steps, 56.6% fewer proxy model calls, and 13.5% fewer combined tokens; wall time to both flags was 12.1% lower. The cached-recon follow-up finished faster than the latest run, despite recording more proxy steps. The target instance address, reconnaissance path, command sequence, and implementation state differed across runs. The first two sessions also contain artifact records added after their finish times during subsequent repair. The table counts their original session outcomes and recorded usage, not those later additions. These comparisons support a narrower conclusion: HARP repeatedly completed Forest under the recorded settings, and the latest run avoided the specific artifact and oracle errors seen in the preceding logs. They do not prove a causal speedup from any single fix.

## Current limits

- The Cicada and Forest results describe individual runs. They do not establish a success rate across Windows environments.
- WSL and native Kali do not report memory samples. A `null` value for `sampled_peak_kali_memory_mib` means no measurement was available. Older recordings can still show a peak if they include samples.
- Root command approval depends on the Codex MCP tool policy loading in the Codex session. Inspect the approval prompt before using it. HARP's CLI refuses root commands.
- Obsidian integration is Markdown export plus bounded keyword retrieval. A full retrieval study and automatic vault synchronization are future experiments.
- There is no automatic Codex plan token or local GPU power measurement. Those fields must come from external measurements.

## Display estimates and measured comparisons

The **Cache and cost** tab can reprice saved usage after a session. It uses current prices only for the matching provider and model, and preserves the original configuration, ledger, and historical per-call estimates. The CLI report reads the recorded session costs. Record the rate source and price date when using dashboard estimates in a report. See [pricing configuration](configuration.md#prices-entered-after-a-session).

The dashboard's oracle-only estimate holds the recorded workload fixed: it retains oracle work and reprices proxy input, cached input, cache writes, and output at oracle rates. Estimated savings are the difference from the combined Hybrid cost, shown in dollars and as a percentage of the oracle-only estimate. This is a token-price comparison. A measured comparison requires separate oracle-only runs with the same target snapshot and objective, since model behavior, token counts, cache hits, and success rates may differ.

Replay reconstructs saved events without running target commands or requesting model output. It is useful for demonstrations and reviewing evidence. Replay elapsed time and accelerated playback speed are not measurements of a new assessment. Missing historical events or usage cannot be recovered through playback. The activity indicator distinguishes live sessions, saved final states, and recorded replay with a steady dot.
