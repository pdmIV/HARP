# Configuration

Use [configuration snapshots](settings-snapshots.md) to export or restore saved settings. API keys are excluded by default. Before restoring, exit replay, stop active sessions, and wait for session jobs and dependency installation to finish. HARP creates a recovery copy before applying changes.

[Home](../README.md) · [Setup](setup.md) · [Configuration](configuration.md) · [Running sessions](running-sessions.md) · [Host protection](host-protection.md) · [Evaluation](evaluation.md)

## Application tabs

| Tab | Configuration |
| --- | --- |
| Oracle model | Planner provider, model, endpoint, access program, pricing, cache lifetime, and cycle/delegation limits |
| Proxy model | Worker provider, model, pricing, and prompt/reply limits |
| API Keys | Key import and storage status for OpenAI, Z.AI, and NVIDIA NIM |
| Configuration | Target, Kali runtime, WSL VPN settings, scan ports, Whippet, limits, animations, and snapshots |

Use **Save oracle**, **Save proxy**, or **Save configuration** on the tab you changed. The sidebar shows the model selections for new sessions. Running and finished sessions keep their original configuration. Displayed [cost estimates](#prices-entered-after-a-session) can change when you save new rates.

## Appearance

Open **Appearance** in the top bar to choose **Light**, **Dark**, or **AMOLED Dark**. Under **Liquid glass**, choose a preset or adjust **Color tint** and **Glass opacity**. **Reset glass** restores the ocean tint (215°) and 62% opacity while keeping your color mode.

Use **Configuration** → **Dashboard animations** to change motion and confetti. The browser saves these preferences as you change them. [Settings snapshots](settings-snapshots.md#export) include both appearance and animation preferences.

## WSL VPN settings

For new Kali WSL sessions, **VPN runs on → Kali WSL tun0** is the default. Select an HTB `.ovpn` file and click **Store profile in Kali WSL**. HARP sends the profile directly to the selected Kali WSL user over stdin, stores it mode 600 under that user's HARP VPN directory, and saves only its Kali path in configuration. Click **Connect VPN in Kali WSL** before a run. HARP checks whether noninteractive `sudo` is available before launching OpenVPN. If Kali requires a sudo password, HARP displays the exact OpenVPN command for approval and then runs it as WSL root; you do not enter your password into HARP. HARP checks the stored profile against its upload hash before launch. A session can connect automatically when noninteractive `sudo` works; otherwise, connect through Configuration and approve the command first. HARP does not run its command center as root or stop an existing `tun0` connection when a session ends.

HARP can try the full executable path automatically under noninteractive sudo. If WSL cannot find OpenVPN by name after you approve a WSL root command, HARP asks **Try OpenVPN by its full path?** The changed command requires separate approval. Cancel if the profile or command differs from what you expect. See [host protection](host-protection.md) for the permission boundaries.

Click **Detect tun0 IP** to inspect the current address. At each new session start, HARP reads the IPv4 address on Kali WSL `tun0` and gives that address to the oracle and proxy for reverse callbacks. **HTB VPN callback IP (manual fallback)** is used only when detection finds no unique address. Check a manually entered address against Kali before sending a callback. The callback address does not expand the authorized target scope. For this WSL VPN mode, run reverse-shell and HTTP listeners through HARP's Kali terminal; the Windows managed HTTP callback listener does not apply. The explicit **Windows VPN adapter** choice retains the prior Windows listener behavior for new sessions that use it. Existing session snapshots keep their recorded behavior. Native Kali users still enter their own tunnel address manually.

The `.ovpn` profile is not included in settings snapshots or exported sessions; select it again after moving HARP or changing the WSL user. A profile with references to separate certificate or key files may require manual setup in Kali. Keep the profile private because it can contain VPN credentials or key material.

For an older WSL configuration without a VPN location setting, new sessions default to Kali WSL and clear the previous Windows adapter callback IP. Re-enter a manual fallback only after verifying it belongs to Kali. Saved sessions are unchanged.

## Saved reconnaissance

Saved reconnaissance is reusable only when it contains valid service findings. Empty or malformed captures are skipped and startup scans afresh. If fresh reconnaissance still finds no open services, startup stops before any model request with a target availability, VPN/route and scan-coverage diagnostic. This result does not establish that the target has no services. New captures preserve scan coverage alongside service findings so reuse does not lose the completed sweep history.

## Whippet experiment toggle

In **Configuration → Whippet**, clear **Enable Whippet for new sessions** and save to run an AD assessment without Whippet. It is enabled by default, including for configurations created before this toggle existed. Each session records the setting at startup; changing it does not alter a running or saved session.

When disabled, HARP skips Whippet availability checks, omits its tool card and query history from oracle and proxy prompts, and rejects managed queries and recognized Whippet CLI commands before execution. The models are told to use other installed AD analysis tools. This does not disable BloodHound collection, SecLists, or other terminal tools. Re-enable it and save before the next session to restore the existing Whippet workflow. For an effectiveness comparison, use the same target starting state, model settings, budgets, and reconnaissance policy across repeated enabled and disabled runs; see [evaluation limits](evaluation.md#forest-repeated-hybrid-runs).

## Research settings

The **Oracle model** tab includes **Web research (experimental)** beneath adaptive reasoning. It defaults off. Set `oracle.web_search_enabled: true` for bounded public research in new sessions. CVE discovery uses the official CVE Search API without a key; general web research uses your Z.AI key regardless of oracle model provider. General-search charges are separate from inference. Both share the four-search session cap and two-read task limit. See [web research](web-research.md) for provider selection, caching and source handling.

## API keys

Use **API Keys** in the sidebar to manage OpenAI, Z.AI, and NVIDIA NIM credentials in one place. Select a provider in the shared import panel, paste its key (up to 4 KiB), and click the import button. The status panel on the right lists every provider: green for a saved key, amber for an active environment key, and red for a missing key. Status reflects key presence, not validated API access. Windows keys are encrypted with DPAPI in `.secrets`. Linux imports use unencrypted owner-only mode-600 files in a mode-700 `.secrets` directory. Reimport Windows keys when moving to Linux. Environment variables take precedence. The tab shows only whether a saved key exists or an environment key is active; it never retrieves or displays saved key values. Saving a key does not change model or session configuration or send model requests. Model discovery remains available beside oracle and proxy selection.

## Z.AI API / GLM

Import a standard Z.AI API key in **API Keys**, or set `ZAI_API_KEY`. The saved key is shared by oracle and proxy. Select **Z.AI API / GLM** in either model tab, load the documented presets, and choose `glm-5.3` or `glm-5.3-flash`. Presets do not verify your account access or billing. Save each role before starting a session.

The **Oracle model** and **Proxy model** tabs have independent **Temperature** and **Top P** fields for Z.AI. Newly selecting Z.AI starts them at `1` and `0.95`, respectively, following [Z.AI's GLM-5.3-Flash recommendation](https://docs.z.ai/guides/vlm/glm-5.3-flash). Set temperature from `0` to `2` and Top P above `0` through `1`, then save each role. HARP sends both values in that role's chat-completion requests. Existing saved values remain in place when HARP loads the configuration. Z.AI's [general parameter guide](https://docs.z.ai/guides/overview/concept-param) suggests changing one sampling parameter at a time when tuning. The OpenAI Responses integration continues to use model defaults because its reasoning models may reject these parameters.

HARP uses the standard endpoint `https://api.z.ai/api/paas/v4/chat/completions`. Coding Plan endpoints and subscription quotas are not used. Requests enable reasoning with selectable **Low**, **High**, or **Max** effort, defaulting to Low. Reasoning text is never interpreted as a command. Both GLM-5.3 models advertise a 1M-token context window and a 131,072-token maximum reply, but those are capacities rather than useful targets for every HARP call. HARP allows a Z.AI proxy input cap up to 900,000 tokens and reply cap up to 131,072, with a combined cap of 900,000 to leave room for token-estimate error and response overhead. The command center exposes a Z.AI oracle reply cap up to 131,072. Existing sessions keep their saved caps.

For a GLM-5.3 oracle with a GLM-5.3-Flash proxy, start with **Max** oracle reasoning and a 16,384-token oracle reply cap if you expect complex payload construction. Start the Flash proxy at **Low** reasoning with an 8,192-token reply cap for bounded execution; move it to **High** and 16,384 tokens if it frequently runs out of reasoning space. These are HARP-specific starting points, not provider defaults. Z.AI recommends **Max** reasoning for complex coding and for Flash generally. A larger reply cap is a ceiling, so a model that finishes early does not have to use it. Inspect provider finish reasons and actual token usage before raising caps again.

**No-answer timeout** applies only to hosted Z.AI oracle requests. It defaults to 300 seconds and measures time until the first answer text, even when private reasoning continues to stream. On timeout, HARP rejects the incomplete request and makes one lower-effort retry with half that wait (at least 60 seconds), then stops if no answer appears. Set 0 to disable this watchdog when a task genuinely needs longer uninterrupted reasoning; the configured reply token cap and the existing absolute request deadline still apply. A reply that has begun producing answer text is not stopped by this watchdog. Z.AI context caching does not choose or summarize evidence for HARP; HARP assembles bounded recent observations, historical evidence, artifacts and prior attempts for each oracle call.

The oracle can author a complex implementation, including protocol details and exact code, then pass it to the proxy for bounded execution. A proxy that cannot confidently craft or repair a payload can request oracle help; the next oracle cycle receives that request and automatically expands compact evidence to detailed evidence. Implementation handoffs and executable commands have no HARP character cap. Complete multiline scripts and quoted heredocs are supported, so the models can write one complete file instead of spending calls on partial writes. Long or multiline commands travel over stdin in the selected Kali runtime, avoiding Windows command-line and Linux argument limits. Model context and output-token settings still apply. Commands still pass through HARP's target-scope, syntax and approval checks. The oracle's direct recovery probe remains limited to a read-only command, so complex action is executed by the proxy through the logged Kali terminal.

In Hybrid mode, the oracle normally supplies an intent, success criterion, and explicit boundaries rather than a command-by-command script. Its optional `follow_through` field carries one conditional branch into the proxy's delegated objective. If a check succeeds, the proxy may use the remaining steps for a directly related evidence-gathering check, such as validating an observed credential, inspecting the access it grants, and checking the principal's permissions. A verified login permits bounded reuse of the same credential; the `credential_test` cap still limits unverified candidate attempts. The proxy stops at an explicit boundary, a new strategy or target, a privilege-changing step needing approval, or its delegation budget, and reports evidence for oracle review. The oracle supplies implementation code when complex payload construction or a specific proxy blocker warrants it.

Interactive tools inside a Bash heredoc can consume the script's remaining input as keypresses. HARP prompts both models to redirect Hashcat's stdin from `/dev/null` and classifies a paused or checkpoint-aborted run as a tool error even if a later `echo` exits successfully. The oracle receives the terminal's hard command timeout and must keep a cracking run within it instead of writing a longer runtime or detaching a background job. After an offline crack, an online credential check still needs the recovered candidate and terminal provenance. HARP accepts a matching plaintext line or Hashcat's normal `hash:plaintext` line when the same observation reports `Cracked`, as well as a matching `--show` result. If the oracle paraphrases a quote from that observation, HARP repairs it; in Oracle only mode, it also derives provenance for one literal login check. Hashcat progress candidates are not accepted as recovered credentials or credential artifacts. Resuming after three rejected oracle strategies starts a fresh rejection window while retaining the latest correction feedback.

**Evidence depth** controls how much terminal history the hosted oracle receives each cycle: Compact includes four recent results with up to 1,200 characters each; Detailed includes twelve with up to 6,000 characters each; Extended includes thirty-two with up to 12,000 characters each. Use Compact for routine cycles and Detailed or Extended when the oracle needs to compare longer outputs or debug a complex path. These settings use the larger context window without replaying the entire session log or paying for it every turn. The proxy still receives a compact rebuilt prompt per step; increasing its input cap alone does not send more evidence. Its `memory_query` action can retrieve earlier evidence by keyword. HARP does not preserve Z.AI reasoning content across calls, so preserved thinking is not enabled.

Enter token rates for each role to enable cost estimates. HARP records provider-reported input, output, and cached-input usage. Missing rates remain unknown. Z.AI uses its own endpoint and cache configuration. All target actions continue through HARP's logged terminal, with the existing scope, approval, and flag-verification checks.

## OpenAI API and Daybreak Blue

In **API Keys**, paste an OpenAI project API key, then click **Import API key**. HARP saves the key under `.secrets/openai.key` using Windows DPAPI or owner-only Linux file permissions. It is never included in `harp.json` or session snapshots. `OPENAI_API_KEY`, if set, takes precedence over the imported key.

Choose **OpenAI API / Daybreak Blue** for the oracle in **Oracle model**, the proxy on the Proxy model page, or both. Set the HTTPS API base URL (default `https://api.openai.com/v1`), click **Load available models** or **Load proxy models**, choose from the dropdown, and save configuration. Each role has its own model, endpoint, and access program. Choose **Standard** when Daybreak is not required.

OpenAI requests use `/responses` with `access_programs.cyber: "daybreak_blue"`, `store: false`, and no provider-side execution tools. Daybreak requires an approved API project and model access. Model discovery lists IDs visible to the key, including models that may not support Responses or Daybreak. It does not prove Daybreak eligibility. See [OpenAI's Daybreak guide](https://developers.openai.com/api/docs/guides/daybreak).

For headless configuration, set either `oracle` or `local` to provider `openai`, with `model`, `base_url`, and `access_program` (`daybreak_blue` or `standard`). Existing token and cycle budgets still apply. Allow enough reply tokens for reasoning plus the visible JSON reply (4096 is a useful starting point). Hosted input token counts are estimates. OpenAI ignores the NIM temperature and thinking controls; model defaults apply.

## NVIDIA NIM

In **Oracle model**, choose **NVIDIA NIM API**, load and select a chat model from the dropdown, and import your NVIDIA key in **API Keys**. The key is encrypted for the current Windows account under `.secrets`; alternatively set `NVIDIA_API_KEY` in the HARP process environment. **Find available models** requests IDs from NVIDIA's model API and populates the model dropdown. See [NVIDIA's API catalog](https://build.nvidia.com/explore/discover) for model details. Model listing does not establish access or free usage for an individual key.

In **Proxy model**, choose **NVIDIA NIM API**, load models, and select a separate proxy model. The oracle and proxy can both use NIM, with independent model choices and the same saved API key. HARP sends each proxy step to NIM's chat API, then validates and runs any requested command through the selected Kali terminal.

For `nvidia/nemotron-3-nano-omni-30b-a3b-reasoning`, the proxy's **Enable thinking mode** setting controls whether HARP requests reasoning or instruct mode. Reasoning requires at least 4,096 reply tokens; selecting it in the command center raises a lower cap to 8,192. Empty proxy replies receive one bounded retry. Repeated empty or malformed replies stop the delegation for oracle review. Three oracle delegations without a new terminal result stop the NIM loop for operator review, even when budgets are removed.


Start a Hybrid or Oracle only session in the command center. After deterministic reconnaissance, HARP runs the selected hosted oracle for at most `oracle.max_cycles` cycles. Hybrid delegates at most `oracle.steps_per_cycle` proxy steps each cycle; Oracle only chooses one direct, logged Kali command per cycle and does not require a configured proxy. The oracle can also use available research and local PoC lookup actions. A rejected action returns its validation reason for correction. **Resume oracle** continues an active stopped run within its remaining cycle budget without repeating reconnaissance. Root commands require exact-command approval and then automatically return control to the oracle while the session remains active. Operator stops, exhausted budgets, and model API errors stop the loop. Verified flag capture ends the session.

Proxy only starts the selected proxy after reconnaissance with the saved session objective. It does not require an oracle model or key. The proxy continues across productive step limits using retained terminal evidence, up to the configured proxy model-call budget for that automatic run. It stops when it reports completion or a specific blocker, encounters an error or approval request, or stops making progress. Approved root commands resume its automatic loop with a fresh budget after review. The proxy can inspect local installed catalogues through Kali; hosted oracle web research is unavailable in this mode. The dashboard no longer provides manual task delegation; stop the session from the Overview header when needed.

For prototype runs, **Remove the hosted oracle cycle limit** in **Oracle model** applies to new Hybrid and Oracle only sessions. The same choice on Overview applies when resuming a selected active hosted-oracle session, including one that has reached its old cycle limit. Hybrid delegations retain their step and model-call limits so the oracle reviews progress periodically. Repetition, failed-command, invalid-reply, root-approval, and operator-stop checks remain in effect. The oracle reconsiders new evidence each cycle; evidence-backed credentials are included in its compact context. A discovered password is not assumed to belong to a particular user until a login confirms it, and a confirmed account prompts renewed enumeration before a later path is chosen.

The command center logs **NIM planning** as soon as the oracle request starts and records response time when it returns. Mistral Large 4 can take well over a minute to produce a plan even with a compact prompt; HARP allows up to four minutes for its chat response. The selected Kali runtime uses its installed tools directly.

## Context management

The proxy model receives the target, objective, structured reconnaissance, bounded HTTP probes, up to two changed terminal results in detail, an indexed summary of eight older distinct results, recent command names, and durable notes. When no result changed, the latest result remains as an anchor. A new API call is made for each step, so this summary is included on every call; the model can use `memory_query` to retrieve exact older evidence. HARP reuses the prepared summary until terminal evidence changes and trims excerpts to fit `local.max_input_tokens`. Raw output stays in `events.jsonl`; `Field Notes.md` is Obsidian readable. WSL can access Windows mounts.

At session startup, HARP checks the selected Kali runtime once for commonly used Impacket launchers and passes the available executable paths or verified script fallbacks to both models as `impacket.tools`. The check is local and is reused throughout the session, including cached reconnaissance runs. Models should prefer the listed `impacket-*` executable and avoid guessing an examples directory. A failed path check is reported as unknown rather than proof that Impacket is absent. Oracle planning also distinguishes identities actually present in target output from names suggested by a prior plan, command, or familiar lab pattern; a bounded negative directory query should prompt comparison with other access routes.

**Command checks** in the Proxy model tab defaults to **Essential** for Z.AI and **Strict** for other providers. Essential checks command length, shell syntax, target scope, delegated SMB share, and root approval. Strict adds null-authentication and password-evidence checks plus smbclient usage guidance such as recursive-listing syntax and disabling interactive download prompts. A command-check issue opens a human review popup with the reason and exact command. Accepting runs it; denying returns feedback to the proxy. The review wait consumes no proxy step and is excluded from active time to success. A shell command that creates a local folder before invoking smbclient is parsed by command segment, so the folder's `mkdir -p` is never treated as an SMB password argument. Existing Z.AI sessions without an explicit setting use Essential after the HARP process restarts; other existing sessions remain Strict. Private pivot IPs are accepted when successful terminal evidence contains the address and the current oracle objective names it. An optional headless `authorized_scope` list can predeclare additional IPv4 addresses or bounded CIDRs.

The worker may search earlier evidence with a `memory_query` action. Search results distinguish terminal evidence from **unverified model notes**. This is a simple keyword retrieval baseline, useful for testing whether persistent memory helps after context resets; it is not semantic retrieval yet.

For the hosted oracle, each request rebuilds context from the session log. It includes the structured startup reconnaissance, the selected recent-result depth, up to eight distinct older successful results, eight recent plan/delegation outcomes (including terminal failures and command rejection feedback), and eight evidence-backed artifacts. Older output is excerpted and the full log stays on disk. The plan history is a record of attempted approaches, while terminal results and verified artifacts are the evidence for deciding what to do next. This bounded context also survives an oracle restart or resume.

HARP stops an ordinary delegation on a repeated command, repeated output, three failed or empty commands, repeated or excessive memory searches, invalid model replies, a root request, or the configured step limit. The step limit and model-call cap apply afresh to each delegation; cumulative counts remain session statistics. A headless MCP oracle can inspect the stop reason and give a narrower task. An explicit `delegate_local` call with `unbridled=true` removes step, model-call, and repetition stops for that delegation while retaining operator stop, approval, and invalid-reply handling. Hosted **unlimited budget** removes the oracle cycle limit for that session. Proxy step and model-call limits remain active per delegation, with three monitoring-only commands returning control to the oracle. The dashboard has no manual delegation control.

## Prompt caching and cost accounting

OpenAI oracle and proxy requests place fixed instructions and deterministic reconnaissance before changing objectives, feedback, and terminal observations. Evidence stays in user messages. Serialization and hashed cache routing keys remain stable as working context changes; oracle and proxy use separate keys. No dummy tokens or cache warmup requests are added.

For GPT-5.6 and later GPT families, HARP uses an explicit breakpoint after the stable prefix and explicit-only caching, so changing observations are not written to cache. The default cache lifetime is 30 minutes; each role can select 12 hours in the application. Older models use their native automatic caching without unsupported breakpoint or TTL parameters. Unknown/custom model IDs also use native defaults. Prefix length and model/API eligibility still determine whether caching occurs. OpenAI-compatible third-party endpoints must support these OpenAI parameters for recognized GPT models.

The dashboard and session logs report cached input tokens and cache-write tokens separately. For OpenAI and Z.AI, enter each role's ordinary-input, cached-input, cache-write, and output prices in USD per million tokens. The dashboard hides these fields for NVIDIA NIM. Cache-write prices are the total write rate, not an additional surcharge. Missing prices for used token categories produce an unknown estimate, not zero. For legacy models that do not report cache writes, that category is zero. Estimates are before credits, discounts, or complimentary daily allowances and are not a billing statement. Update rates when switching models or cache lifetime. HARP does not infer free-token eligibility or organization-wide quota remaining from individual responses.

Context compaction still applies and can change a prefix. Caching does not retain omitted proxy history, expand the context window, or change HARP's target scope and command approvals.

## OpenAI access troubleshooting

OpenAI access errors are terminal for the current oracle operation; HARP does not silently change the selected access program or retry a rejected request. An `access_program_not_enabled` error requires checking API organization/project provisioning. Selecting Standard retains standard API policies and does not guarantee acceptance of a cybersecurity workflow. Error reporting preserves bounded error codes, parameter paths, and request IDs while withholding raw provider messages and response bodies. Live Daybreak eligibility and cache savings must be verified with the operator's own project; automated transport tests use mocked API responses.

## Prices entered after a session

Open **Cache and cost** to review a saved run. After you save rates on a model tab, the dashboard recalculates estimates on refresh using the recorded token counts. The label **at current configured prices** identifies a recalculated role estimate. The session configuration, event log, and original per-call estimates stay unchanged.

HARP matches the recorded provider and model together. It checks the same role first, then the other role if the first does not match. If the matching configuration has any rates, they replace the entire saved rate set for that role. HARP does not fill gaps from older rates. With no matching rates, HARP uses the session's rates or, if none were saved, the recorded per-call estimates.

If an estimate is unavailable, check that the provider reported usage and that every token category used has a price. Enter `0` for a free category. A blank field means the price is unknown. Replay uses the prices available when you open it and counts only calls revealed by the playhead.

## Hybrid cost comparison

The **Cache and cost** tab shows combined oracle and proxy cost, an oracle-only estimate, and estimated savings in dollars and percent. The comparison retains recorded oracle work and prices the proxy's recorded token counts at oracle rates, preserving ordinary input, cache reads, cache writes, and output separately. Percentage savings are `(oracle-only estimate - hybrid total) / oracle-only estimate * 100`.

This is a same-workload price comparison, not a measured oracle-only run. Actual oracle-only token usage, cache behavior, and task success may differ. Negative savings appear as extra cost and a higher-cost percentage. A zero oracle-only estimate has no defined percentage. Missing prices or usage keep the comparison unavailable, and non-Hybrid sessions show their total without hybrid savings. In replay, the comparison follows the usage revealed by the playhead.


## Adaptive oracle reasoning (experimental)

The [preliminary Cicada comparison](evaluation.md#adaptive-reasoning-preliminary-cicada-results) records the observed token and latency benefits, effort selections, and comparison limits.

In **Oracle model**, enable **Adaptive reasoning (experimental)** and save the oracle before starting a new Hybrid session. This is off by default. It supports Z.AI and supported OpenAI reasoning models,.

The first oracle request uses **high**. At the end of an objective, or when requesting oracle help, the proxy adds `recommended_oracle_effort` with `high` or `max` to its existing JSON reply. It recommends the effort needed for the next oracle decision, based on observed results. There is no separate routing request and the proxy's own effort stays unchanged.

Z.AI applies high/max directly. OpenAI maps a max recommendation to max for GPT-6 models and xhigh for GPT-5.2 through GPT-5.9; other OpenAI models are rejected when enabling this experiment. Model/account API support still needs live verification. OpenAI adaptive requests send `reasoning.effort`; fixed OpenAI requests retain their previous provider defaults. For Z.AI, disabling the toggle restores the fixed effort selected in the form.

Recommendations apply once. Missing, invalid, or truncated-response recommendations fall back to high, including after a delegation ends on a budget or repetition stop without a final recommendation. Starting a delegation clears any stale recommendation. A recommendation does not override stop conditions, scope checks, approvals, or success verification. The fixed effort setting is preserved while adaptive mode is enabled.

Proxy commands may include tabs and newlines. Forbidden control characters, including NUL, are returned to the proxy for formatting correction before command approval. After three consecutive format rejections, the delegation returns `command_validation_failed` for bounded oracle recovery. Syntax checks read complete scripts without executing them, and root requests preserve the full command for exact approval.

Z.AI requests stream reasoning and final content. Their watchdog distinguishes waiting for the first model output, inactivity after output starts, and total request duration:

| Z.AI limit | Proxy | Oracle |
| --- | --- | --- |
| First nonempty reasoning or response text | 2 minutes | Effective effort: low 4 minutes, high 10 minutes, max 20 minutes |
| No new model text after output starts | 60 seconds | 60 seconds |
| Total request, including connection setup | 10 minutes | 30 minutes |

SSE heartbeats, empty deltas and usage events do not reset the model-output timer. Active reasoning can continue beyond the first-output allowance until the total deadline. A watchdog runs independently of blocking HTTP reads, so a silent connection cannot prevent timeout or operator cancellation. Stop cancels a pending Z.AI request without waiting for the next streamed line. The Verbose tab and event log show waiting, reasoning and response phases, elapsed time, time since the last model text, and character counts. Stream messages stay out of the main activity feed and do not replace the Overview action summary, including during replay. They never display streamed reasoning or partial action text. These counters indicate received output, not a claim about unseen provider activity. Progress is sampled every five seconds and on phase changes.

A proxy timeout returns `proxy_timeout` and the retained evidence to the oracle for bounded replanning. It does not execute or automatically retry a partial action. Normal cycle and no-progress limits still apply. Interrupted-request token usage remains unknown because the provider may have billed work without returning usage. Restart HARP to load transport changes; editing code does not replace an in-flight request.

OpenAI and NVIDIA model transports retain their effort-based read allowances: low or unspecified gets 4 minutes, medium 6 minutes, high 10 minutes, and max/xhigh 20 minutes. Discovery and explicit benchmark timeouts retain their separate limits. HARP assembles a complete response, including finish reason and usage, before accepting any action. An interrupted stream never becomes an executable partial reply. Hosted oracle timeouts or connection interruptions get up to two automatic transport retries within the same oracle cycle, separate from format retries. Stop requests cancel further retries. The activity log records those retries with interrupted-request usage marked unknown. Persistent oracle failures stop the run. Unused optional oracle fields may be omitted or `null`; other invalid field types still require correction.

If the Z.AI proxy replies with prose or ambiguous JSON instead of one action, HARP issues a stricter JSON-only retry instruction at a lower temperature. It permits two bounded format retries, then returns control to the oracle if the third reply is still invalid. No terminal step is consumed by these retries, but the model calls and tokens are recorded. HARP does not execute an action extracted from ambiguous prose.

The activity log shows **Proxy effort recommendation** and **Oracle reasoning effort**, including the selection source. Saved oracle call records include `reasoning_effort`, `effort_source`, `adaptive_reasoning`, elapsed seconds, and normal token usage. Compare fixed high, fixed max, and adaptive runs on separate evaluation targets. This experiment does not establish savings or routing accuracy by itself.

See [capability-based planning](capability-planning.md) for the new-session check contract, scoped outcomes, bounded fingerprint effort, modular research review and explicit shell selection. Resource permissions do not imply global authentication failure.
