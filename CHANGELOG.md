# Changelog

## 1.0.0a1 - 2026-12-13

### Product scope

- Support exactly the Z.AI, NVIDIA NIM, and OpenAI model APIs. Remove the external MCP adapter and launcher command, Codex application messaging, and active Unsloth configuration. Codex remains a development aid only.
- Mark this interface break as a major-version research-alpha prerelease under the [versioning policy](docs/versioning.md). Keep historical recordings, research results, academic disclosure, and portable session ZIP format 1 readable.
- Update distribution contents and package smoke tests to reject the retired adapter and exercise the supported application paths.

### Dashboard and session history

- Move **Resume oracle** beside the session start/stop button and show it only for a stopped, active hosted oracle with no pending approval. Remove the manual delegation card and its dashboard API action; keep model-directed delegation inside HARP.
- Move session selection and deletion to **Recorded Sessions Picker** in the top bar. Show flag counts and pending alerts in the picker. Move model usage, pricing, and Hybrid comparisons to **Cache and cost**.
- Add tint and opacity controls to **Appearance** and include them in settings snapshots. Retire Codex via MCP and Unsloth from the model selectors.
- Reuse unchanged session data during dashboard refreshes and calculate replay costs incrementally. Saved usage and original per-call estimates remain unchanged.
- Allow imported session archives to update the separate cache with a newer valid snapshot. Deleting a recording leaves the cache and Kali workspace intact.
- Keep model-stream lifecycle messages and counters in Verbose only, preserving plans/actions in the main activity feed and Overview during live sessions and replay.
- Move scoped capabilities and prerequisite checks from Overview into an Attack Surface tab below Artifacts, with a service inventory, clear status and scope labels, and expandable evidence excerpts. Preserve saved-session and replay views.
- Show per-session research activity state in the dashboard and reconstruct it during saved replay.

### Modes and session management

- Remove the Hybrid prompt's preference for `enum4linux-ng`. SMB enumeration guidance now lets the models choose an installed tool for the observed question; Whippet availability no longer presents one default SMB enumerator.
- Shift Hybrid handoffs toward oracle-planned intent and proxy-led evidence gathering. Add optional conditional `follow_through` guidance, let the proxy pursue a directly related positive result within its delegation budget, and reserve oracle-authored scripts for difficult implementation or a specific blocker. Count `credential_test` attempts as unverified candidate checks; after a confirmed login, permit bounded reuse for access and permission checks.
- Start Proxy only runs automatically after reconnaissance without requiring an oracle key. Continue across productive delegation limits, stop at real blockers or no progress, resume after approved root commands, and distinguish proxy-only progress and usage in the dashboard.
- Rename Frontier only to Oracle only. Start the hosted oracle after reconnaissance in that mode, let it run direct logged Kali commands without proxy delegation, and support its research, local PoC lookup, exact root approval, resume, legacy recordings, and oracle usage display.
- Resume active hosted Hybrid sessions automatically after approved root commands finish, keeping exact-command approval and stop/budget checks. Flag denied advisory prerequisites for alternate-candidate research, and use CVSS to break ties among equally applicable returned CVE records.
- Prevent hosted oracle plans from stalling on malformed planning citations: retain verified observation indexes, discard unsupported quotes or indexes with an audit event, and keep credential-candidate provenance strict. Add bounded HTTPS site, route, and virtual-host discovery guidance for oracle and proxy.
- Reject proxy shell parser failures before tactical approval and return repeated validation failures to bounded oracle recovery without executing invalid commands. Use Bash-like text only as repair hints after parser failure, allowing valid `sh` commands containing those patterns and preserving the selected interpreter.
- Detect stalled Z.AI proxy requests with separate first-output, model-output inactivity and total deadlines. Show private-content-free stream progress, cancel blocked requests promptly, and return proxy timeouts to bounded oracle review while preserving longer oracle first-output allowances.
- Add an evidence-triggered oracle decision checkpoint for focused research versus a bounded local prerequisite check, with source-to-test handoff, retained choices, and outcome feedback. Keep the research toggle and existing search budgets authoritative.
- Give a hosted oracle one bounded step-back turn after repeated strategy validation failures when an enabled research opportunity remains, allowing a focused search or a corrected local check before stopping.
- Retain proxy step/model-call review boundaries under unlimited oracle execution; hand back after repeated monitoring and count distinct evidence rather than command volume as progress.

### Platform and compatibility

- Discover commonly used Impacket launchers once in the selected Kali runtime and pass the actual executable or script path map to both Hybrid models. Remove account-pattern assumptions from planning guidance and require target output before treating a principal or role as discovered.
- Keep uploaded VPN profiles in Kali WSL. Require separate review when a previously approved OpenVPN command changes to use the full executable path.
- Index recon hostnames and share the identity-probe port budget across recent candidates. Run bounded HTTP and initial SMB probes concurrently, skipping RID enumeration only after two transport failures. Send changed proxy evidence in detail with a compact indexed history and exact older-result lookup.
- Retire the unused runtime and its installation, UI, package, and example assets. Reuse fingerprinted offline dependency checks across dashboard restarts, and avoid a duplicate full-port reconnaissance sweep while checking only AD ports the first sweep did not report open.
- Host managed HTTP callbacks on the configured Windows VPN address for Kali WSL sessions, with standalone proxy start/status/stop actions, bounded request evidence, session cleanup, and guidance to verify reachability before interpreting callback silence.
- Follow bounded HTTPS virtual-host redirects during deterministic web reconnaissance with DNS pinned to the authorized target, retain redirect and page metadata, and refresh legacy cached web probes without repeating the port scan. Allow oracle checks to cite startup HTTP probes directly.
- Reject empty or malformed saved reconnaissance and scan afresh instead. Stop startup with a target/VPN/coverage diagnostic if fresh reconnaissance still finds no services, before the oracle can enter an evidence-validation loop. Persist completed scan coverage in new session records and cache snapshots.
- Add a saved HTB VPN callback IPv4 field, expose it to both models, and permit that exact listener address in command checks without expanding the authorized target scope.

### Research and evaluation

- Resolve local Exploit-DB source files from SearchSploit JSON results and accept numeric EDB IDs. Strengthen oracle privilege escalation planning around writable PATH directories, actual privileged command resolution, login triggers, and backported fixes.
- Let hosted oracles query the selected Kali runtime's local SearchSploit catalogue by CVE or product/mechanism, then read a bounded PoC source page by Exploit-DB ID before building a target check. Retain results in the session and keep lookups separate from public research and execution budgets.
- Add evidence-oriented oracle query-choice guidance and optional local selection audits. Retain source-linked candidate assessments and incomplete coverage, rank suitability before severity/recency, expose CVE mentions from read sources, and request reassessment after a source read. Reviews accompany existing decisions without extra model calls. Fix hosted cached-source lookup deduplication and preserve delivered pages across same-source cached reads; research budgets and zero-result-only refinement are unchanged.
- Preserve the live matrix's positive-response retrieval misses as failures, add independent mechanism-wording comparison cases, and include candidate descriptions/version summaries plus explicit retrieval-miss and skipped-refinement reasons in validation reports. Clarify that positive search results do not establish complete advisory coverage.
- Use flat keyword CVE discovery after the operator's live capture reproduced HTTP 502 for generated OR query shapes across products. Keep one deterministic zero-result relaxation to a supplied feature word, shared budgets and no retry after errors. Reuse equivalent legacy/structured results. Separate known historical query diagnostics from required current-query failures without suppressing either in validation reports.
- Add a bounded live CVE API validation matrix with sanitized real log queries, historical wire replays, positive/negative and cross-product controls, planned repeatability rounds and persistent reports. Test the production adapter through real HTTP wire parsing and an optional loopback server. Reject partial/incomplete HTTP responses and inconsistent record pages, and close HTTP error streams; distinguish network blockers, provider errors and retrieval misses without hidden retries or fallback.
- Search CVE capability words without exact phrase adjacency, group all wire queries, preserve provider errors as research failures, and retain the existing search budgets. Accept descriptive checks up to 4096 characters with field-specific length feedback. Supply source-linked startup scan coverage to both models and cached sessions. Detect generated-script heredoc collisions, preserve local input/setup failures despite trailing zero exits, and test active array substitutions against the selected runtime's actual `sh` support.
- Construct CVE queries from literal product/feature fields with bounded alternatives, allow one durable zero-result refinement within the shared search cap, preserve exact wire-query/cache provenance, and add offline retrieval scoring with cross-product examples.
- Route explicit CVE discovery to the official CVE Search API with bounded literal-keyword queries, source-attributed severity/version data, cached full records and explicit advisory-reference reads. Share the existing research budgets and privacy checks; never silently fall back to paid search. Keep dates as applicability context rather than mandatory AND-match keywords.
- Add runtime-date-aware CVE research with current/earlier/any year scopes, source-linked goal/access/version relevance assessments, and severity-independent candidate prioritization. Retain the existing opt-in and research budgets.
- Locate literal phrases and occurrences in cached sources without another fetch, distinguish those requests in hosted deduplication, preserve no-signal test limitations, and tighten proxy guidance for output rereads and adaptive effort.
- Add synthetic planning evaluations covering hidden versions, mixed results, misleading client banners, negative controls and disabled research.

### Evidence and reporting

- Recognize Hashcat's normal `hash:plaintext` result when its status is `Cracked`, use it as credential provenance for one literal Oracle only login check, and reject progress-only candidates as credential artifacts. Reset consecutive strategy rejections on manual oracle resume while preserving correction feedback.
- Preserve literal plaintext password candidates recovered from PowerShell `ConvertTo-SecureString -AsPlainText` output as evidence-backed credential artifacts. In Oracle only, derive a one-attempt credential test from that exact observation when the oracle proposes one literal login check, avoiding a repeated missing-`credential_test` rejection. Accept optional evidence-backed artifact proposals from the oracle.
- Preserve individually evidenced passwords and keys when a proxy bundles several `KEY=value` fields into one credential proposal. Distinguish reasoning-only oracle exhaustion from a truncated answer: lower effort for the former, allow a larger reply for the latter, and stop repeated failures. Add a configurable Z.AI no-answer watchdog without reducing the configured token allowance.
- Recognize successful print submissions in compound `smbclient -c` commands and distinguish confirmed target outcomes from tool and transport errors, including an early research prompt after confirmed submission.
- Accept exact terminal evidence quotes after removing ANSI color codes, and allow an evidence-backed local capability check without a mandatory research justification. This prevents valid hosted-oracle plans from exhausting strategy retries before execution.
- Clarify that enum4linux-ng's random username is a comparison control, not an authenticated guest principal.
- Retain source-linked scoped capabilities and prerequisites in oracle/proxy context, the dashboard and replay. Resource denials no longer become global anonymous-authentication stops.
- Require evidence-cited discriminating checks for new hosted sessions; bound repeated fingerprinting and retain unknown/not-observable facts without blocking other hypotheses. Capability-directed research review remains conditional on the saved search toggle.
- Fix negative credential wording and empty metadata false positives; retain rejected public decisions for auditing. Add explicit Bash wrappers with matching syntax checks.
- Fix null-authentication classification so appended scripts and `/dev/null` do not impose anonymous-only constraints.
- Require terminal-cited candidates and a small total attempt cap for hosted online password-list plans, with feedback for unsupported strategies. Add general hypothesis-driven planning guidance; research guidance remains gated by the saved search toggle.

## 0.6.0 - 2026-11-09

- Recover command-center and MCP-owned sessions after a host interruption on the next launch, preserving evidence, stopping elapsed time at the last heartbeat, and reporting runtime cleanup failures.
- Add a per-session Whippet toggle for controlled comparisons. Disabled sessions omit Whippet discovery and model guidance and reject Whippet queries.
- Document three observed Forest Hybrid runs, including verified outcomes, usage, errors, and comparison limits.
- Fix Linux CI's generated API-key status test to cover both Windows encryption and Linux owner-only storage, retaining credential-redaction assertions.
- Ignore operator-local `.codex/` settings and document portable MCP configuration.

- Add the `harp-ai` installable Python distribution and terminal launcher, bundled dashboard/setup resources, persistent per-user installed data, and Kali dependency setup through `harp-ai deps`.
- Add Linux/Windows package validation and a GitHub release workflow for PyPI Trusted Publishing after repository/PyPI setup.

- Prioritize a bounded user-flag read after verified user-level access, before escalation or authorized pivots, without assuming both flags share a host. Supply live verified flag status to every proxy request.
- Scale model read timeouts with the effective reasoning effort: 4 minutes for low/default, 6 for medium, 10 for high, and 20 for max/xhigh, including adaptive oracle changes.
- Accept unused nullable oracle fields without format retries, while retaining type validation for executable commands.
- Stream Z.AI completions to accommodate long reasoning and automatically retry oracle read timeouts or interrupted connections twice within the same cycle. Reject incomplete streams and log unknown interrupted-request usage.
- Remove command and implementation character caps. Support complete multiline scripts through stdin transport in Kali WSL and native Kali, with complete syntax checks and exact root approvals.
- Require English model-authored prose in proxy and hosted-oracle prompts, including format retries, while preserving exact evidence and executable content.
- Restored live dashboard orbits and success-dismissal confetti when Windows animations are disabled. Added a shared On / Follow system setting / Off interface preference for live motion, replay and confetti, including settings backups.
- Recognize terminal control sequences and separately echoed flag reads in Evil-WinRM transcripts, including both flags from one session, and stop automatically on verified captures.
- Request Z.AI JSON output for oracle and proxy calls. Retry invalid oracle decisions twice with validation feedback and full usage accounting before stopping.
- Reject mixed proxy file/command actions before execution and allow bounded format correction.
- Include the exact Kali workspace and recent Whippet query history in model context. Allow correction of rejected capture paths while retaining fatal transport stops and explicit refresh requirements.
- Preserve structured Whippet reports behind shell setup commands and reuse identical successful managed queries against an unchanged capture snapshot.

## 0.5.0 - 2026-11-08

- Designated the current feature set as a research alpha milestone.
- Updated the shared release version used by the CLI, command center Overview, and new session records.
- Retained portable session archive format version 1.

## 0.1.0 — 2026-11-08

- Established a single release version for the CLI, command center, and new session records.
- Added portable ZIP export and import for completed sessions, including logs and captured evidence.
- Added the Overview Harp wordmark and version display.
