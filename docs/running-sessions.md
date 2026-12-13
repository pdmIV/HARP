# Running sessions

[Home](../README.md) · [Setup](setup.md) · [Configuration](configuration.md) · [Running sessions](running-sessions.md) · [Host protection](host-protection.md) · [Evaluation](evaluation.md)

## Start with a hosted oracle

1. Launch `harp-ai` from an installed package or `python harp_web.py` from the repository root.
2. Import credentials in **API Keys**.
3. Select OpenAI, Z.AI, or NVIDIA NIM in **Oracle model**, load models, choose one, and save.
4. For Hybrid or Proxy only, configure and save the worker in **Proxy model**.
5. Set the exact authorized target and Kali runtime in **Configuration**, then save.
6. Choose **Hybrid**, **Oracle only**, or **Proxy only** on Overview and click **Start session**. HARP reuses completed reconnaissance for the same target and scan environment when available; otherwise it scans first. Select **Refresh reconnaissance** to scan again. Hybrid starts the hosted oracle and delegates bounded work to the proxy. Oracle only starts the hosted oracle after reconnaissance and lets it run logged Kali commands directly. Proxy only starts the proxy on the saved session objective after reconnaissance, without an oracle model or key. It continues across per-delegation step limits while terminal results remain productive, up to the configured proxy model-call budget for that automatic run. A blocker, model completion, invalid replies, approval request, operator stop, or lack of progress stops it for review. Approved root commands resume automatic Proxy only work.

Review the event stream, terminal evidence, and approval requests. **Resume oracle** continues a stopped Hybrid or Oracle only session using its existing reconnaissance. API access errors must be resolved before resuming. Older recordings labeled `frontier-only` remain readable and resume with Oracle only behavior.

## Web command center and CLI

Launch the local web command center from PowerShell:

```powershell
python harp_web.py
```

The launcher opens the dashboard on `127.0.0.1:8765` by default. Keep the launch URL private. The browser tab holds a token that authorizes control requests. Codex can open the same dashboard through `launch_control_center`.

### Dashboard navigation

Use the top bar to switch sessions, save or import a ZIP, start replay, or change [Appearance](configuration.md#appearance). The sidebar changes what you see for the selected session.

| View | What it shows |
| --- | --- |
| **Overview** | Live activity, current strategy, approvals, elapsed time, terminal calls, proxy model calls and tokens, flags, and outcome |
| **Verbose** | Recorded commands and output, phase details, and model stream progress. Filter by event type or turn off **Follow latest** to read earlier entries. |
| **Cache and cost** | Input and cache usage by model, combined estimated cost, and the [Hybrid comparison](configuration.md#hybrid-cost-comparison) |
| **Flags** and **Artifacts** | Captured values, saved evidence, and file previews. Opening **Flags** acknowledges new captures. |
| **Attack Surface** | Recorded services, capability status, prerequisites, and expandable evidence excerpts |

The four [settings tabs](configuration.md#application-tabs) control model choices, API keys, and defaults for new sessions. The sidebar model labels reflect those defaults. A saved session keeps the model choices recorded when it started.

### Session activity and outcomes

At session startup, HARP checks common SecLists directories inside the selected Kali runtime without contacting the target. It records availability, the discovered absolute path and top-level categories in the session snapshot for the hosted oracle, proxy model and Codex inspection. SecLists is optional; discovery does not install it or start a guessing task. The model should inspect an exact file and keep use bounded to its objective.

The **Stop session** button applies to the running session even if you are viewing a saved one. It requests a stop after the current command. The manual outcome button still reads **Finish & remove Kali**. It ends the session and leaves Kali and its workspace in place.

The proxy step limit resets for each delegation, even when the oracle cycle limit is off. Session statistics still count all proxy steps and model calls.

**Flags** shows the actual `user.txt` and `root.txt` values. An alert blinks in the side navigation while a newly captured flag is unseen, and opening Flags acknowledges it. A successful file-reading command that names exactly one flag file and returns a line containing only one 32-character hexadecimal value is captured automatically, including NetExec's service/host-prefixed stdout. Evil-WinRM terminal control sequences are stripped before matching. A transcript can capture both flags when separate echoed file-reading commands each have one unambiguous value; HARP does not guess their order from two bare hashes. When both flags have terminal evidence, HARP timestamps verified success, stops delegation, and finishes the session automatically. The timer stops and a green celebration dialog appears. Other flag formats can be recorded with the evidence-backed `record_artifact` MCP tool.

The oracle and proxy are instructed to collect a missing `user.txt` as soon as verified user-level shell or remote file access permits, before escalation or an authorized pivot. They check the known path or relevant user profile/share with the current permissions, rather than waiting for root or Administrator access. They must establish the remote host and principal through terminal evidence and must not assume both flags reside on the same host. A denied or absent check is carried forward with its host, principal and path; the assessment continues, with another check only after relevant access or path evidence changes. The proxy receives current verified `flags_found` status on every request, including after its first flag capture. Capturing only one flag keeps the session active. This is planning guidance, not an automatic filesystem scan or an expansion of authorized scope.

Z.AI oracle and proxy requests use [JSON output mode](https://docs.z.ai/guides/capabilities/struct-output), followed by local validation. Invalid oracle decisions receive up to two format retries before stopping, with each call included in usage and costs. If a reply uses its allowance entirely in reasoning without starting an answer, HARP retries once at lower effort with the configured token allowance unchanged; a second reasoning-only truncation stops as `oracle_output_exhausted`. If an actual answer is truncated, HARP can increase the reply allowance on the retry up to the provider limit. Z.AI oracle requests also have a configurable no-answer timer: the first request can automatically retry once at lower effort with a shorter timer, and another no-answer timeout stops without replaying the same long request. Interrupted requests have unknown usage. These retries do not execute actions or consume additional execution cycles. Mixed proxy file/command actions are also rejected before execution and receive bounded format feedback. Provider/API failures, root approvals and Whippet transport failures retain their existing stop controls.

**Artifacts** shows credentials, document excerpts, flags, and other evidence with source commands. Values are visible in full. The proxy model may nominate an artifact, but HARP records it only when its exact value appears in terminal or deterministic HTTP probe output. When a credential proposal bundles several observed `KEY=value` fields, HARP separates and records only individually evidenced password, token, key, secret, or hash values. Codex can use `record_artifact` for an evidence-backed item it identifies. For a regular file under the session's Kali workspace, `capture_document` preserves up to 8 MiB through the selected runtime, records a text preview and SHA-256, and adds a download button to the panel. Binary files are available as downloads and are not rendered inline. Artifact proposals are checked against existing evidence and again after their accompanying command completes, so matching evidence is registered before the next model request. The dashboard displays registered artifacts on its next live poll (normally within 1.3 seconds).

Oracle only can nominate the same evidence-backed artifacts. HARP also records a literal password found in a successful PowerShell `ConvertTo-SecureString ... -AsPlainText -Force` output as an unverified credential candidate; a saved candidate is not proof of successful authentication. When the oracle proposes one literal login check using that exact observed candidate, HARP attaches the observation and a one-attempt limit to the decision. Wider password attempts still require an explicit, evidence-backed `credential_test`.

See [image evidence](image-evidence.md) for PNG and JPEG previews, capture limits, and verification rules.

**Oracle model** and **Proxy model** each support NVIDIA NIM, Z.AI, and OpenAI. The proxy settings include prompt and reply token caps. **Configuration** sets the runtime and session defaults. When an older configuration used Codex via MCP or Unsloth for a model role, that selector opens empty. Select and save a hosted replacement before starting a session that uses the role.

### Command line

The command center handles pending root approvals. When issuing an MCP root request, the existing exact-command approval rules also apply.

```powershell
python harp.py start --mode hybrid
python harp.py inspect runs\SESSION_DIRECTORY
python harp.py finish runs\SESSION_DIRECTORY --success unknown
```

Use the full directory printed by `start` in place of `runs\SESSION_DIRECTORY`. The CLI streams terminal output as commands run. MCP returns each bounded command's output when the tool call finishes.

## Reconnaissance

After a successful scan, HARP stores structured service findings, `.htb` hostnames reported in Nmap XML, and the startup HTTP and SMB probes under `runs/_recon_cache`. A new session reuses them immediately when the target IP, runtime, network route settings, and scan port range match. If the IP changed but the scan environment still matches, HARP checks a bounded set of ports from prior runs for a concrete `.htb` hostname, giving recent candidates a chance before filling the port budget. A matching name reuses earlier findings and refreshes HTTP and SMB probes against the new IP. If no name matches, HARP performs full reconnaissance. A small index avoids rereading every saved session for each new IP; existing completed sessions seed it once, and imported sessions update it. The event stream records the identity check, matched hostname, and source session. The cache persists when a session is deleted; use **Refresh reconnaissance** when saved findings may be stale.

Startup web probes run on up to three discovered web ports at once and retain response status, redirect Location, server, page title, and a bounded body excerpt. HTTPS redirects to a named virtual host are followed for at most two hops with DNS resolution pinned to the authorized target IP while the hostname remains in Host and SNI; HARP does not connect to a different IP or port. A mislabeled HTTP service gets one opposite-scheme attempt if the first request has no HTTP response. Old cached reconnaissance keeps its completed port scan but refreshes its web probe once under the newer probe format. Hosted oracle checks can cite these startup results as `{"http_probe":1}` rather than inventing a terminal observation index.

When Nmap identifies a Windows SMB service, deterministic reconnaissance runs NetExec share and user enumeration concurrently with the literal username `.` and an empty password. It then runs RID enumeration unless both initial probes failed at the transport layer. Results and an explicit skip reason appear in the event log and oracle context. NetExec uses lowercase `-u` for the username option.

For VPN targets, the full TCP sweep uses a bounded, moderate packet rate. If it suggests Active Directory, a short TCP connect scan checks only common AD and WinRM ports not already found open. Version detection then targets the discovered ports. HARP merges findings and logs each command. Fast sweeps can miss ports, so choose **Refresh reconnaissance** if the service state appears incomplete or has changed.

## Hack The Box through the VPN

Windows uses Kali WSL. To run HARP inside Kali itself, select **Native Kali Linux** and follow [native setup](setup.md#native-kali-linux). Connect the VPN inside that Kali environment or provide a route from it to the target. Native sessions use the current nonroot user and have no hypervisor dependencies. The dashboard saves `network_policy` as `vpn_bridge` for both runtimes. There is no separate network policy selector. HARP does not enforce a network sandbox.

When the VPN runs in Kali WSL, HARP detects the `tun0` IPv4 address at session start and the proxy runs listeners in Kali through the session terminal. Confirm the listener bind and callback route before interpreting silence. The optional Windows VPN adapter setting retains the older Windows managed HTTP callback listener: its standalone `callback_listener` action starts, checks, or stops a listener on Windows. That listener receives HTTP requests only and cannot receive a raw TCP reverse shell. See [WSL VPN settings](configuration.md#wsl-vpn-settings).

## Recovery after a host interruption

For sessions started in the command center or through HARP's MCP server, HARP records which process owns the run and updates a heartbeat while that process is alive. After a computer crash, forced shutdown, or controller crash, start HARP again. It detects owned sessions whose heartbeat stopped, marks them **finished** with `termination_reason: host_interrupted`, and retains their recorded commands, artifacts, and logs. The recorded duration ends at the last heartbeat, so offline time is not counted as assessment time. A verified success remains recorded; HARP does not infer success from unfinished work.

Recovery requests a stop and cleans up a managed Whippet process if one is recorded. Kali WSL and native Kali workspaces remain on disk. Cleanup failures are saved as `cleanup_error` in the session and do not erase evidence. A live owner process is left alone even if its heartbeat is momentarily late. A hard crash cannot run cleanup at the instant it occurs; recovery takes place on the next command-center or MCP-server launch. Sessions created before ownership tracking or through standalone CLI commands are not automatically finalized, because those commands intentionally return while the session remains active.

## Recorded Sessions Picker

Open **Recorded Sessions Picker** in the top bar. The **Sessions** dialog lists active and finished runs. Choose a row to close the dialog and load that session. **Refresh** updates the list. **Close** keeps your current selection.

| Indicator | Meaning |
| --- | --- |
| **(upload)** | HARP imported this run from a session ZIP. |
| **!** | An approval is pending or new flags are unseen. Hover over the symbol for the reason. |
| Gold or yellow check | One flag was captured. |
| Red check | Both flags were captured. |

To delete a finished run, click the **x** labeled **Delete session and logs** beside its row and confirm the deletion. This permanently removes the local session record, logs, artifacts, and captured files. It leaves the Kali workspace, separate cache, and exported ZIPs intact. Use **Save session** first if you need an archive.

## Activity status and cost display

The dashboard preloads summaries for up to ten recent finished sessions, two at a time. This does not acknowledge flags or success dialogs. Selecting a session loads its event history and refreshes its status. If you switch again, the dashboard cancels the previous request.

The browser keeps up to 20 completed views within an estimated 32 MB budget. Large histories may need to reload. Evicting a view only frees browser memory. The picker still lists saved runs on disk, and the server refreshes its metadata when the underlying files change.

The success dialog is acknowledged when displayed. HARP saves this per session,
so viewing that session in a later web UI instance or another browser does not
show the same confirmation again. This UI acknowledgment does not modify the
experiment outcome, flag visibility, timing, or human-intervention record.

Closing the success dialog triggers one confetti burst. **Configuration → Dashboard
animations** controls confetti and both live/replay orbits. **On** is the default,
including when Windows animations are disabled. **Follow system setting** respects
the browser's reduced-motion preference; **Off** disables these animations. Changes
apply immediately, save in this browser and are included in configuration snapshots.
Live orbits start while a new session is being prepared, continue through
reconnaissance and active execution, and stop when the run finishes.

The event-stream status uses a steady dot and one of three labels:

| Label | Meaning |
| --- | --- |
| LIVE | The selected session is active or running reconnaissance. |
| SAVED SESSION | You are viewing the final state of a finished session. |
| RECORDED REPLAY | You are playing or seeking through saved events, including while paused. |

The dot and label stay steady during dashboard refreshes. The indicator does not blink to imply activity in a saved session.

The **Cache and cost** tab shows oracle and proxy estimates, their combined total, an oracle-only estimate for the same recorded workload, and estimated Hybrid savings in dollars and percent. Prices saved after a run apply on the next refresh when the configured provider and model match. Replay costs follow the playhead. See [late pricing](configuration.md#prices-entered-after-a-session) and [Hybrid cost comparison](configuration.md#hybrid-cost-comparison) for the calculation, unknown-price handling, and assumptions. Historical per-call estimates in the event stream remain as originally recorded.

## Replay a saved session

Open **Recorded Sessions Picker**, select a finished session, then click **Replay saved session** in the top bar. Replay loads the saved event log and opens at the beginning, paused. No target commands, model requests, or Kali startup are needed.

- **Play / Pause** controls playback. **Restart** returns to the beginning, paused.
- **Speed** offers 1× through 32× playback. **Shorten idle gaps** compresses long waits to three seconds of session time before the next event. Turn it off for the original pacing.
- Drag the timeline to seek. **Next finding** skips to the next oracle plan, artifact, newly detected flag, or session finish.
- **Overview**, **Verbose**, **Flags**, **Artifacts**, **Attack Surface**, and **Cache and cost** follow the playhead. Rewinding removes later findings from the display. Successful runs end with the green completion dialog.
- **Exit replay** returns to the saved session view. Selecting another session also exits replay.

The sticky playback bar and status badge identify the display as a recorded replay. The elapsed clock shows original session time, including when waits are shortened. Session controls and write requests are disabled during replay. Playback does not acknowledge flags, change the artifact registry, or alter the original outcome or logs.

Replay recognizes terminal-backed flags using the current detector, including NetExec prefixes, so older runs can show flags at their original file-read event even if their registry entries were repaired later. Other artifacts appear at their recorded registration event. Reconstruction stops at the original finish event, excluding later reconciliation annotations. Proxy usage advances on recorded actions and invalid replies using the saved call ledger, while hosted oracle usage follows recorded usage events. If older logs lack events or usage, the replay cannot reconstruct missing details.

## Portable session archives

Select a **finished** session and click **Save session** in the top bar to download a ZIP containing its complete HARP session directory: the session record, event log, artifact registry, captured files, and other session files. Active sessions must be finished first so the archive has a stable outcome. The ZIP can contain credentials, flags, and target evidence; handle it as private assessment data.

Click **Import session** and choose a trusted HARP session ZIP. HARP checks the archive structure, assigns a new local session ID, and selects the imported copy. Look for **(upload)** in **Recorded Sessions Picker**. Import leaves the source ZIP unchanged and makes no target or model requests.

**Imported data can outlive the session.** A valid completed or reused reconnaissance snapshot can populate `runs/_recon_cache` or replace an older matching entry. A cache update can fail without preventing replay. Deleting the imported session leaves that separate cache in place. Archive validation cannot establish whether the recorded evidence is accurate.

Archives include a small `harp-session.json` manifest with a separate archive format version. The importer currently accepts format 1, limits compressed uploads to 512 MiB, individual files to 256 MiB, and total extracted data to 1 GiB, and rejects unsafe paths and symbolic links. See [versioning](versioning.md).
