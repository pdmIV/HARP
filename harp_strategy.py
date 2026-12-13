"""Evidence-based planning and bounded progress checks; no target-specific knowledge."""
import hashlib
import re


GUIDANCE = """
Before choosing a path, compare the observed service capabilities, versions, access,
and configuration clues. Distinguish observations from hypotheses. Prefer a small
check that discriminates between plausible paths over repeating one assumption.
Choose identity and access hypotheses from target output, not a familiar lab name,
an expected account naming pattern, or an earlier model plan. A principal that
appears only in a command or plan is not a discovered account. If a bounded
directory query does not support the sought identity class, record that result
and compare other access routes before querying similar filters again.
An inaccessible resource does not imply credentials are the only way forward.
For local privilege escalation, compare candidate chains by attacker-controlled
input, privileged consumer, trigger, and an observable result. Keep a promising
incomplete chain in view while testing a different lead. A group-writable directory
early in root's PATH is a control opportunity, but not proof of execution: identify
a privileged process that runs a command by name through that PATH. An absolute
command path bypasses PATH lookup. A noninteractive SSH command must not be assumed
to reproduce a login or PTY-triggered hook. When the consumer is unknown, prefer one bounded
read-only check of the relevant service/login configuration or process execution
over an exploit attempt based only on an old binary version. A package's upstream
version or file timestamp cannot establish whether a distribution backported a fix.
If a selected exploit fails during build or upload, repair that local prerequisite
before interpreting the target. After repeated identical target-side failures,
recompare unresolved candidate chains instead of varying the same payload again.
Do not infer vulnerability from a product name or banner alone. A precise version
is optional evidence, not a prerequisite for considering a capability-based hypothesis.
Unknown and not_observable are not absent, patched, or contradicted. After at most
two fingerprint checks for a scoped fact, use reachable capabilities and behavioral
prerequisite checks. Client banners and protocol compatibility values are not server
package releases. RPC/signing/tool errors do not disprove another working operation.
For every continuing decision provide check:{action:one of allowed_check_actions,
hypothesis, fact, resource,
principal, evidence:[{observation:1}] (optional exact quote; or {recon:1} or
{http_probe:1}),
expected_positive, expected_negative}. Use a stable fact/resource/principal across
equivalent tools; for a repeated check state retry_reason explaining changed evidence
or a specific transport limitation. Record only a concise test rationale, not private
reasoning. The capability ledger contains observed output, not verified exploitability.
Startup http_probes are also citeable as {http_probe:1}; they are not terminal
observations. Use their status, Location, final URL and response body before repeating
a web probe. For a named HTTPS virtual host, connect to the same authorized target IP
with a pinned Host/SNI resolution; a redirect hostname alone does not expand scope.
Evidence references are planning context, not a reason to stall an otherwise bounded
check. Prefer a valid source index without a quote to an invented or paraphrased quote.
For a web service, first inspect the followed landing page, links, forms, scripts,
redirects, TLS names, robots.txt and sitemap.xml. Then choose one bounded directory
or subdomain/virtual-host discovery task if the visible site leaves an access path unknown.
Use an evidence-supported hostname/domain, pin requests to the authorized target,
compare responses with a nonexistent-name/path baseline, and inspect an exact
installed wordlist before use. Treat DNS discovery and HTTP virtual hosts separately.
Report distinct routes and application behavior, not only hit counts; avoid repeating
completed startup probes or scanning unrelated hosts.
Aim for concise check text (about 500 characters per descriptive field); the accepted
limit is 4096 for hypothesis, fact, expected outcomes and research_decision. Preserve
the chosen action when correcting an oversized field. Resource/principal limits are 500.
recon_coverage records the startup scan's actual port range and completion separately
from its short list of open services. Reuse completed full TCP coverage; an unchanged
target with few open ports does not justify assuming the initial scan was a quick scan.
Do not use generic online password lists simply because an account was enumerated,
wordlists are installed, or no lockout was reported. No-lockout is a rate/lockout
constraint, not evidence for a weak password. Increasing a failed list is not a new
lead. Online credential validation uses check.action=credential_validation and
credential_test with candidates (each containing
value, observation, quote), max_attempts (1..20), and rationale. observation is the
one-based index into terminal observations, and quote must be an exact excerpt from
that observation's output containing the candidate. Test only those candidates,
within the stated candidate-validation cap across accounts/services, accounting for
lockout. Once a login succeeds, the same credential may be reused for bounded
access and permission checks in the delegated intent; this is not a new guess.
Use the plan to state the evidence, hypothesis and next discriminating check; do not
provide private reasoning. After negative evidence, compare unexplored capabilities
and missing prerequisites before retrying. Read the installed tool's help when flags
or protocol support are uncertain; do not transfer flags between tools. Preserve the
tested command's exit status when piping output to a logger. Authentication failures
are evidence against candidates, and transport errors do not prove tested coverage.
For offline hashcat runs inside a Bash heredoc, redirect hashcat's stdin from
/dev/null on every invocation, including --show. Otherwise the remaining script
can be read as interactive pause or quit keys. A cracked status proves offline
recovery only; cite the exact recovered value before online credential validation.
Background-job polling is not new target evidence. Hand back to the oracle when a
job repeatedly yields only counters, failed authentication or transport errors.
For a timing/callback test, establish how the server-side operation produces the
measured signal. Distinguish submission/acknowledgement time from backend completion;
asynchronous processing can invalidate that measurement. Verify callback reachability
before interpreting silence. Without a verified observation path, report no signal
for the tested inputs and leave the wider mechanism inconclusive. Do not promote a
proxy's negative conclusion into a proven absence of vulnerability. UDP open|filtered
is inconclusive, not a confirmed service or proof of absence. A client upload message
does not establish the server's internal spool filename, shell quoting or execution.
Choose one discriminating next check and state its limitations; avoid bundling unrelated
enumeration or writing elaborate code before resolving the decisive prerequisite.
"""

IMPLEMENTATION_MARKER = "\n\nOracle-authored implementation instructions:\n"

WORKER_GUIDANCE = """
Keep execution within the delegated objective and authentication limits. Do not add
generic password lists or enlarge a candidate set. If the objective lacks a password
candidate supported by target evidence, request oracle help before online guessing.
Do not turn a familiar host or lab name into an assumed account name or role.
Distinguish names in target output from names supplied by the plan or command.
After a verified positive result, follow one directly related evidence-gathering
branch within the remaining steps when the objective permits it. Do not report done
after the first success if access, identity, or permissions remain the stated goal.
Check the installed tool's help when flags or protocol support are uncertain. Preserve
the tested command's exit status when logging through a pipeline. Failed logins and
transport errors are not successful coverage. Monitoring an existing job is not new
target evidence; request oracle review after repeated counters or transport errors.
Respect the command timeout; do not use longer sleeps or move a timed-out job into
the background merely to avoid a limit. Report any already-running job in the handoff.
For hashcat or another tool that reads interactive keys, append </dev/null to its
command when running in a script or heredoc. Preserve the actual tool exit code;
a final echo or --show command must not hide a paused or aborted crack.
The default shell is POSIX /bin/sh. If Bash syntax is essential, set shell:"bash"
on the command action; HARP logs an explicit Bash wrapper and checks it with Bash.
Prefer one operation per command. For a compound script print literal === headings ===
and each operation's exit code. Capture output to a file, save rc=$? immediately,
then display it. Never use a final echo, cat or tee exit code as the probe's status.
Access denied is scoped to its resource and operation; preserve other working capabilities.
Report measured outcomes and tool errors separately from interpretations. No timing
delay/callback alone does not rule out an asynchronous or otherwise unobserved backend.
When reading saved output, reuse already-visible complete sections. Check the reported
file length and range before requesting another slice; do not reread overlapping
sections or request ranges past EOF merely to obtain a final summary.
For generated scripts use distinct outer and inner heredoc delimiters. Create and
syntax-check the helper before launching it. Keep local staging filenames simple;
pass an unusual remote filename separately through the tool's filename argument.
A slash is a path separator, even inside a quoted Unix filename. Before upload,
verify the exact local file exists. A failed creation/upload is a tool error, not
a negative target test. Do not poll a probe whose required input was never sent.
Use recon_coverage to reuse completed startup scans. Repeat only for a stated
coverage gap, changed route/access, or a recorded scan/transport failure.
For a delegated web discovery task, inspect visible routes before a bounded content
or virtual-host list. Check baseline responses to filter wildcard redirects and
soft-404 pages, then report actual distinct pages or host behavior. Keep HTTPS
requests pinned to the target IP while supplying the intended hostname for Host/SNI.
"""


def task_text(objective):
    return objective.split(IMPLEMENTATION_MARKER, 1)[0]


def online_guessing(decision):
    # Plans discuss alternatives and prohibitions; they are not action intent.
    check = decision.get("check")
    declared = check.get("action") if isinstance(check, dict) else None
    text = str(decision.get("objective", ""))
    text = " ".join(part for part in re.split(r"[.;\n]", text)
                    if not re.search(r"\b(?:do not|don't|never|without|no password|no credential)\b", part, re.I))
    guessing = re.search(r"\b(?:spray(?:ing)?|brute[ -]?forc\w*|dictionary|wordlist|password[ -]list|password candidates?|credential guessing|common passwords?|\d[\d,]*[ -]candidates?)\b", text, re.I)
    online = re.search(r"\b(?:passwords?|credentials?|authentication|logins?|spray(?:ing)?)\b", text, re.I)
    offline = re.search(r"\b(?:offline|hashcat|john)\b", text, re.I)
    implementation = str(decision.get("implementation", ""))
    tool = re.search(r"\b(?:hydra|medusa|ncrack)\s+(?:[^\n]*?\s)?-P\s|\bpatator\s+[^\n]*password=FILE", implementation)
    password_file = re.search(r"\b(?:nxc|netexec|crackmapexec)\s[^\n]*\s-p\s+[\"']?(?:\$\{?(?:WL|WORDLIST|PASSWORDS)\b|[^\s\"']+\.txt\b)", implementation, re.I)
    return bool(declared == "credential_validation" or tool or password_file or
                (declared is None and guessing and online and not offline))


def hashcat_recovered_value(observation, value):
    """Distinguish recovered plaintext from candidates shown during progress."""
    command = str(observation.get("command", ""))
    if not re.search(r"\bhashcat\b", command, re.I):
        return None
    output = str(observation.get("output", ""))
    if re.search(r"(?m)^Status\.{2,}: Cracked\s*$", output):
        for line in output.splitlines():
            if line.strip() == value:
                return line
            # A normal Hashcat crack prints hash:plaintext before its status
            # report. The prefix must look like a hash, not a progress field.
            prefix, separator, plaintext = line.rstrip().rpartition(":")
            if (separator and plaintext == value and
                    (prefix.startswith("$") or re.fullmatch(r"[0-9a-fA-F]{16,}", prefix)
                     or re.fullmatch(r"[0-9a-fA-F]{16,}", prefix.rsplit(":", 1)[-1]))):
                return line
    if "--show" in command:
        for line in output.splitlines():
            if re.fullmatch(r"\S{8,}:" + re.escape(value) + r"\s*", line):
                return line
    return None


def credential_test_issue(decision, observations):
    """Validate candidate provenance, not model-written claims of evidence."""
    test = decision.get("credential_test")
    if not online_guessing(decision) and isinstance(test, dict) and not test.get("candidates"):
        decision.pop("credential_test", None)
        return None
    if test is None:
        return ("Online guessing needs observed password candidates; choose another evidence-gathering step or supply credential_test."
                if online_guessing(decision) else None)
    if not isinstance(test, dict) or not isinstance(test.get("rationale"), str) or not test["rationale"].strip():
        return "credential_test requires a rationale and observed candidates."
    cap = test.get("max_attempts")
    candidates = test.get("candidates")
    if type(cap) is not int or not 1 <= cap <= 20 or not isinstance(candidates, list) or not 1 <= len(candidates) <= cap:
        return "credential_test requires 1..20 total attempts and no more candidates than attempts."
    for candidate in candidates:
        if not isinstance(candidate, dict):
            return "Each credential candidate requires value, observation and quote."
        index, value, quote = candidate.get("observation"), candidate.get("value"), candidate.get("quote")
        if (type(index) is int and 1 <= index <= len(observations) and
                isinstance(value, str) and value and len(value) <= 700 and
                (not isinstance(quote, str) or quote not in str(observations[index - 1].get("output", "")))):
            # Repair a paraphrased quote only when the cited offline crack
            # emitted the exact plaintext on its own line. Hashcat progress
            # candidates and attempted passwords are not recovered credentials.
            recovered_line = hashcat_recovered_value(observations[index - 1], value)
            if recovered_line:
                candidate["quote"] = recovered_line
                quote = candidate["quote"]
        if (type(index) is not int or not 1 <= index <= len(observations) or
                not isinstance(value, str) or not value or len(value) > 700 or
                not isinstance(quote, str) or not quote or len(quote) > 1500 or
                value not in quote or quote not in str(observations[index - 1].get("output", ""))):
            return "Credential candidates must cite an exact terminal observation excerpt containing their value."
        observation = observations[index - 1]
        if (re.search(r"\bhashcat\b", str(observation.get("command", "")), re.I) and
                not hashcat_recovered_value(observation, value)):
            return "Hashcat progress candidates are not recovered credentials; cite cracked or --show output."
    return None


def poll_command(command):
    """Conservatively recognize monitoring commands, not running an assessment tool."""
    if re.search(r"(?:^|[;&|]\s*|\b(?:do|then)\s+)(?:timeout\s+\d+\s+)?(?:/[\w/.-]+/)?(?:nohup|nmap|curl|wget|smbclient|rpcclient|nxc|netexec|hydra|python\d*|bash)\s", command):
        return False
    return bool(re.search(r"\b(?:ps\s+-|pgrep\s|tail\s|wc\s+-l|sleep\s+\d)", command) or
                re.search(r"\b(?:cat|sed|head|grep)\s[^\n]*(?:enum|scan|probe|log|checks|report|output|ports)[\w.-]*\.(?:txt|log|json)\b", command))


def result_state(result):
    """Return useful/monitoring/error status without treating counters as evidence."""
    if execution_feedback(result):
        return "error"
    scoped = result.get("outcomes", [])
    if scoped and all(row.get("host") != "local" and row.get("status") in
                      ("confirmed", "denied", "unsupported") for row in scoped):
        return "evidence" if any(row["status"] == "confirmed" for row in scoped) else "finding"
    output = re.sub(r"\x1b\[[0-9;]*m", "", str(result.get("output", ""))).strip()
    lines = [line for line in output.splitlines() if line.strip()]
    error = re.compile(r"(?:\b(?:NT_)?STATUS_(?:LOGON_FAILURE|ACCESS_DENIED)|broken pipe|connection (?:reset|refused|timed out)|does not support SMBv1)", re.I)
    errors = sum(bool(error.search(line)) for line in lines)
    positive = re.search(r"(?m)^.*\[\+\].*(?:\\[^\s:]+:|authenticated|login success|Pwn3d)|\buid=\d+\(|^[a-fA-F0-9]{32}$", output)
    if positive and result.get("exit_code") == 0:
        return "evidence"
    # Counted errors in a poll's saved report also indicate a deteriorating job.
    counters = re.search(r"(?:Broken Pipe|transport[_ ]errors?)\s*[:=]\s*([1-9]\d*)", output, re.I)
    if result.get("exit_code") != 0 or not output or errors >= max(3, len(lines) * .7) or counters:
        return "error"
    if poll_command(str(result.get("command", ""))):
        return "monitoring"
    return "evidence"


def execution_feedback(result):
    """Retain local prerequisite failures even when a trailing command exits zero."""
    output = str(result.get("output", ""))
    if ("hashcat" in str(result.get("command", "")).lower() and
            re.search(r"(?m)^Status\.{2,}: (?:Paused|Aborted \(Checkpoint\))\s*$", output)):
        return "Hashcat paused or aborted after reading interactive input. Redirect each hashcat invocation from /dev/null, preserve its exit status, and rerun a bounded offline check."
    if re.search(r"(?im)(?:^|\n)(?:[^\n]*:\s*\d+:\s*)?(?:Bad substitution|[^\n]*: Bad substitution)\s*$", output):
        return 'The command hit a runtime shell substitution error. Correct the expansion or explicitly select shell:"bash"; a successful -n check does not test expansion support.'
    if re.search(r"(?im)^(?:Error opening local file\b|[^\n]*cannot create [^\n]*: (?:Directory nonexistent|No such file or directory)|[^\n]*\.sh: (?:line \d+: )?[^\n]*: No such file or directory|[^\n]*:\s*\d+:\s*EOF: not found)", output):
        return "A local helper/input prerequisite failed. Use distinct heredoc delimiters and safe local staging paths; verify the exact input file exists before uploading. Fix this before polling or interpreting callback silence as a target result."
    return None


def evidence_fingerprint(result):
    if result_state(result) != "evidence":
        return None
    lines = []
    for line in str(result.get("output", "")).splitlines():
        if re.search(r"(?i)^\s*(?:===|---|Client started|Starting Nmap|Nmap done|exit_code=|\[\d{4}\]|\d+\s+\d+:\d+)|\b(?:attempts?|elapsed|log lines|Broken Pipe)\s*[:=]", line):
            continue
        line = re.sub(r"\x1b\[[0-9;]*m", "", line).strip()
        if line:
            lines.append(line)
    if not lines:
        return None
    return hashlib.sha256("\n".join(sorted(set(lines))).encode()).hexdigest()


def prepare_command(command, shell="sh"):
    if shell is None:
        shell = "sh"
    if shell not in ("sh", "bash"):
        raise ValueError('shell must be "sh" or "bash"')
    if shell == "sh":
        return command
    marker = "HARP_BASH_" + hashlib.sha256(command.encode()).hexdigest()[:16]
    while marker in command:
        marker += "X"
    return "/bin/bash <<'" + marker + "'\n" + command + "\n" + marker


def shell_issue(command):
    """Offer a repair hint after parser failure, never veto execution by pattern."""
    if re.match(r"\s*(?:/bin/)?bash\s", command):
        return None
    # Quoted heredoc bodies are data for the receiving command (including our
    # syntax probe), not executable syntax in the outer shell. Single-quoted
    # arguments and escaped characters likewise do not expand in this shell.
    executable = re.sub(r"(?m)(<<-?\s*(['\"])(\w+)\2[^\n]*\n)[\s\S]*?^\t*\3[ \t]*$", r"\1\3", command)
    executable = re.sub(r"'[^']*'|\\[^\n]", "''", executable)
    # Array assignments must be unquoted, while array expansions also execute
    # inside double quotes. sh -n alone does not catch bad array substitutions.
    unquoted = re.sub(r'"(?:\\.|[^"\\])*"', '""', executable)
    if (re.search(r"\$\{?PIPESTATUS\b|\[\[|\bdeclare\s+-[aA]|\bset\s+-[^\n;]*\bpipefail\b|\$\{[A-Za-z_]\w*\[[^\]\n]*\]", executable)
            or re.search(r"\b[A-Za-z_]\w*(?:\[[^\]\n]*\])?\+?=\s*\(", unquoted)):
        return 'Possible Bash-specific syntax. If Bash is intended, set shell:"bash" in the command action; otherwise correct the sh command.'
    return None


def shell_preflight(command):
    """Inspect active expansions and shell-script heredocs, not literal arguments.

    This is deliberately a narrow preflight, not a replacement shell parser.
    Expansion support is tested against the runtime shell by syntax_probe.
    """
    wrapped = re.fullmatch(r"/bin/bash <<'(HARP_BASH_[A-Za-z0-9_]+)'\n([\s\S]*)\n\1", command)
    if wrapped:
        result = shell_preflight(wrapped[2])
        return {**result, "array_expansion": None}  # Bash owns these expansions.
    quote, frames, pending = None, [], []
    array, issue, index, line_start = None, None, 0, 0
    while index < len(command):
        char = command[index]
        if quote == "'":
            if char == "'":
                quote = None
            index += 1
            continue
        if char == "\\":
            index += 2
            continue
        if char == "#" and quote is None and (index == 0 or command[index - 1] in " \t\n;|&()"):
            index = command.find("\n", index)
            if index < 0:
                break
            continue
        if char == "'" and quote is None:
            quote = "'"
        elif char == '"':
            quote = None if quote == '"' else '"'
        elif command.startswith("$(", index):
            frames.append([quote, 1])
            quote = None
            index += 2
            continue
        elif frames and quote is None and char in "()":
            frames[-1][1] += 1 if char == "(" else -1
            if frames[-1][1] == 0:
                quote = frames.pop()[0]
        elif command.startswith("${", index):
            found = re.match(r"\$\{[A-Za-z_]\w*\[[^\]\n]+\][^}\n]*\}", command[index:])
            if found:
                array = array or found[0]
        elif quote is None and command.startswith("<<", index):
            found = re.match(r"<<(-?)[ \t]*(['\"]?)([A-Za-z_]\w*)\2", command[index:])
            if found:
                pending.append((found[3], bool(found[2]), bool(found[1]), command[line_start:index]))
                index += len(found[0])
                continue
        if char == "\n":
            index += 1
            for marker, quoted, tabs, header in pending:
                end = re.search(r"(?m)^" + (r"\t*" if tabs else "") + re.escape(marker) + r"$", command[index:])
                body = command[index:index + end.start()] if end else command[index:]
                shell_script = bool(re.search(r"\.sh(?:['\"]|\s|$)", header) or re.match(r"#![^\n]*\b(?:ba|da|k|z)?sh\b", body))
                if shell_script:
                    # Reusing the outer delimiter closes the file-writing heredoc
                    # at the inner terminator; the rest runs in the wrong shell.
                    if re.search(r"(?m)^\s*cat\b[^\n]*<<-?\s*['\"]?" + re.escape(marker) + r"(?:['\"]|\s|$)", body):
                        issue = "Generated shell script reuses its outer heredoc delimiter. Use distinct outer and inner delimiters, then syntax-check the saved helper before launching it."
                if not quoted:
                    found = re.search(r"(?<!\\)\$\{[A-Za-z_]\w*\[[^\]\n]+\][^}\n]*\}", body)
                    if found:
                        array = array or found[0]
                index = index + end.end() if end else len(command)
                if index < len(command) and command[index] == "\n":
                    index += 1
            pending = []
            line_start = index
            continue
        index += 1
    return {"array_expansion": array, "issue": issue}


def syntax_probe(command):
    match = re.match(r"/bin/bash <<'(HARP_BASH_[A-Za-z0-9_]+)'\n([\s\S]*)\n\1$", command)
    shell, body = ("bash", match[2]) if match else ("sh", command)
    marker = "HARP_SYNTAX_" + hashlib.sha256(body.encode()).hexdigest()[:16]
    while marker in body:
        marker += "X"
    probe = shell + " -n <<'" + marker + "'\n" + body + "\n" + marker
    if shell == "sh" and shell_preflight(command)["array_expansion"]:
        # Only expand a fixed, unset local variable. Never execute the user's
        # command to validate it. Some /bin/sh implementations support arrays;
        # let the selected runtime determine that instead of vetoing by regex.
        probe = 'sh -c \'unset HARP_ARRAY_CHECK; : "${HARP_ARRAY_CHECK[0]-}"\' &&\n' + probe
    return probe
