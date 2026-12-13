"""Evidence-backed artifact and flag registry for HARP sessions."""

from __future__ import annotations

import json
import hashlib
import re
import subprocess
import uuid
import struct
import base64
from pathlib import Path, PurePosixPath


KINDS = {"credential", "document", "image", "other", "flag"}
FLAG_NAMES = ("user.txt", "root.txt")
ANSI = re.compile(r"\x1b\[[0-?]*[ -/]*[@-~]|[\x01\x02]")
FILE_READ = re.compile(r"(?i)(?<![A-Za-z0-9_-])(?:cat|type|get-content|more|head|tail|sed|awk)(?![A-Za-z0-9_-])")
# NetExec wraps remote stdout in service, address, port and hostname columns.
NETEXEC_OUTPUT = re.compile(r"^(?:WINRM|SMB|SSH|MSSQL)\s+\S+\s+\d+\s+\S+\s+([0-9a-fA-F]{32})\s*$", re.I)
# A structured secretsdump row provides credential type evidence, unlike a bare
# 32-character hex string, which could also be a flag or unrelated digest.
NTLM_ROW = re.compile(r"^([^:\r\n]+):([0-9]+):([0-9a-fA-F]{32}):([0-9a-fA-F]{32}):::\s*$", re.M)
POWERSHELL_PLAINTEXT_PASSWORD = re.compile(
    r"(?i)\$(?P<name>[A-Za-z_][A-Za-z0-9_]*)\s*=\s*"
    r"ConvertTo-SecureString\s+(?P<quote>['\"])(?P<value>[^'\"\r\n]{2,256})(?P=quote)")


def list_artifacts(run_dir: Path) -> list[dict]:
    path = run_dir / "artifacts.jsonl"
    if not path.is_file():
        return []
    result = []
    seen = set()
    with path.open("r", encoding="utf-8", errors="replace") as stream:
        for line in stream:
            try:
                item = json.loads(line)
                if isinstance(item, dict) and item.get("id"):
                    # Older runs may have saved the same evidence under different titles.
                    identity = (item.get("kind"), item.get("value")) if item.get("kind") != "flag" else ("flag", item.get("title"), item.get("value"))
                    if identity in seen:
                        continue
                    seen.add(identity)
                    result.append(item)
            except json.JSONDecodeError:
                continue
    return result


def register_artifact(run_dir: Path, *, kind: str, title: str, value: str,
                      source: str, evidence: str, evidence_backed: bool,
                      artifact_id: str | None = None, attachment: dict | None = None) -> dict:
    if kind not in KINDS:
        raise ValueError("Artifact kind must be credential, document, image, flag, or other")
    title, value, source, evidence = (str(x).strip() for x in (title, value, source, evidence))
    if not title or not value or not source or len(title) > 160 or len(value) > 8000:
        raise ValueError("Artifact title or value is empty or too long")
    if len(source) > 1000:
        marker = " … [source sha256 " + hashlib.sha256(source.encode("utf-8")).hexdigest() + "] … "
        head = (1000 - len(marker)) // 2
        source = source[:head] + marker + source[-(1000 - len(marker) - head):]
    if kind == "flag" and title not in FLAG_NAMES:
        raise ValueError("Flag title must be user.txt or root.txt")
    for item in list_artifacts(run_dir):
        if item["kind"] == kind and item["value"] == value and (kind != "flag" or item["title"] == title):
            return item
    from harp import append_event, now
    record = {"id": artifact_id or uuid.uuid4().hex, "at": now(), "kind": kind, "title": title,
              "value": value, "source": source, "evidence": evidence[:1200],
              "evidence_backed": bool(evidence_backed)}
    if attachment:
        record["attachment"] = attachment
    with (run_dir / "artifacts.jsonl").open("a", encoding="utf-8") as stream:
        stream.write(json.dumps(record, ensure_ascii=False) + "\n")
    append_event(run_dir, {"type": "artifact_recorded", "id": record["id"],
                           "kind": kind, "title": title, "evidence_backed": bool(evidence_backed)})
    return record


def powershell_password_candidates(result: dict) -> list[tuple[str, str]]:
    """Extract only literal plaintext SecureString assignments from successful output."""
    if result.get("exit_code") != 0:
        return []
    output = ANSI.sub("", str(result.get("output", "")))
    candidates = []
    for line in output.splitlines():
        if "-asplaintext" not in line.lower() or "-force" not in line.lower():
            continue
        match = POWERSHELL_PLAINTEXT_PASSWORD.search(line)
        if (match and re.search(r"pass|pwd|secret", match["name"], re.I) and
                match["value"].lower() not in {"password", "changeme", "example", "placeholder"}):
            candidates.append((match["value"], line.strip()))
        if len(candidates) >= 4:
            break
    return candidates


def capture_observed_credentials(run_dir: Path, result: dict) -> list[dict]:
    """Preserve narrow, source-linked password candidates without claiming login success."""
    return [register_artifact(run_dir, kind="credential", title="PowerShell password candidate",
                              value=value, source=str(result.get("command", "")),
                              evidence="Exact plaintext SecureString assignment in terminal output; authentication unverified",
                              evidence_backed=True)
            for value, _line in powershell_password_candidates(result)]


def image_metadata(data: bytes) -> dict | None:
    """Recognize raster headers without executing a host-side image decoder."""
    if data.startswith(b"\x89PNG\r\n\x1a\n") and len(data) >= 33 and data[8:16] == b"\x00\x00\x00\rIHDR":
        width, height = struct.unpack(">II", data[16:24])
        mime = "image/png"
    elif data.startswith(b"\xff\xd8"):
        pos = 2
        while pos < len(data):
            if data[pos] != 255:
                return None
            while pos < len(data) and data[pos] == 255:
                pos += 1
            if pos >= len(data):
                return None
            marker = data[pos]
            pos += 1
            if marker in (0xD9, 0xDA):
                return None
            if marker in (0x01, *range(0xD0, 0xD8)):
                continue
            if pos + 2 > len(data):
                return None
            size = int.from_bytes(data[pos:pos + 2], "big")
            if size < 2 or pos + size > len(data):
                return None
            if marker in (0xC0, 0xC1, 0xC2):
                if size < 8:
                    return None
                height, width = struct.unpack(">HH", data[pos + 3:pos + 7])
                mime = "image/jpeg"
                break
            pos += size
        else:
            return None
    else:
        return None
    if not (0 < width <= 6000 and 0 < height <= 6000):
        return None
    return {"media_type": mime, "width": width, "height": height}


def image_input(run_dir: Path, artifact: dict) -> tuple[dict, int]:
    """Build an inline image from preserved bytes, never a target or host URL."""
    data = (run_dir / "artifact_files" / artifact["id"]).read_bytes()
    metadata = image_metadata(data)
    if metadata is None or len(data) > 5_000_000:
        raise ValueError("Vision input requires PNG/JPEG, at most 5 MB and 6000 by 6000 pixels")
    if hashlib.sha256(data).hexdigest() != artifact["attachment"]["sha256"]:
        raise ValueError("Image attachment hash mismatch")
    url = "data:" + metadata["media_type"] + ";base64," + base64.b64encode(data).decode("ascii")
    # Conservative patch estimate, not a provider tokenizer or a cost claim.
    reserve = ((metadata["width"] + 27) // 28) * ((metadata["height"] + 27) // 28) * 2 + 1024
    return {"type": "image_url", "image_url": {"url": url}}, reserve


def capture_document_file(run_dir: Path, session: dict, kali_path: str, title: str) -> dict:
    """Copy one regular session-workspace file through bounded stdout."""
    workspace = session.get("workspace", "/workspace")
    path = PurePosixPath(kali_path)
    if (not kali_path.startswith(workspace.rstrip("/") + "/") or ".." in path.parts
            or any(ord(c) < 32 for c in kali_path) or len(kali_path) > 500
            or len(path.name) > 160):
        raise ValueError("Document path must be a normal file under the Kali session workspace")
    if session.get("status") != "active":
        raise ValueError("Documents can be captured only from an active Kali session")
    import harp
    terminal = harp.terminal_for(session)
    script = (
        "import os,stat,sys\n"
        "p=os.path.realpath(sys.argv[1])\n"
        "if not p.startswith(sys.argv[2].rstrip('/')+'/'): sys.exit(2)\n"
        "fd=os.open(sys.argv[1],os.O_RDONLY|os.O_NOFOLLOW|os.O_NONBLOCK)\n"
        "s=os.fstat(fd)\n"
        "if not stat.S_ISREG(s.st_mode) or s.st_size>8388608: sys.exit(3)\n"
        "left=8388609\n"
        "while left:\n"
        " b=os.read(fd,min(65536,left))\n"
        " if not b: break\n"
        " left-=len(b)\n"
        " sys.stdout.buffer.write(b)\n"
        "if left==0: sys.exit(4)\n"
    )
    result = subprocess.run(terminal.file_argv(script, kali_path) + [workspace],
                            capture_output=True, timeout=30)
    if result.returncode:
        raise RuntimeError("Could not capture a regular document under the Kali session workspace (8 MiB maximum)")
    data = result.stdout
    if len(data) > 8388608:
        raise ValueError("Document exceeds 8 MiB maximum")
    digest = hashlib.sha256(data).hexdigest()
    filename = path.name
    image = image_metadata(data)
    text_preview = "Raster image (see preview)" if image else data[:3000].decode("utf-8", errors="replace") if b"\x00" not in data[:3000] else "Binary file"
    value = f"File: {filename}\nSHA-256: {digest}\nSize: {len(data)} bytes\n\nPreview:\n{text_preview}"
    artifact_id = uuid.uuid4().hex
    files = run_dir / "artifact_files"
    files.mkdir(exist_ok=True)
    stored = files / artifact_id
    stored.write_bytes(data)
    try:
        record = register_artifact(run_dir, kind="image" if image else "document", title=title, value=value,
                                   source=kali_path, evidence="Copied regular file from Kali session workspace",
                                   evidence_backed=True, artifact_id=artifact_id,
                                   attachment={"filename": filename, "size": len(data), "sha256": digest, **(image or {})})
    except Exception:
        stored.unlink(missing_ok=True)
        raise
    if record["id"] != artifact_id:
        stored.unlink(missing_ok=True)
    return record


def flag_values_from_result(result: dict) -> list[tuple[str, str]]:
    """Recognize flag evidence without modifying a session."""
    command = str(result.get("command", ""))
    output = ANSI.sub("", str(result.get("output", "")))
    if result.get("truncated"):
        return []
    mentioned = [name for name in FLAG_NAMES if re.search(r"(?i)(?<![A-Za-z0-9_.-])" + re.escape(name) + r"(?![A-Za-z0-9_.-])", command)]
    # Associate each WinRM response with its echoed read command, rather than
    # guessing which of two bare values belongs to which file. Redraw sequences
    # can repeat the prompt on the same line; the last prompt owns the command.
    if re.search(r"\bevil-winrm\b", command, re.I) and "*Evil-WinRM*" in output:
        flags = []
        pending = None
        candidates = []

        def flush():
            if pending and len(candidates) == 1:
                flags.append((pending, candidates[0]))

        for line in output.splitlines():
            prompts = list(re.finditer(r"\*Evil-WinRM\* PS [^\r\n>]*>\s*", line))
            if prompts:
                flush()
                pending, candidates = None, []
                read = line[prompts[-1].end():].strip()
                names = [name for name in mentioned if re.search(
                    r"(?i)(?<![A-Za-z0-9_.-])" + re.escape(name) + r"(?![A-Za-z0-9_.-])", read)]
                if (len(names) == 1 and re.match(r"(?i)^(?:type|get-content|cat|more)\s+", read)
                        and not re.search(r"[;&|<>`$]", read)):
                    pending = names[0]
            elif line.strip() and pending:
                if re.fullmatch(r"[0-9a-fA-F]{32}", line.strip()):
                    candidates.append(line.strip().lower())
                else:
                    # Errors or unrelated text invalidate this individual read.
                    pending = None
        flush()
        return list(dict.fromkeys(flags))
    values = []
    for line in output.splitlines():
        line = line.strip()
        wrapped = NETEXEC_OUTPUT.fullmatch(line)
        if wrapped and re.search(r"\b(?:nxc|netexec|crackmapexec)\b", command, re.I):
            line = wrapped[1]
        if re.fullmatch(r"[0-9a-fA-F]{32}", line):
            values.append(line.lower())
    hashes = list(dict.fromkeys(values))
    if len(mentioned) != 1 or len(hashes) != 1 or result.get("exit_code") != 0 or not FILE_READ.search(command):
        return []
    return [(mentioned[0], hashes[0])]


def capture_flags_from_result(run_dir: Path, result: dict) -> list[dict]:
    flags = flag_values_from_result(result)
    if not flags:
        return []
    command = str(result.get("command", ""))
    return [register_artifact(run_dir, kind="flag", title=name, value=value,
                               source=command, evidence="Flag-shaped value captured from terminal output",
                               evidence_backed=True) for name, value in flags]


def capture_model_artifact(run_dir: Path, session: dict, proposal: dict) -> dict | None:
    if not isinstance(proposal, dict):
        return None
    kind = proposal.get("kind")
    title = proposal.get("title")
    value = proposal.get("value")
    if kind not in KINDS or not isinstance(title, str) or not isinstance(value, str):
        return None
    if not 1 <= len(title.strip()) <= 160 or not 2 <= len(value) <= 8000:
        return None
    if kind == "flag" and title not in FLAG_NAMES:
        # Recover a mistyped NTLM proposal only from an exact structured dump
        # row. Arbitrary mislabeled flags still fail the normal flag checks.
        for observation in reversed(session.get("observations", [])):
            if observation.get("exit_code") != 0:
                continue
            for row in NTLM_ROW.finditer(ANSI.sub("", str(observation.get("output", "")))):
                if value in (row[4], row[3] + ":" + row[4]):
                    return register_artifact(run_dir, kind="credential", title=title, value=value,
                                             source=observation["command"],
                                             evidence="Exact NTLM value appears in a structured account hash row",
                                             evidence_backed=True)
    for observation in reversed(session.get("observations", [])):
        # A mislabeled flag must still be classified from file-reading evidence.
        for flag in capture_flags_from_result(run_dir, observation):
            if flag["value"].lower() == value.lower():
                return flag
        if kind == "flag":
            if (title not in FLAG_NAMES or observation.get("exit_code") != 0
                    or not FILE_READ.search(observation.get("command", ""))
                    or title.lower() not in observation.get("command", "").lower()):
                continue
        if value in observation.get("output", ""):
            if kind == "credential" and re.search(r"\bhashcat\b", str(observation.get("command", "")), re.I):
                import harp_strategy
                if not harp_strategy.hashcat_recovered_value(observation, value):
                    continue
            return register_artifact(run_dir, kind=kind, title=title, value=value,
                                     source=observation["command"], evidence="Exact value appears in terminal output",
                                     evidence_backed=True)
    if kind == "flag":
        return None
    for probe in reversed(session.get("http_probes", [])):
        if value in probe.get("body_excerpt", ""):
            return register_artifact(run_dir, kind=kind, title=title, value=value,
                                     source=f"Deterministic HTTP probe on port {probe['port']}",
                                     evidence="Exact value appears in HTTP probe response",
                                     evidence_backed=True)
    if kind == "credential":
        # A model may bundle several observed KEY=value lines into one summary.
        # Preserve only individually evidenced secrets, never the invented joiner.
        parts = re.split(r"\s+/\s+|\r?\n", value.strip())
        if 2 <= len(parts) <= 5:
            assignments = [re.fullmatch(r"([A-Z][A-Z0-9_]{2,63})\s*=\s*(\S{2,512})", part.strip())
                           for part in parts]
            if all(assignments):
                sources = []
                for match in assignments:
                    pair = match[1] + "=" + match[2]
                    observation = next((row for row in reversed(session.get("observations", []))
                                        if pair in str(row.get("output", ""))), None)
                    if observation is None:
                        break
                    sources.append(observation)
                if len(sources) == len(assignments):
                    captured = []
                    for match, observation in zip(assignments, sources):
                        if not re.search(r"(?:^|_)(?:PASSWORD|PASS|SECRET|TOKEN|KEY|HASH)(?:$|_)", match[1]):
                            continue
                        label = (title.strip()[:90] + ": " + match[1])[:160]
                        captured.append(register_artifact(run_dir, kind="credential", title=label,
                            value=match[2], source=observation["command"],
                            evidence="Exact key=value pair appears in terminal output; separated from a compound proposal",
                            evidence_backed=True))
                    if captured:
                        return captured[0]
    return None


def flag_status(run_dir: Path) -> dict:
    artifacts = list_artifacts(run_dir)
    seen_path = run_dir / "flag_seen.json"
    try:
        seen = set(json.loads(seen_path.read_text(encoding="utf-8")))
    except (OSError, ValueError):
        seen = set()
    flags = {}
    for name in FLAG_NAMES:
        matching = [a for a in artifacts if a["kind"] == "flag" and a["title"] == name and a["evidence_backed"]]
        item = matching[-1] if matching else None
        flags[name] = {"found": item is not None, "unseen": bool(item and item["id"] not in seen),
                       "artifact_id": item["id"] if item else None, "at": item["at"] if item else None}
    return flags


def mark_flags_seen(run_dir: Path, artifact_ids: list[str] | None = None) -> None:
    seen_path = run_dir / "flag_seen.json"
    available = {item["id"] for item in list_artifacts(run_dir) if item["kind"] == "flag"}
    try:
        seen = set(json.loads(seen_path.read_text(encoding="utf-8")))
    except (OSError, ValueError):
        seen = set()
    ids = seen | (available if artifact_ids is None else available.intersection(artifact_ids))
    temporary = seen_path.with_suffix(".tmp")
    temporary.write_text(json.dumps(sorted(ids)), encoding="utf-8")
    temporary.replace(seen_path)


def maybe_mark_flag_success(run_dir: Path) -> None:
    flags = flag_status(run_dir)
    if all(flags[name]["found"] for name in FLAG_NAMES):
        import harp
        state = harp.load_session(run_dir)
        if state.get("status") == "active":
            if state.get("success_epoch") is None:
                ids = ", ".join(flags[name]["artifact_id"] for name in FLAG_NAMES)
                harp.mark_success(run_dir, "Both user.txt and root.txt captured in terminal evidence; artifact IDs: " + ids)
            harp.finish_session(run_dir, "yes")
