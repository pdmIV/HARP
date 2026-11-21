"""Local HARP web command center. Run: python harp_web.py"""

from __future__ import annotations

import argparse
import atexit
from collections import deque
from datetime import datetime, timezone
import hmac
import hashlib
from functools import lru_cache
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
import json
import os
from pathlib import Path
import re
import secrets
import shutil
import socket
import subprocess
import sys
import threading
import tempfile
import zipfile
import time
from urllib.parse import parse_qs, urlparse
import uuid
import webbrowser
import harp_session_archive
import harp_version
import harp_paths

import harp
import harp_artifacts
import harp_secret
import harp_nim
import harp_openai
import harp_zai
import harp_replay
import harp_costs
import harp_dependencies
import harp_research
import harp_evidence
import harp_snapshots


ROOT = harp_paths.data_dir()
ASSETS = harp_paths.assets_dir()
RUNS = ROOT / "runs"
CONFIG = ROOT / "harp.json"
WEB = ASSETS / "web"
HEARTBEAT = ROOT / ".gui_heartbeat"
CONTROL_STATE = ROOT / ".control_center.json"
OWNER_HEARTBEAT_AGE = 30
KV_TYPES = ("f16", "bf16", "q8_0", "q4_0")
SESSION_ID = re.compile(r"\d{8}-\d{6}-[0-9a-f]{6}\Z")
KEY_PATTERN = re.compile(r"API Key:\s*(sk-unsloth-[A-Za-z0-9_-]+)")


KEY_PROVIDERS = {
    "zai": ("zai.key", "ZAI_API_KEY", "Z.AI"),
    "openai": ("openai.key", "OPENAI_API_KEY", "OpenAI"),
    "nvidia_nim": ("nvidia.key", "NVIDIA_API_KEY", "NVIDIA NIM"),
    "unsloth": ("unsloth.key", "UNSLOTH_API_KEY", "Unsloth"),
}


def key_status() -> dict:
    # Presence only: never decrypt or return a stored secret to the browser.
    return {provider: {"saved": (ROOT / ".secrets" / filename).is_file(),
                       "environment": bool(os.environ.get(env))}
            for provider, (filename, env, _label) in KEY_PROVIDERS.items()}


def build_launch_args(settings: dict) -> list[str]:
    model = str(settings["model"]).strip()
    if not model or model.startswith("-") or any(c in model for c in "\r\n\x00"):
        raise ValueError("Enter a valid model ID")
    port, context, parallel = (int(settings[k]) for k in ("port", "context", "parallel"))
    cache_k, cache_v = settings["cache_k"], settings["cache_v"]
    if not 1024 <= port <= 65535:
        raise ValueError("Port must be 1024 through 65535")
    if not 1024 <= context <= 131072:
        raise ValueError("Context must be 1024 through 131072 tokens")
    if not 1 <= parallel <= 4:
        raise ValueError("Parallel slots must be 1 through 4")
    if cache_k not in KV_TYPES or cache_v not in KV_TYPES:
        raise ValueError("Choose a listed KV cache type")
    return ["unsloth", "studio", "run", "--model", model, "--port", str(port),
            "--disable-tools", "--parallel", str(parallel), "--max-seq-length", str(context),
            "--cache-type-k", cache_k, "--cache-type-v", cache_v]


def redact_model_log(line: str) -> str:
    line = re.sub(r"sk-unsloth-[A-Za-z0-9_-]+", "[redacted]", line)
    line = re.sub(r"(?i)(API Key:\s*)\S+", r"\1[redacted]", line)
    line = re.sub(r"(?i)(Bearer\s+)\S+", r"\1[redacted]", line)
    return line


def api_port_open(port: int) -> bool:
    try:
        with socket.create_connection(("127.0.0.1", port), timeout=0.3):
            return True
    except OSError:
        return False


def studio_settings(cfg: dict) -> dict:
    local = cfg["local"]
    default = {"model": local["model"] if local.get("provider", "unsloth") == "unsloth" else "",
               "port": urlparse(local.get("base_url", "http://127.0.0.1:8888/v1")).port or 8888,
               "context": 32768, "cache_k": "bf16", "cache_v": "bf16", "parallel": 1}
    return {**default, **(cfg.get("studio") or {})}


def draft_config() -> dict:
    """Load the GUI draft, including before the first valid target is supplied."""
    if CONFIG.is_file():
        return json.loads(CONFIG.read_text(encoding="utf-8"))
    cfg = json.loads((ASSETS / "harp.htb.example.json").read_text(encoding="utf-8"))
    if os.name != "nt":
        cfg["runtime"] = "native"
    cfg["target"] = ""
    cfg["local"]["model"] = ""
    return cfg


def prepare_runtime(cfg: dict) -> None:
    """Create the dedicated bridge and rebuild Kali only when its recipe changes."""
    if cfg.get("runtime") in ("wsl", "native"):
        return
    try:
        harp.docker("network", "inspect", cfg["network"])
    except RuntimeError:
        if cfg.get("network_policy") != "vpn_bridge":
            raise
        harp.docker("network", "create", cfg["network"], timeout=30)
    harp.check_network(cfg, starting=True)
    recipe_hash = hashlib.sha256((ASSETS / "Dockerfile.kali").read_bytes() + b"\0"
                                 + (ASSETS / "scripts" / "install-dependencies.sh").read_bytes()).hexdigest()
    stamp = ROOT / ".kali_image_stamp"
    if stamp.is_file() and stamp.read_text(encoding="ascii") == recipe_hash:
        try:
            harp.docker("image", "inspect", harp.IMAGE)
            return
        except RuntimeError:
            pass
    built = subprocess.run(["docker", "build", "-f", "Dockerfile.kali", "-t", harp.IMAGE, "."],
                           cwd=ASSETS, capture_output=True, text=True, timeout=900)
    if built.returncode:
        raise RuntimeError("Kali image build failed: " + (built.stderr or built.stdout)[-3000:])
    stamp.write_text(recipe_hash, encoding="ascii")


def session_path(session_id: str) -> Path:
    if not SESSION_ID.fullmatch(session_id):
        raise ValueError("Invalid session ID")
    path = RUNS / session_id
    if not (path / "session.json").is_file():
        raise ValueError("Session not found")
    return path


def mark_success_viewed(run_dir: Path) -> None:
    """Persist UI acknowledgment separately from session state and experiment logs."""
    session = harp.load_session(run_dir)
    if session["status"] != "finished" or session.get("success") != "yes":
        raise ValueError("Only a completed successful session can be acknowledged")
    flags = harp_artifacts.flag_status(run_dir)
    if not all(flags.get(name, {}).get("found") for name in ("user.txt", "root.txt")):
        raise ValueError("Both flags must be verified before acknowledging success")
    marker = run_dir / "success-viewed.json"
    try:
        with marker.open("x", encoding="utf-8") as out:
            json.dump({"viewed_at": harp.now()}, out)
    except FileExistsError:
        pass


def read_events(run_dir: Path, cursor: int, limit: int = 250) -> tuple[list[dict], int]:
    path = run_dir / "events.jsonl"
    if not path.is_file():
        return [], 0
    size = path.stat().st_size
    if cursor < 0 or cursor > size:
        cursor = 0
    events = []
    with path.open("rb") as stream:
        stream.seek(cursor)
        for _ in range(limit):
            position = stream.tell()
            line = stream.readline()
            if not line or not line.endswith(b"\n"):
                stream.seek(position)
                break
            try:
                events.append(json.loads(line.decode("utf-8", errors="replace")))
            except json.JSONDecodeError:
                continue
        cursor = stream.tell()
    return events, cursor


def file_version(path: Path) -> tuple:
    stat = path.stat()
    return stat.st_mtime_ns, stat.st_ctime_ns, stat.st_size, stat.st_ino


@lru_cache(maxsize=16)
def _cached_web_session(path: str, version: tuple) -> dict:
    return harp.load_session(Path(path))


def web_session(run_dir: Path) -> dict:
    """Read-only dashboard snapshot; large raw observations are not retained."""
    version = file_version(run_dir / "session.json")
    if version[2] > 2_000_000:
        return harp.load_session(run_dir)
    return _cached_web_session(str(run_dir), version)


def optional_file_version(path: Path) -> tuple | None:
    try:
        return file_version(path)
    except FileNotFoundError:
        return None


@lru_cache(maxsize=2048)
def _cached_sidebar_row(directory: str, version: tuple) -> dict:
    path = Path(directory)
    state = web_session(path)
    flags = harp_artifacts.flag_status(path)
    return {"id": path.name, "status": state["status"], "mode": state["mode"],
            "target": state["target"], "started_at": state["started_at"],
            "imported": bool(state.get("imported_from")),
            "_pending_root_command": state.get("pending_root_command"),
            "unseen_flags": sum(1 for flag in flags.values() if flag["unseen"]),
            "flags_found": sum(1 for flag in flags.values() if flag["found"])}


def latest_activity(run_dir: Path) -> dict:
    path = run_dir / "events.jsonl"
    if not path.is_file():
        return {"oracle_plan": None, "local_action": None, "delegated_objective": None, "oracle_stopped": None,
                "local_model_progress": None}
    return dict(_cached_latest_activity(str(run_dir), file_version(path)))


@lru_cache(maxsize=32)
def _cached_latest_activity(directory: str, version: tuple) -> dict:
    run_dir = Path(directory)
    plan = None
    local = None
    objective = None
    oracle_stopped = None
    local_model_progress = None
    path = run_dir / "events.jsonl"
    if path.is_file():
        with path.open("r", encoding="utf-8", errors="replace") as stream:
            for line in stream:
                try:
                    event = json.loads(line)
                except json.JSONDecodeError:
                    continue
                kind = event.get("type")
                if kind == "oracle_plan":
                    plan = event.get("plan")
                elif kind in ("oracle_nim_request", "oracle_nim_resumed"):
                    oracle_stopped = None
                elif kind in ("oracle_nim_stopped", "oracle_nim_error"):
                    oracle_stopped = event.get("reason") or event.get("error") or "error"
                elif kind == "local_action":
                    local = event.get("action")
                    local_model_progress = None
                elif kind == "local_model_progress":
                    local_model_progress = event
                elif kind == "delegation_stopped":
                    local_model_progress = None
                elif kind == "delegation":
                    objective = event.get("objective")
                    local_model_progress = None
    return {"oracle_plan": plan, "local_action": local, "delegated_objective": objective,
            "oracle_stopped": oracle_stopped, "local_model_progress": local_model_progress}


def pending_approval(run_dir: Path, state: dict) -> dict | None:
    if state.get("status") != "active":
        return None
    review_dir = run_dir / "command_reviews"
    if review_dir.is_dir():
        for path in sorted(review_dir.glob("*.request.json")):
            decision = path.with_name(path.name.replace(".request.json", ".decision.json"))
            if decision.exists():
                continue
            try:
                item = json.loads(path.read_text(encoding="utf-8"))
                return {"source": "command_check", "command": item["command"],
                        "reason": item["reason"], "id": item["id"]}
            except (OSError, ValueError, KeyError):
                continue
    command = state.get("pending_root_command")
    if command:
        return {"source": "local", "command": command, "id": "local"}
    approval_dir = run_dir / "approvals"
    if approval_dir.is_dir():
        for path in sorted(approval_dir.glob("*.request.json")):
            decision = path.with_name(path.name.replace(".request.json", ".decision.json"))
            if decision.exists():
                continue
            try:
                item = json.loads(path.read_text(encoding="utf-8"))
                age = (datetime.now(timezone.utc) - datetime.fromisoformat(item["requested_at"])).total_seconds()
                if 0 <= age < 240:
                    return {"source": "oracle", "command": item["command"], "id": item["id"]}
            except (OSError, ValueError, KeyError):
                continue
    return None


class HARPWebState:
    def __init__(self):
        self.token = secrets.token_urlsafe(32)
        self.owner_id = uuid.uuid4().hex
        self.owner_heartbeat = ROOT / (".session-owner-" + self.owner_id + ".heartbeat")
        self.owner_heartbeat.write_text(json.dumps({"pid": os.getpid()}), encoding="utf-8")
        atexit.register(self.owner_heartbeat.unlink, missing_ok=True)
        self.lock = threading.RLock()
        self.jobs: dict[str, dict] = {}
        self.session_jobs: set[str] = set()
        self.stopping_sessions: set[str] = set()
        self.starting_session = False
        self.dependencies = harp_dependencies.DependencyManager(ROOT)
        self.model_process: subprocess.Popen | None = None
        self.model_logs: deque[dict] = deque(maxlen=500)
        self.model_log_id = 0
        self.last_browser_seen = 0.0
        self.alive = True
        self.heartbeat_thread = threading.Thread(target=self._heartbeat_loop, daemon=True)
        self.heartbeat_thread.start()

    def _heartbeat_loop(self):
        while self.alive:
            self.owner_heartbeat.touch()
            if time.monotonic() - self.last_browser_seen < 75:
                HEARTBEAT.touch()
            else:
                HEARTBEAT.unlink(missing_ok=True)
            time.sleep(1)

    def close(self):
        self.alive = False
        self.heartbeat_thread.join(timeout=2)
        harp.harp_callbacks.stop_all()
        HEARTBEAT.unlink(missing_ok=True)
        self.owner_heartbeat.unlink(missing_ok=True)
        if self.model_process is not None and self.model_process.poll() is None:
            self.stop_model()

    def add_model_log(self, line: str):
        with self.lock:
            self.model_log_id += 1
            self.model_logs.append({"id": self.model_log_id, "at": harp.now(),
                                    "line": redact_model_log(line)[:3000]})

    def model_logs_since(self, cursor: int) -> list[dict]:
        with self.lock:
            return [item for item in self.model_logs if item["id"] > cursor]

    def submit(self, name: str, operation, session_id: str | None = None) -> str:
        with self.lock:
            if session_id and session_id in self.stopping_sessions:
                raise ValueError("This session is stopping")
            if session_id and session_id in self.session_jobs:
                raise ValueError("Another operation is already running for this session")
            job_id = uuid.uuid4().hex
            self.jobs[job_id] = {"id": job_id, "name": name, "status": "running",
                                 "started_at": harp.now(), "session_id": session_id}
            if session_id:
                self.session_jobs.add(session_id)

        def work():
            try:
                result = operation()
                status = "done"
                detail = (str(result.get("message", "Done")) if isinstance(result, dict)
                          else str(result) if result is not None else "Done")
            except Exception as error:
                status, detail, result = "error", str(error), None
            with self.lock:
                self.jobs[job_id].update(status=status, detail=detail, result=result,
                                         finished_at=harp.now())
                if session_id:
                    self.session_jobs.discard(session_id)

        threading.Thread(target=work, name="HARP-Web-" + name, daemon=True).start()
        return job_id

    def save_config(self, payload: dict) -> dict:
        with self.lock:
            cfg = draft_config()
            studio = payload.get("studio") or studio_settings(cfg)
            proxy_input = payload.get("local") or {}
            proxy_provider = proxy_input.get("provider", cfg["local"].get("provider", "unsloth"))
            if proxy_provider == "unsloth":
                build_launch_args(studio)
            for key in ("target", "htb_vpn_ip", "runtime", "wsl_distro", "wsl_user", "network", "network_policy", "scan_ports", "objective",
                        "container_memory", "container_cpus", "max_steps", "command_timeout_seconds", "whippet_enabled"):
                if key in payload:
                    cfg[key] = payload[key]
            local_input = proxy_input
            for key in ("max_input_tokens", "max_tokens", "temperature", "top_p", "command_checks", "enable_thinking", "prompt_cache_ttl", "reasoning_effort",
                        *harp_openai.PRICE_FIELDS):
                if key in local_input:
                    cfg["local"][key] = local_input[key]
            if proxy_provider == "openai":
                for key in ("base_url", "access_program"):
                    cfg["local"][key] = local_input.get(key, harp_openai.BASE if key == "base_url" else "daybreak_blue")
            cfg["studio"] = studio
            cfg["local"]["provider"] = proxy_provider
            if proxy_provider in ("nvidia_nim", "openai", "zai"):
                cfg["local"]["model"] = str(local_input.get("model", cfg["local"].get("model", ""))).strip()
            else:
                cfg["local"]["model"] = str(studio["model"]).split(":", 1)[0]
                cfg["local"]["base_url"] = f"http://127.0.0.1:{int(studio['port'])}/v1"
            if "oracle" in payload:
                cfg["oracle"] = {**cfg.get("oracle", {}), **payload["oracle"]}
            temporary = CONFIG.with_suffix(".json.tmp")
            temporary.write_text(json.dumps(cfg, indent=2), encoding="utf-8")
            try:
                # Model settings may be saved before the operator enters a target.
                if not cfg["target"]:
                    validation = {**cfg, "target": "10.10.10.10"}
                    temporary.write_text(json.dumps(validation), encoding="utf-8")
                    harp.load_config(temporary)
                    temporary.write_text(json.dumps(cfg, indent=2), encoding="utf-8")
                else:
                    harp.load_config(temporary)
                temporary.replace(CONFIG)
            finally:
                temporary.unlink(missing_ok=True)
            return cfg

    def start_model(self) -> str:
        cfg = draft_config()
        settings = studio_settings(cfg)
        args = build_launch_args(settings)
        if api_port_open(int(settings["port"])):
            return "A model is already listening on that port; monitoring it."
        with self.lock:
            if self.model_process is not None and self.model_process.poll() is None:
                raise ValueError("A model launched by HARP is already running")
            executable = shutil.which("unsloth")
            if not executable:
                raise RuntimeError("The unsloth command is not on this Python process's PATH")
            args[0] = executable
            flags = subprocess.CREATE_NO_WINDOW if os.name == "nt" else 0
            self.model_process = subprocess.Popen(args, cwd=ROOT, stdout=subprocess.PIPE,
                                                  stderr=subprocess.STDOUT, text=True, encoding="utf-8",
                                                  errors="replace", bufsize=1, creationflags=flags)
            process = self.model_process
        self.add_model_log("Launching Unsloth Studio with server-side tools disabled.\n")
        threading.Thread(target=self._read_model_output, args=(process,), daemon=True).start()
        return "Unsloth Studio launch started"

    def _read_model_output(self, process):
        assert process.stdout is not None
        for line in process.stdout:
            match = KEY_PATTERN.search(line)
            if match:
                try:
                    with self.lock:
                        harp_secret.save_key(ROOT / ".secrets" / "unsloth.key", match.group(1))
                    self.add_model_log("Model API key stored encrypted for this Windows account.\n" if os.name == "nt"
                                       else "Model API key saved with owner-only Linux permissions.\n")
                except Exception as error:
                    self.add_model_log(f"Could not store model API key: {error}\n")
            self.add_model_log(line)
        self.add_model_log(f"Unsloth Studio exited ({process.wait()}).\n")

    def stop_model(self) -> str:
        with self.lock:
            process = self.model_process
            if process is None or process.poll() is not None:
                return "No model launched by HARP is running"
            if os.name == "nt":
                subprocess.run(["taskkill", "/PID", str(process.pid), "/T", "/F"],
                               capture_output=True, creationflags=subprocess.CREATE_NO_WINDOW, timeout=15)
            else:
                process.terminate()
        self.add_model_log("Stopped model launched by HARP.\n")
        return "Model stop requested"

    def session_list(self) -> list[dict]:
        result = []
        for path in sorted((p.parent for p in RUNS.glob("*/session.json")), reverse=True):
            try:
                version = tuple(optional_file_version(path / name) for name in
                                ("session.json", "artifacts.jsonl", "flag_seen.json"))
                row = dict(_cached_sidebar_row(str(path), version))
                approval_state = {"status": row["status"], "pending_root_command": row.pop("_pending_root_command", None)}
                row["pending_approval"] = (bool(pending_approval(path, approval_state))
                                           if row["status"] == "active" else False)
                result.append(row)
            except (OSError, ValueError, KeyError):
                continue
        return result

    def session_view(self, session_id: str, cursor: int, *, include_events: bool = True) -> dict:
        path = session_path(session_id)
        state = web_session(path)
        events, next_cursor = read_events(path, cursor) if include_events else ([], 0)
        summary = {**harp.summarize(state), **harp_costs.cost_summary(state, draft_config())}
        if harp_research.enabled(state):
            summary["research_usage"] = harp_research.metrics(path)
        summary["research_status"] = harp_research.activity_status(
            state, harp_research.load(path)["calls"] if harp_research.enabled(state) else [])
        summary["capability_evidence"] = harp_evidence.context(state)
        return {"id": session_id, "summary": summary,
                "success_viewed": (path / "success-viewed.json").is_file(),
                "started_epoch": state["started_epoch"],
                "duration_seconds": state.get("duration_seconds"),
                "delegation_limit": state["config"]["max_steps"],
                "oracle_provider": state["config"].get("oracle", {}).get("provider", "codex"),
                "oracle_model": state["config"].get("oracle", {}).get("model", ""),
                "oracle_unlimited_budget": state["config"].get("oracle", {}).get("unlimited_budget") is True,
                "proxy_provider": state["config"]["local"].get("provider", "unsloth"),
                "proxy_model": state["config"]["local"].get("model", ""),
                "objective": state["config"].get("objective", ""),
                "recon": state.get("recon", []), "http_probes": state.get("http_probes", []),
                "smb_probes": state.get("smb_probes", []),
                "activity": latest_activity(path), "pending_approval": pending_approval(path, state),
                "flags": harp_artifacts.flag_status(path),
                "artifacts": harp_artifacts.list_artifacts(path),
                "events": events, "event_cursor": next_cursor}

    def decide_approval(self, session_id: str, request_id: str, approved: bool) -> str | None:
        path = session_path(session_id)
        state = harp.load_session(path)
        pending = pending_approval(path, state)
        if not pending or pending["id"] != request_id:
            raise ValueError("That exact command request is no longer pending")
        command = pending["command"]
        if pending["source"] == "command_check":
            decision = path / "command_reviews" / f"{request_id}.decision.json"
            if decision.exists():
                raise ValueError("This command review was already decided")
            temporary = decision.with_suffix(".tmp")
            temporary.write_text(json.dumps({"id": request_id, "command": command,
                                             "approved": approved, "at": harp.now()}), encoding="utf-8")
            temporary.replace(decision)
            return None
        if pending["source"] == "local":
            if not approved:
                state["pending_root_command"] = None
                harp.append_event(path, {"type": "root_approval_denied", "source": "local"})
                harp.save_session(path, state)
                return None
            def run_approved_root():
                harp.root_exec(path, command, quiet=True)
                current = harp.load_session(path)
                oracle = current.get("config", {}).get("oracle", {})
                if (current.get("status") != "active" or current.get("pending_root_command") or
                        (path / ".stop_session").exists() or (path / ".stop_local").exists() or
                        current.get("mode") != "hybrid" or
                        oracle.get("provider") not in ("nvidia_nim", "openai", "zai") or
                        latest_activity(path)["oracle_stopped"] != "root_requested"):
                    return
                harp.append_event(path, {"type": "oracle_nim_resumed", "reason": "approved_root_command"})
                try:
                    harp_nim.run(path)
                except Exception as error:
                    harp.append_event(path, {"type": "oracle_nim_error", "error": str(error)[:300]})
                    raise
            return self.submit("approved root command", run_approved_root, session_id)
        decision = path / "approvals" / f"{request_id}.decision.json"
        if decision.exists():
            raise ValueError("Root request was already decided")
        temporary = decision.with_suffix(".tmp")
        temporary.write_text(json.dumps({"id": request_id, "command": command,
                                         "approved": approved, "at": harp.now()}), encoding="utf-8")
        temporary.replace(decision)
        return None


class HARPRequestHandler(BaseHTTPRequestHandler):
    server: "HARPHTTPServer"

    def handle(self):
        try:
            super().handle()
        except (ConnectionAbortedError, ConnectionResetError, BrokenPipeError):
            # A page reload or AbortController may close a request mid-response.
            self.close_connection = True

    def log_message(self, _format, *_args):
        return

    def _headers(self, status: int, content_type: str, length: int):
        self.send_response(status)
        self.send_header("Content-Type", content_type)
        self.send_header("Content-Length", str(length))
        self.send_header("Cache-Control", "no-store")
        self.send_header("X-Content-Type-Options", "nosniff")
        self.send_header("Referrer-Policy", "no-referrer")
        self.send_header("Content-Security-Policy", "default-src 'self'; script-src 'self'; style-src 'self'; img-src 'self' data: blob:; connect-src 'self'; base-uri 'none'; frame-ancestors 'none'")
        self.end_headers()

    def _json(self, status: int, payload: dict):
        body = json.dumps(payload, ensure_ascii=False).encode("utf-8")
        try:
            self._headers(status, "application/json; charset=utf-8", len(body))
            self.wfile.write(body)
        except (ConnectionAbortedError, ConnectionResetError, BrokenPipeError):
            self.close_connection = True

    def _authorized(self) -> bool:
        expected_host = {f"127.0.0.1:{self.server.server_port}", f"localhost:{self.server.server_port}"}
        if self.headers.get("Host") not in expected_host:
            self._json(403, {"error": "Invalid host"})
            return False
        if not hmac.compare_digest(self.headers.get("X-HARP-Token", ""), self.server.state.token):
            self._json(403, {"error": "Open HARP from its Python launcher"})
            return False
        if self.command == "POST":
            origin = self.headers.get("Origin")
            if origin and origin not in {f"http://{host}" for host in expected_host}:
                self._json(403, {"error": "Invalid origin"})
                return False
        self.server.state.last_browser_seen = time.monotonic()
        return True

    def _body(self) -> dict:
        length = int(self.headers.get("Content-Length", "0"))
        if not 0 <= length <= 65536:
            raise ValueError("Request body is too large")
        payload = json.loads(self.rfile.read(length) or b"{}")
        if not isinstance(payload, dict):
            raise ValueError("Expected a JSON object")
        return payload

    def do_GET(self):
        parsed = urlparse(self.path)
        assets = {"/": ("index.html", "text/html; charset=utf-8"),
                  "/favicon.svg": ("favicon.svg", "image/svg+xml"),
                  "/app.css": ("app.css", "text/css; charset=utf-8"),
                  "/app.js": ("app.js", "application/javascript; charset=utf-8"),
                  "/fonts/Chomsky.woff2": ("fonts/Chomsky.woff2", "font/woff2")}
        if parsed.path in assets:
            filename, content_type = assets[parsed.path]
            body = (WEB / filename).read_bytes()
            self._headers(200, content_type, len(body))
            self.wfile.write(body)
            return
        if not parsed.path.startswith("/api/"):
            self._json(404, {"error": "Not found"})
            return
        if not self._authorized():
            return
        try:
            if parsed.path == "/api/state":
                query = parse_qs(parsed.query)
                selected = query.get("session", [""])[0]
                cursor = int(query.get("cursor", ["0"])[0])
                model_cursor = int(query.get("model_cursor", ["0"])[0])
                state = self.server.state
                cfg = draft_config()
                port = int(studio_settings(cfg)["port"])
                listed = state.session_list()
                payload = {"config": cfg, "keys": key_status(), "sessions": listed,
                           "version": harp_version.VERSION,
                           "dependencies": {**state.dependencies.status(cfg),
                                            "blocked": state.starting_session or any(x["status"] in ("active", "recon") for x in listed)},
                           "selected": state.session_view(selected, cursor) if selected and any(x["id"] == selected for x in listed) else None,
                           "model": {"listening": api_port_open(port), "port": port,
                                     "owned_running": bool(state.model_process and state.model_process.poll() is None),
                                     "logs": state.model_logs_since(model_cursor)}}
                self._json(200, payload)
            elif (match := re.fullmatch(r"/api/sessions/([^/]+)/replay", parsed.path)):
                session_id = match.group(1)
                path = session_path(session_id)
                self._json(200, harp_replay.build_replay(path, self.server.state.session_view(session_id, 0), draft_config()))
            elif (match := re.fullmatch(r"/api/sessions/([^/]+)/view", parsed.path)):
                self._json(200, self.server.state.session_view(match.group(1), 0, include_events=False))
            elif (match := re.fullmatch(r"/api/sessions/([^/]+)/archive", parsed.path)):
                run_dir = session_path(match.group(1))
                RUNS.mkdir(parents=True, exist_ok=True)
                with tempfile.TemporaryDirectory(prefix=".export-", dir=RUNS) as temp:
                    archive = Path(temp) / "session.zip"
                    harp_session_archive.export_session(run_dir, archive)
                    self.send_response(200)
                    self.send_header("Content-Type", "application/zip")
                    self.send_header("Content-Disposition", f'attachment; filename="harp-session-{run_dir.name}.zip"')
                    self.send_header("Content-Length", str(archive.stat().st_size))
                    self.send_header("Cache-Control", "no-store")
                    self.send_header("X-Content-Type-Options", "nosniff")
                    self.end_headers()
                    with archive.open("rb") as stream:
                        shutil.copyfileobj(stream, self.wfile, length=1024 * 1024)
            elif parsed.path == "/api/health":
                self._json(200, {"ready": True})
            elif parsed.path.startswith("/api/jobs/"):
                job_id = parsed.path.removeprefix("/api/jobs/")
                with self.server.state.lock:
                    job = self.server.state.jobs.get(job_id)
                if job is None:
                    raise ValueError("Job not found")
                self._json(200, {"job": job})
            elif parsed.path == "/api/model/context":
                cfg = harp.load_config(CONFIG)
                self._json(200, {"context": harp.model_context_tokens(cfg["local"])})
            elif parsed.path == "/api/oracle/models":
                query = parse_qs(parsed.query)
                provider = query.get("provider", ["nvidia_nim"])[0]
                if provider not in ("nvidia_nim", "openai", "zai"):
                    raise ValueError("Choose a hosted model provider")
                config = {"base_url": query.get("base_url", [harp_openai.BASE])[0]}
                self._json(200, {"models": harp_openai.models(config) if provider == "openai" else harp_zai.models() if provider == "zai" else harp_nim.models()})
            elif (match := re.fullmatch(r"/api/sessions/([^/]+)/attachments/([0-9a-f]{32})", parsed.path)):
                session_id, artifact_id = match.groups()
                run_dir = session_path(session_id)
                artifact = next((item for item in harp_artifacts.list_artifacts(run_dir)
                                 if item["id"] == artifact_id and item.get("attachment")), None)
                if artifact is None:
                    raise ValueError("Document attachment not found")
                stored = run_dir / "artifact_files" / artifact_id
                data = stored.read_bytes()
                inline = parse_qs(parsed.query).get("preview") == ["1"]
                image = harp_artifacts.image_metadata(data) if inline else None
                if inline and (not image or hashlib.sha256(data).hexdigest() != artifact["attachment"]["sha256"]):
                    raise ValueError("Attachment is not a supported, intact raster image")
                filename = re.sub(r"[^A-Za-z0-9._-]", "_", artifact["attachment"]["filename"])
                self.send_response(200)
                self.send_header("Content-Type", image["media_type"] if image else "application/octet-stream")
                self.send_header("Content-Disposition", f'{"inline" if inline else "attachment"}; filename="{filename}"')
                self.send_header("Content-Security-Policy", "default-src 'none'; sandbox")
                self.send_header("Content-Length", str(len(data)))
                self.send_header("Cache-Control", "no-store")
                self.send_header("X-Content-Type-Options", "nosniff")
                self.end_headers()
                self.wfile.write(data)
            else:
                self._json(404, {"error": "Not found"})
        except (ConnectionAbortedError, ConnectionResetError, BrokenPipeError):
            self.close_connection = True
        except (ValueError, KeyError, OSError, zipfile.BadZipFile, EOFError) as error:
            self._json(400, {"error": str(error)})
        except Exception as error:
            self._json(500, {"error": str(error)})

    def do_POST(self):
        if not self.path.startswith("/api/"):
            self._json(404, {"error": "Not found"})
            return
        if not self._authorized():
            return
        try:
            if urlparse(self.path).path == "/api/sessions/import":
                if self.headers.get("Content-Type", "").split(";", 1)[0] != "application/zip":
                    raise ValueError("Choose a HARP session ZIP archive")
                length = int(self.headers.get("Content-Length", "0"))
                if not 0 < length <= harp_session_archive.MAX_ARCHIVE_BYTES:
                    raise ValueError("Session archive must be at most 512 MiB")
                RUNS.mkdir(parents=True, exist_ok=True)
                with tempfile.TemporaryDirectory(prefix=".upload-", dir=RUNS) as temp:
                    upload = Path(temp) / "upload.zip"
                    remaining = length
                    with upload.open("wb") as output:
                        while remaining:
                            chunk = self.rfile.read(min(1024 * 1024, remaining))
                            if not chunk:
                                raise ValueError("Session upload ended early")
                            output.write(chunk)
                            remaining -= len(chunk)
                    imported = harp_session_archive.import_session(upload, RUNS)
                self._json(200, {"message": "Session imported", "session": imported.name})
                return
            body = self._body()
            state = self.server.state
            path = urlparse(self.path).path
            if path.startswith("/api/settings/"):
                if path == "/api/settings/export":
                    with state.lock:
                        snapshot = harp_snapshots.export(CONFIG, draft_config(), body.get("ui", {}), body.get("include_keys", False))
                    self._json(200, {"snapshot": snapshot})
                elif path == "/api/settings/preview":
                    self._json(200, {"preview": harp_snapshots.preview(body.get("snapshot"), CONFIG)})
                elif path == "/api/settings/apply":
                    with state.lock:
                        if (state.starting_session or state.session_jobs or state.dependencies.installing
                                or any(x["status"] in ("active", "recon") for x in state.session_list())
                                or (state.model_process is not None and state.model_process.poll() is None)):
                            raise ValueError("Stop active sessions and HARP-managed models, and finish dependency operations before restoring settings")
                        result = harp_snapshots.apply(CONFIG, body.get("snapshot"), draft_config(), body.get("current_ui", {}), body.get("restore_keys", False))
                    self._json(200, result)
                elif path == "/api/settings/recovery":
                    self._json(200, {"snapshot": harp_snapshots.recovery(CONFIG, body.get("id"))})
                else:
                    self._json(404, {"error": "Not found"})
                return
            if path == "/api/dependencies/check":
                self._json(200, state.dependencies.status(draft_config(), force=True))
                return
            if path == "/api/dependencies/install":
                with state.lock:
                    if state.starting_session or any(x["status"] in ("active", "recon") for x in state.session_list()):
                        raise ValueError("Stop active sessions before installing dependencies")
                    state.dependencies.install(draft_config(), body.get("key"))
                self._json(202, {"message": "Installing dependencies for the saved runtime"})
                return
            if path == "/api/config":
                with state.lock:
                    if state.dependencies.installing:
                        raise ValueError("Wait for dependency installation to finish before changing configuration")
                    saved = state.save_config(body)
                self._json(200, {"config": saved})
                return
            if path.startswith("/api/keys/") or path in ("/api/openai/key", "/api/oracle/key"):
                provider = {"/api/openai/key": "openai", "/api/oracle/key": "nvidia_nim"}.get(path, path.removeprefix("/api/keys/"))
                if provider not in KEY_PROVIDERS:
                    raise ValueError("Unknown API key provider")
                filename, _env, label = KEY_PROVIDERS[provider]
                value = body.get("key")
                if (not isinstance(value, str) or not value.strip() or len(value.strip()) > 4096
                        or any(not 33 <= ord(c) <= 126 for c in value.strip())):
                    raise ValueError("Enter a valid API key containing no whitespace or control characters")
                with state.lock:
                    harp_secret.save_key(ROOT / ".secrets" / filename, value.strip())
                self._json(200, {"message": label + " key saved for this user"})
                return
            if path == "/api/oracle/benchmark":
                models = body.get("models")
                if (not isinstance(models, list) or not 1 <= len(models) <= 5
                        or any(not isinstance(item, str) or not re.fullmatch(
                            r"[A-Za-z0-9_.-]+/[A-Za-z0-9_.-]+", item) for item in models)):
                    raise ValueError("Choose one to five valid NVIDIA model IDs")
                job = state.submit("NIM speed test", lambda: {
                    "message": "Speed test complete", "results": harp_nim.benchmark(models)})
                self._json(202, {"job": job})
                return
            if path == "/api/model/start":
                self._json(200, {"message": state.start_model()})
                return
            if path == "/api/model/stop":
                self._json(200, {"message": state.stop_model()})
                return
            if path == "/api/sessions/start":
                mode = body.get("mode", "hybrid")
                if mode not in ("hybrid", "local-only", "frontier-only"):
                    raise ValueError("Invalid experiment mode")
                fresh_recon = body.get("fresh_recon", False)
                if not isinstance(fresh_recon, bool):
                    raise ValueError("fresh_recon must be true or false")
                with state.lock:
                    if state.dependencies.installing:
                        raise ValueError("Wait for dependency installation to finish before starting a session")
                    if state.starting_session or any(item["status"] in ("active", "recon") for item in state.session_list()):
                        raise ValueError("A session is already starting or active")
                cfg = harp.load_config(CONFIG)
                if mode == "hybrid" and cfg.get("oracle", {}).get("provider") in ("nvidia_nim", "openai", "zai"):
                    (harp_zai.key() if cfg["oracle"]["provider"] == "zai" else
                     harp_openai.key() if cfg["oracle"]["provider"] == "openai" else harp_nim.key())
                if mode != "frontier-only":
                    if not cfg["local"]["model"]:
                        raise ValueError("Choose a proxy model first")
                    if cfg["local"].get("provider") == "nvidia_nim":
                        harp_nim.key()
                    elif cfg["local"].get("provider") == "zai":
                        harp_zai.key()
                    elif cfg["local"].get("provider") == "openai":
                        harp_openai.key()
                    elif not api_port_open(int(studio_settings(cfg)["port"])):
                        raise ValueError("Start the Unsloth proxy model first")
                with state.lock:
                    if state.starting_session or any(item["status"] in ("active", "recon") for item in state.session_list()):
                        raise ValueError("A session is already starting or active")
                    if state.dependencies.installing:
                        raise ValueError("Wait for dependency installation to finish before starting a session")
                    state.starting_session = True
                def start_job():
                    try:
                        prepare_runtime(cfg)
                        run_dir = harp.start_session(cfg, RUNS, mode, fresh_recon=fresh_recon,
                                                     owner_id=state.owner_id)
                        if mode == "hybrid" and cfg.get("oracle", {}).get("provider") in ("nvidia_nim", "openai", "zai"):
                            def run_oracle():
                                try:
                                    harp_nim.run(run_dir)
                                except Exception as error:
                                    harp.append_event(run_dir, {"type": "oracle_nim_error",
                                                                "error": str(error)[:300]})
                                    raise
                            state.submit("hosted oracle", run_oracle, run_dir.name)
                        return run_dir.name
                    finally:
                        with state.lock:
                            state.starting_session = False
                try:
                    job = state.submit("start session", start_job)
                except Exception:
                    with state.lock:
                        state.starting_session = False
                    raise
                self._json(202, {"job": job})
                return
            match = re.fullmatch(r"/api/sessions/([^/]+)/([a-z-]+)", path)
            if not match:
                self._json(404, {"error": "Not found"})
                return
            session_id, action = match.groups()
            if action == "success-viewed":
                mark_success_viewed(session_path(session_id))
                self._json(200, {"message": "Success message acknowledged"})
                return
            run_dir = session_path(session_id)
            session = harp.load_session(run_dir)
            if action == "flags-seen":
                ids = body.get("ids")
                if not isinstance(ids, list) or any(not isinstance(x, str) for x in ids):
                    raise ValueError("Expected the displayed flag artifact IDs")
                harp_artifacts.mark_flags_seen(run_dir, ids)
                self._json(200, {"message": "Flags marked seen"})
                return
            if action == "approval":
                job = state.decide_approval(session_id, str(body.get("id", "")), body.get("approved") is True)
                self._json(200, {"job": job})
                return
            if action == "delete":
                if session["status"] != "finished":
                    raise ValueError("Stop the session before deleting its logs")
                if session_id in state.session_jobs:
                    raise ValueError("Another operation is still running for this session")
                job = state.submit("delete session", lambda: shutil.rmtree(run_dir), session_id)
                self._json(202, {"job": job})
                return
            if action == "stop-session" and session["status"] == "recon":
                if (run_dir / ".stop_session").exists():
                    raise ValueError("Reconnaissance stop is already requested")
                (run_dir / ".stop_session").touch()
                harp.append_event(run_dir, {"type": "session_stop_requested",
                                            "detail": "Reconnaissance will stop after the current command"})
                self._json(200, {"message": "Reconnaissance will stop after its current command"})
                return
            if session["status"] != "active":
                raise ValueError("Session is not active")
            if action == "resume-oracle":
                if session["mode"] != "hybrid" or session["config"].get("oracle", {}).get("provider") not in ("nvidia_nim", "openai", "zai"):
                    raise ValueError("Only active Hybrid hosted sessions can resume the oracle")
                if not latest_activity(run_dir)["oracle_stopped"]:
                    raise ValueError("The hosted oracle has not stopped")
                unlimited_budget = body.get("unlimited_budget", session["config"]["oracle"].get("unlimited_budget", False))
                if not isinstance(unlimited_budget, bool):
                    raise ValueError("Unlimited budget choice must be true or false")
                if (not unlimited_budget and harp_nim.oracle_history(run_dir)["cycles"] >=
                        int(session["config"]["oracle"].get("max_cycles", 12))):
                    raise ValueError("Oracle cycle budget is exhausted")
                def resume_oracle():
                    current = harp.load_session(run_dir)
                    if unlimited_budget != (current["config"]["oracle"].get("unlimited_budget") is True):
                        current["config"]["oracle"]["unlimited_budget"] = unlimited_budget
                        harp.save_session(run_dir, current)
                        harp.append_event(run_dir, {"type": "oracle_budget_changed",
                                                    "unlimited_budget": unlimited_budget})
                    harp.append_event(run_dir, {"type": "oracle_nim_resumed"})
                    try:
                        harp_nim.run(run_dir)
                    except Exception as error:
                        harp.append_event(run_dir, {"type": "oracle_nim_error", "error": str(error)[:300]})
                        raise
                job = state.submit("resume hosted oracle", resume_oracle, session_id)
                self._json(202, {"job": job})
                return
            if action == "stop-session":
                with state.lock:
                    if session_id in state.stopping_sessions:
                        raise ValueError("Session stop is already in progress")
                    state.stopping_sessions.add(session_id)
                (run_dir / ".stop_session").touch()
                (run_dir / ".stop_local").touch()
                harp.append_event(run_dir, {"type": "session_stop_requested"})
                def stop_job():
                    try:
                        deadline = time.monotonic() + 480
                        while session_id in state.session_jobs and time.monotonic() < deadline:
                            time.sleep(0.25)
                        if session_id in state.session_jobs:
                            raise RuntimeError("An operation is still running; retry after it finishes")
                        current = harp.load_session(run_dir)
                        if current["status"] == "active":
                            harp.finish_session(run_dir, "yes" if current.get("success") == "yes" else "unknown")
                    finally:
                        with state.lock:
                            state.stopping_sessions.discard(session_id)
                job = state.submit("stop session", stop_job)
                self._json(202, {"job": job})
                return
            if action == "delegate":
                if session["mode"] == "frontier-only":
                    raise ValueError("Proxy delegation is disabled in frontier-only mode")
                objective = str(body.get("objective", "")).strip()
                steps = int(body.get("steps", session["config"]["max_steps"]))
                unbridled = body.get("unbridled") is True
                if not objective or steps < 1 or (not unbridled and steps > int(session["config"]["max_steps"])):
                    raise ValueError("Enter an objective and a positive step count within this session's delegation limit")
                def delegate_job():
                    if objective != session["config"].get("objective", ""):
                        harp.mark_human_intervention(run_dir)
                    harp.delegate(run_dir, objective, steps, quiet=True, unbridled=unbridled)
                job = state.submit("delegate local", delegate_job, session_id)
            elif action == "stop":
                (run_dir / ".stop_local").touch()
                harp.append_event(run_dir, {"type": "operator_stop_requested"})
                self._json(200, {"message": "Proxy model will stop after its current step"})
                return
            elif action == "terminal":
                if session["mode"] == "local-only":
                    raise ValueError("Manual terminal is disabled in proxy-only mode")
                command = str(body.get("command", "")).strip()
                if not command:
                    raise ValueError("Enter a command")
                def terminal_job():
                    harp.mark_human_intervention(run_dir)
                    harp.direct_exec(run_dir, command, quiet=True)
                job = state.submit("manual terminal", terminal_job, session_id)
            elif action == "success":
                evidence = str(body.get("evidence", "")).strip()
                if not evidence:
                    raise ValueError("Enter verified evidence")
                job = state.submit("mark success", lambda: harp.mark_success(run_dir, evidence), session_id)
            elif action == "finish":
                outcome = body.get("outcome", "unknown")
                if outcome not in ("yes", "no", "unknown"):
                    raise ValueError("Invalid outcome")
                if outcome == "yes" and session["success"] != "yes":
                    raise ValueError("Record verified success before finishing as yes")
                job = state.submit("finish session", lambda: harp.finish_session(run_dir, outcome), session_id)
            else:
                self._json(404, {"error": "Not found"})
                return
            self._json(202, {"job": job})
        except (ConnectionAbortedError, ConnectionResetError, BrokenPipeError):
            self.close_connection = True
        except (ValueError, KeyError, OSError, json.JSONDecodeError, zipfile.BadZipFile, EOFError) as error:
            self._json(400, {"error": str(error)})
        except Exception as error:
            self._json(500, {"error": str(error)})


class HARPHTTPServer(ThreadingHTTPServer):
    daemon_threads = True

    def __init__(self, address, state: HARPWebState):
        super().__init__(address, HARPRequestHandler)
        self.state = state


def recover_interrupted_sessions(runs: Path, root: Path, *, now_epoch: float | None = None) -> int:
    """Recover only sessions whose owning command center has stopped heartbeating."""
    current = time.time() if now_epoch is None else now_epoch
    recovered = 0
    for path in runs.glob("*/session.json"):
        try:
            session = harp.load_session(path.parent)
            owner = session.get("owner_id")
            if session.get("status") not in ("active", "recon") or not isinstance(owner, str):
                continue
            if not re.fullmatch(r"[0-9a-f]{32}", owner):
                continue
            heartbeat = root / (".session-owner-" + owner + ".heartbeat")
            last_seen = heartbeat.stat().st_mtime if heartbeat.exists() else max(
                float(session.get("started_epoch", 0)), path.stat().st_mtime)
            if heartbeat.exists() and current - last_seen < OWNER_HEARTBEAT_AGE:
                continue
            if heartbeat.exists():
                try:
                    pid = int(json.loads(heartbeat.read_text(encoding="utf-8"))["pid"])
                    if pid > 0:
                        os.kill(pid, 0)
                        continue
                except PermissionError:
                    continue
                except (OSError, ValueError, KeyError, TypeError):
                    pass
            harp.recover_interrupted_session(path.parent, last_seen)
            recovered += 1
        except (OSError, ValueError, KeyError) as error:
            print(f"Session recovery skipped {path.parent.name}: {error}", file=sys.stderr)
    return recovered


def main(argv=None):
    parser = argparse.ArgumentParser(description="HARP local web command center")
    parser.add_argument("--version", action="version", version="HARP " + harp_version.VERSION)
    parser.add_argument("--port", type=int, default=8765)
    parser.add_argument("--no-browser", action="store_true")
    args = parser.parse_args(argv)
    harp_paths.ensure_data_dir()
    recovered = recover_interrupted_sessions(RUNS, ROOT)
    if recovered:
        print(f"Recovered {recovered} interrupted HARP session(s).")
    state = HARPWebState()
    server = HARPHTTPServer(("127.0.0.1", args.port), state)
    url = f"http://127.0.0.1:{server.server_port}/#token={state.token}"
    temporary = CONTROL_STATE.with_suffix(".json.tmp")
    temporary.write_text(json.dumps({"port": server.server_port, "token": state.token,
                                     "pid": os.getpid()}), encoding="utf-8")
    temporary.replace(CONTROL_STATE)
    print(f"HARP Command Center: http://127.0.0.1:{server.server_port}/")
    if not args.no_browser:
        print("Opening a private browser tab. Keep this terminal running.")
        if not webbrowser.open(url):
            print("Browser launch failed. Open this private URL manually:", url)
    else:
        print("Open this private URL in your browser:", url)
    try:
        server.serve_forever(poll_interval=0.5)
    except KeyboardInterrupt:
        pass
    finally:
        server.server_close()
        state.close()
        try:
            record = json.loads(CONTROL_STATE.read_text(encoding="utf-8"))
            if record.get("token") == state.token:
                CONTROL_STATE.unlink(missing_ok=True)
        except (OSError, ValueError):
            pass


if __name__ == "__main__":
    main()
