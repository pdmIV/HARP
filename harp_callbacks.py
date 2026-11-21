"""Bounded HTTP callback listeners owned by the HARP host process."""

from collections import deque
from datetime import datetime, timezone
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
import threading


_LOCK = threading.RLock()
_LISTENERS = {}


def _key(run_dir: Path) -> str:
    return str(run_dir.resolve())


def start(run_dir: Path, address: str, port: int, emit) -> dict:
    """Bind to the operator's host VPN address, never a WSL interface."""
    key = _key(run_dir)
    with _LOCK:
        if key in _LISTENERS:
            existing = _LISTENERS[key]
            if existing["address"] == address and port in (0, existing["port"]):
                return status(run_dir)
            raise ValueError("A callback listener is already active for this session")
        records = deque(maxlen=20)
        counter = [0]

        class Handler(BaseHTTPRequestHandler):
            def setup(self):
                super().setup()
                self.connection.settimeout(3)

            def log_message(self, *_args):
                return

            def _capture(self):
                try:
                    size = min(max(int(self.headers.get("Content-Length", "0")), 0), 2048)
                except ValueError:
                    size = 0
                body = self.rfile.read(size).decode("utf-8", "replace") if size else ""
                row = {"at": datetime.now(timezone.utc).isoformat(), "method": self.command,
                       "path": self.path[:512], "body_excerpt": body[:512],
                       "remote_address": self.client_address[0]}
                with _LOCK:
                    records.append(row)
                    counter[0] += 1
                emit({"type": "callback_received", "callback": row})
                self.send_response(204)
                self.send_header("Content-Length", "0")
                self.end_headers()

            do_GET = _capture
            do_POST = _capture
            do_HEAD = _capture

        server = ThreadingHTTPServer((address, port), Handler)
        server.daemon_threads = True
        actual_port = server.server_address[1]
        worker = threading.Thread(target=server.serve_forever, name="HARP-Callback-HTTP", daemon=True)
        _LISTENERS[key] = {"server": server, "thread": worker, "address": address,
                           "port": actual_port, "records": records, "counter": counter, "emit": emit}
        worker.start()
    emit({"type": "callback_listener_started", "address": address, "port": actual_port,
          "runtime": "windows_host"})
    return status(run_dir)


def status(run_dir: Path) -> dict:
    with _LOCK:
        item = _LISTENERS.get(_key(run_dir))
        if not item:
            return {"status": "stopped", "received": 0, "callbacks": []}
        return {"status": "listening", "address": item["address"], "port": item["port"],
                "received": item["counter"][0], "callbacks": list(item["records"])[-3:]}


def stop(run_dir: Path) -> dict:
    with _LOCK:
        item = _LISTENERS.pop(_key(run_dir), None)
    if not item:
        return {"status": "stopped", "received": 0}
    item["server"].shutdown()
    item["server"].server_close()
    item["thread"].join(timeout=2)
    result = {"status": "stopped", "received": item["counter"][0],
              "address": item["address"], "port": item["port"]}
    item["emit"]({"type": "callback_listener_stopped", **result})
    return result


def stop_all() -> None:
    with _LOCK:
        keys = list(_LISTENERS)
    for key in keys:
        stop(Path(key))
