"""Run a hosted proxy without an oracle or manual first delegation."""

from pathlib import Path

import harp
import harp_artifacts
import harp_strategy


def run(run_dir: Path) -> None:
    session = harp.load_session(run_dir)
    if session.get("mode") != "local-only":
        raise ValueError("Proxy-only automation requires a proxy-only session")
    objective = session["config"]["objective"]
    starting_calls = len(session["local_calls"])
    model_call_budget = int(session["config"].get("max_model_calls", 30))
    session["proxy_only_auto"] = True
    harp.save_session(run_dir, session)
    harp.append_event(run_dir, {"type": "proxy_only_started", "objective": objective})
    stalled_rounds = 0
    reason = "session_finished"
    try:
        while True:
            session = harp.load_session(run_dir)
            if session["status"] != "active":
                return
            if (run_dir / ".stop_session").exists() or (run_dir / ".stop_local").exists():
                reason = "operator_stop"
                return
            if session.get("pending_root_command"):
                reason = "root_requested"
                return
            if len(session["local_calls"]) - starting_calls >= model_call_budget:
                reason = "model_call_budget"
                return
            flags = harp_artifacts.flag_status(run_dir)
            if all(flags.get(name, {}).get("found") for name in ("user.txt", "root.txt")):
                harp.finish_session(run_dir, "yes")
                reason = "flags_captured"
                return
            before = len(session["observations"])
            earlier_outputs = {str(row.get("output", "")) for row in session["observations"]}
            reason = "delegation_error"
            harp.delegate(run_dir, objective, int(session["config"]["max_steps"]), quiet=True)
            session = harp.load_session(run_dir)
            reason = session.get("last_delegate_stop", "delegation_error")
            if session["status"] != "active":
                return
            if reason == "flags_captured":
                harp.finish_session(run_dir, "yes")
                return
            if reason not in ("step_budget", "model_call_budget"):
                return
            results = session["observations"][before:]
            novel = any(str(row.get("output", "")).strip() and
                        str(row.get("output", "")) not in earlier_outputs and
                        harp_strategy.result_state(row) != "error" for row in results)
            stalled_rounds = 0 if novel else stalled_rounds + 1
            if not results or stalled_rounds >= 2:
                reason = "no_progress"
                return
            session["proxy_only_rounds"] = int(session.get("proxy_only_rounds", 0)) + 1
            harp.save_session(run_dir, session)
            harp.append_event(run_dir, {"type": "proxy_only_continued", "reason": reason,
                                        "round": session["proxy_only_rounds"],
                                        "new_terminal_results": len(results)})
    finally:
        session = harp.load_session(run_dir)
        if reason != "root_requested":
            session["proxy_only_auto"] = False
            harp.save_session(run_dir, session)
        harp.append_event(run_dir, {"type": "proxy_only_stopped", "reason": reason})
