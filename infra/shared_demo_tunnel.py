"""Own one ngrok child handle; disable inspection and load mandatory source-header policy."""

import json
import os
from pathlib import Path
import re
import shutil
import subprocess
import sys
import threading
import time
from uuid import uuid4

from shared_demo_config import traffic_policy, checked_origin


def save(path, value):
    temporary = path.with_suffix(".next")
    temporary.write_text(json.dumps(value), encoding="utf-8")
    os.replace(temporary, path)


def worker(workspace, instance):
    if not isinstance(instance, str) or not re.fullmatch(r"[0-9a-f]{32}", instance):
        raise ValueError("Owned worker instance identifier required.")
    directory = workspace / "secrets/shared-demo"
    state_dir = workspace / ".tools/shared-demo-process"
    state_dir.mkdir(parents=True, exist_ok=True)
    stop = state_dir / "stop"
    origin = json.loads((directory / "prepared.json").read_text())["origin"]
    values = {}
    for line in (workspace / ".env.ngrok").read_text(encoding="utf-8-sig").splitlines():
        if line.strip() and not line.lstrip().startswith("#"):
            key, separator, value = line.partition("=")
            if separator:
                values[key.strip()] = value.strip().strip('"').strip("'")
    token = values.get("NGROK_AUTHTOKEN", "")
    if not token or not token.isascii() or any(c.isspace() for c in token):
        raise ValueError("Configure ngrok token locally; never send it to chat.")
    executable = shutil.which("ngrok")
    if not executable:
        raise ValueError("Installed official ngrok CLI is required.")
    policy = state_dir / "traffic-policy.json"
    policy.write_text(json.dumps(traffic_policy()), encoding="utf-8")
    config = state_dir / "agent.yml"
    config.write_text('version: 3\nagent:\n  web_addr: "false"\n', encoding="utf-8")
    environment = {
        key: value
        for key, value in os.environ.items()
        if key.upper()
        in {"PATH", "SYSTEMROOT", "WINDIR", "TEMP", "TMP", "USERPROFILE", "LOCALAPPDATA", "APPDATA", "PROGRAMDATA"}
    }
    environment["NGROK_AUTHTOKEN"] = token
    process = subprocess.Popen(
        [
            executable,
            "http",
            "http://127.0.0.1:8000",
            "--url",
            origin,
            "--inspect=false",
            "--traffic-policy-file",
            str(policy),
            "--config",
            str(config),
            "--log",
            "stdout",
            "--log-format",
            "json",
            "--log-level",
            "info",
        ],
        stdin=subprocess.DEVNULL,
        stdout=subprocess.PIPE,
        stderr=subprocess.STDOUT,
        env=environment,
        text=True,
        encoding="utf-8",
        errors="replace",
        creationflags=subprocess.CREATE_NO_WINDOW if os.name == "nt" else 0,
    )
    codes = set()
    lock = threading.Lock()
    telemetry = {"reported_origin": None, "endpoint_confirmed": False}

    def drain():
        for line in process.stdout:
            # Retain only public numeric vendor error identifiers; discard raw agent output.
            with lock:
                codes.update(re.findall(r"ERR_NGROK_[0-9]+", line.replace(token, "[REDACTED]")))
                try:
                    event = json.loads(line)
                    reported = checked_origin(event.get("url", ""))
                    telemetry.update(reported_origin=reported, endpoint_confirmed=reported == origin)
                except (ValueError, TypeError):
                    pass

    thread = threading.Thread(target=drain, daemon=True)
    thread.start()
    state = {
        "worker_pid": os.getpid(),
        "agent_pid": process.pid,
        "instance": instance,
        "origin": origin,
        "running": True,
        "inspection_disabled": True,
        "mandatory_traffic_policy": True,
    }
    try:
        while not stop.exists() and process.poll() is None:
            with lock:
                state.update(heartbeat=time.time(), error_codes=sorted(codes), **telemetry)
            save(state_dir / "state.json", state)
            time.sleep(0.5)
    finally:
        if process.poll() is None:
            process.terminate()
            try:
                process.wait(timeout=5)
            except subprocess.TimeoutExpired:
                process.kill()
                process.wait(timeout=5)
        thread.join(timeout=2)
        state.update(running=False, heartbeat=time.time(), error_codes=sorted(codes))
        save(state_dir / "state.json", state)


def start(workspace):
    directory = workspace / ".tools/shared-demo-process"
    directory.mkdir(parents=True, exist_ok=True)
    path = directory / "state.json"
    state = json.loads(path.read_text()) if path.exists() else {}
    if state.get("running"):
        if time.time() - state.get("heartbeat", 0) > 10:
            raise RuntimeError("Stale owned tunnel state; diagnose before starting another agent.")
        return state["instance"]
    (directory / "stop").unlink(missing_ok=True)
    path.unlink(missing_ok=True)
    flags = subprocess.CREATE_NO_WINDOW | subprocess.CREATE_NEW_PROCESS_GROUP if os.name == "nt" else 0
    instance = uuid4().hex
    subprocess.Popen(
        [
            sys.executable,
            str(Path(__file__).with_name("shared-demo.py")),
            "worker",
            "--workspace",
            str(workspace),
            "--instance",
            instance,
        ],
        cwd=workspace,
        stdin=subprocess.DEVNULL,
        stdout=subprocess.DEVNULL,
        stderr=subprocess.DEVNULL,
        creationflags=flags,
        start_new_session=os.name != "nt",
        close_fds=True,
    )
    return instance


def stop(workspace):
    directory = workspace / ".tools/shared-demo-process"
    directory.mkdir(parents=True, exist_ok=True)
    (directory / "stop").touch()
    for _ in range(20):
        path = directory / "state.json"
        if not path.exists() or not json.loads(path.read_text()).get("running"):
            return
        time.sleep(0.5)
    raise RuntimeError("Owned tunnel shutdown is not confirmed.")
