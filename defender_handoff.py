"""Resolve a local TCP connection and request a Defender custom scan."""

import ipaddress
import json
import os
import re
from pathlib import Path
import subprocess
import sys
from datetime import datetime, timezone
from threading import Lock

import psutil


class HandoffError(Exception):
    pass


scan_lock = Lock()


def resolve_executable(flow: dict) -> dict:
    if sys.platform != "win32":
        raise HandoffError("Microsoft Defender handoff requires Windows.")
    try:
        local = (ipaddress.ip_address(flow["src_ip"]), int(flow["src_port"]))
        remote = (ipaddress.ip_address(flow["dst_ip"]), int(flow["dst_port"]))
        matches = {
            conn.pid for conn in psutil.net_connections(kind="tcp")
            if conn.pid and conn.laddr and conn.raddr
            and conn.status == psutil.CONN_ESTABLISHED
            and (ipaddress.ip_address(conn.laddr.ip), conn.laddr.port) == local
            and (ipaddress.ip_address(conn.raddr.ip), conn.raddr.port) == remote
        }
        if len(matches) != 1:
            raise HandoffError("No unique live local connection matches this alert.")
        process = psutil.Process(matches.pop())
        with process.oneshot():
            path = Path(process.exe()).resolve(strict=True)
            started = process.create_time()
        if not path.is_file() or path.drive.startswith("\\\\") or any(c in str(path) for c in "*?[]"):
            raise HandoffError("The executable is not a supported local file.")
        return {"path": str(path), "pid": process.pid, "started": started}
    except (KeyError, ValueError, OSError, psutil.Error) as exc:
        raise HandoffError("Could not verify the local executable for this alert.") from exc


def _audit(alert_id: str, target: dict, status: str, **diagnostics) -> None:
    directory = Path(os.environ["LOCALAPPDATA"]) / "AegisNet"
    directory.mkdir(parents=True, exist_ok=True)
    with (directory / "defender-audit.jsonl").open("a", encoding="utf-8") as log:
        log.write(json.dumps({
            "timestamp": datetime.now(timezone.utc).isoformat(),
            "alert_id": alert_id,
            **target,
            "status": status,
            **diagnostics,
        }) + "\n")


def scan_executable(alert_id: str, target: dict) -> None:
    powershell = (
        Path(os.environ["SystemRoot"])
        / "System32" / "WindowsPowerShell" / "v1.0" / "powershell.exe"
    )
    with scan_lock:
        _audit(alert_id, target, "requested")
        try:
            subprocess.run(
                [str(powershell), "-NoProfile", "-NonInteractive", "-Command",
                 "$ErrorActionPreference = 'Stop'; "
                 "Start-MpScan -ScanType CustomScan -ScanPath $env:AEGISNET_SCAN_PATH"],
                env={**os.environ, "AEGISNET_SCAN_PATH": target["path"]},
                stdout=subprocess.DEVNULL,
                stderr=subprocess.PIPE,
                check=True,
                timeout=120,
                creationflags=subprocess.CREATE_NO_WINDOW,
            )
        except subprocess.TimeoutExpired as exc:
            _audit(alert_id, target, "unconfirmed", reason="timeout")
            raise HandoffError(
                "The scan command timed out. Check Windows Security for scan activity."
            ) from exc
        except subprocess.CalledProcessError as exc:
            error = (exc.stderr or b"").decode("utf-8", errors="replace").strip()
            code = re.search(r"0x[0-9a-fA-F]{8}\b", error)
            _audit(alert_id, target, "unconfirmed", reason="defender_error",
                   exit_code=exc.returncode, error=error[:2048])
            if code and code.group().lower() == "0x80070005":
                message = "Windows denied the scan request (0x80070005). Try scanning the file from Windows Security."
            elif code:
                message = f"Defender rejected the scan ({code.group()}). Details are in the AegisNet audit log."
            else:
                message = "Defender rejected the scan. Details are in the AegisNet audit log."
            raise HandoffError(message) from exc
        except OSError as exc:
            _audit(alert_id, target, "unconfirmed", reason="powershell_launch_failed",
                   error=str(exc)[:2048])
            raise HandoffError("AegisNet could not launch Windows PowerShell.") from exc
        _audit(alert_id, target, "command_completed")


def recent_scan_events() -> list[dict]:
    """Read a bounded tail of the local scan audit for the dashboard."""
    if sys.platform != "win32":
        return []
    directory = Path(os.environ["LOCALAPPDATA"]) / "AegisNet"
    try:
        with (directory / "defender-audit.jsonl").open("rb") as log:
            offset = max(0, log.seek(0, os.SEEK_END) - 64 * 1024)
            log.seek(offset)
            if offset:
                log.readline()
            lines = log.read(64 * 1024).splitlines()
    except FileNotFoundError:
        return []

    events = []
    for line in reversed(lines):
        try:
            entry = json.loads(line)
        except (UnicodeError, ValueError):
            continue
        if isinstance(entry, dict) and all(
            isinstance(entry.get(key), str)
            for key in ("path", "timestamp", "status")
        ):
            events.append({
                "file": Path(entry["path"]).name,
                "timestamp": entry["timestamp"],
                "status": entry["status"],
            })
        if len(events) == 8:
            break
    return events
