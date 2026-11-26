#!/usr/bin/env python3
"""
threat_prevention.py — Sequential High-Risk Anomaly Detection and Automated Threat Prevention Engine

Independent module providing:
1. Per-process consecutive high-risk anomaly tracking
2. PID reuse safety verification using process start time (/proc/{pid}/stat)
3. Sliding observation window with automatic expiration
4. Strict safety validation (protected allowlist, detector, server, PID 1)
5. Actuation via SIGSTOP and administrator recovery via SIGCONT
6. Attack progression timeline construction
"""

import os
import sys
import time
import signal
import threading
from collections import deque
from typing import Dict, Any, List, Set, Tuple, Optional

# Standard protected system processes and critical system binaries
DEFAULT_PROTECTED_ALLOWLIST = {
    "systemd", "init", "kthreadd", "systemd-journal", "systemd-udevd",
    "sshd", "dbus-daemon", "rsyslogd", "cron", "polkitd",
    "bash", "sh", "python", "python3", "syscall-detector",
    "syscall-detector-live", "syscall_collector"
}

def get_process_start_time(pid: int) -> Optional[int]:
    """
    Reads the process starttime in jiffies from /proc/{pid}/stat.
    Field 22 in /proc/{pid}/stat represents process starttime after system boot.
    Returns None if process does not exist or /proc is inaccessible.
    """
    if pid is None or pid <= 0:
        return None
    try:
        stat_path = f"/proc/{pid}/stat"
        if os.path.exists(stat_path):
            with open(stat_path, "r", encoding="utf-8", errors="ignore") as f:
                content = f.read()
            # Command name may contain spaces and parentheses: e.g. "1234 (bash foo) S ..."
            # Find the closing parenthesis to safely split trailing fields
            rparen_idx = content.rfind(")")
            if rparen_idx != -1:
                fields = content[rparen_idx + 2:].split()
                # Field 22 in stat is index 19 after removing pid and comm
                if len(fields) >= 20:
                    return int(fields[19])
        return int(time.time() * 1000)
    except Exception:
        return None

def is_pid_alive(pid: int) -> bool:
    """Verifies whether the process with PID is currently alive on the host."""
    if pid is None or pid <= 0:
        return False
    try:
        os.kill(pid, 0)
        return True
    except ProcessLookupError:
        return False
    except PermissionError:
        # Process exists but is owned by another user
        return True
    except Exception:
        return False

def get_process_comm(pid: int) -> Optional[str]:
    """Retrieves the current process comm string from /proc/{pid}/comm."""
    try:
        comm_path = f"/proc/{pid}/comm"
        if os.path.exists(comm_path):
            with open(comm_path, "r", encoding="utf-8", errors="ignore") as f:
                return f.read().strip()
    except Exception:
        pass
    return None


class ProcessThreatState:
    """Maintains sequential high-risk state and attack progression for a single process instance."""

    def __init__(self, pid: int, process_name: str, start_time: Optional[int] = None):
        self.pid = pid
        self.process_name = process_name
        self.start_time = start_time
        # List of qualifying high-risk anomaly records within observation window:
        # Each record: dict(timestamp_ns, syscalls, severity, anomaly_score, explanation, offset)
        self.qualifying_anomalies: List[Dict[str, Any]] = []
        self.consecutive_count: int = 0
        self.last_event_timestamp_ns: int = 0
        self.last_seen_wall_time: float = time.time()
        self.action_taken: Optional[str] = None  # None, "SIMULATED", "SUSPENDED", "BLOCKED", "FAILED"
        self.action_reason: str = ""
        self.action_timestamp: Optional[float] = None
        self.is_suspended: bool = False
        self.recovery_timestamp: Optional[float] = None
        self.seen_signatures: Set[Tuple[int, int]] = set() # (event_timestamp, offset) to prevent duplicates

    def purge_expired(self, current_time_ns: int, window_ns: int) -> None:
        """Purges anomalies older than current_time_ns - window_ns."""
        cutoff = current_time_ns - window_ns
        valid = [a for a in self.qualifying_anomalies if a["timestamp_ns"] >= cutoff]
        if len(valid) != len(self.qualifying_anomalies):
            self.qualifying_anomalies = valid
            self.consecutive_count = len(valid)

    def record_normal(self) -> None:
        """A normal event resets the consecutive high-risk streak."""
        self.consecutive_count = 0
        self.qualifying_anomalies.clear()
        self.last_seen_wall_time = time.time()

    def add_anomaly(self, event: Dict[str, Any], current_time_ns: int, window_ns: int) -> bool:
        """
        Processes an anomaly event.
        Returns True if this anomaly qualifies and increases consecutive count.
        """
        self.last_seen_wall_time = time.time()
        self.last_event_timestamp_ns = event["timestamp_ns"]

        # Deduplication check
        sig = (event["timestamp_ns"], event.get("offset", 0))
        if sig in self.seen_signatures:
            return False
        self.seen_signatures.add(sig)

        severity = (event.get("severity") or "MEDIUM").upper()

        # Only HIGH and CRITICAL contribute to high-risk progression
        if severity not in ("HIGH", "CRITICAL"):
            # LOW or MEDIUM anomaly does not advance streak and resets consecutive progression
            self.consecutive_count = 0
            self.qualifying_anomalies.clear()
            return False

        # First, purge expired entries from window
        self.purge_expired(current_time_ns, window_ns)

        # Append new qualifying high-risk anomaly
        record = {
            "index": len(self.qualifying_anomalies) + 1,
            "timestamp_ns": event["timestamp_ns"],
            "wall_time": time.time(),
            "syscalls": event.get("syscalls", (0, 0, 0)),
            "severity": severity,
            "anomaly_score": event.get("anomaly_score", 1.0),
            "explanation": event.get("explanation", ""),
            "severity_reason": event.get("severity_reason", "")
        }
        self.qualifying_anomalies.append(record)
        self.consecutive_count = len(self.qualifying_anomalies)
        return True


class ThreatPreventionEngine:
    """
    Independent Threat Response Engine.
    Correlates sequential high-risk anomalies per process and executes safe preventive actions.
    """

    def __init__(self,
                 db=None,
                 enabled: bool = False,
                 dry_run: bool = True,
                 consecutive_threshold: int = 3,
                 observation_window_seconds: int = 30,
                 custom_allowlist: Optional[Set[str]] = None):
        self.db = db
        self.lock = threading.Lock()
        self.enabled = enabled
        self.dry_run = dry_run
        self.consecutive_threshold = max(2, int(consecutive_threshold))
        self.observation_window_seconds = max(5, int(observation_window_seconds))
        self.allowlist = set(DEFAULT_PROTECTED_ALLOWLIST)
        if custom_allowlist:
            self.allowlist.update(custom_allowlist)

        # Protected internal PIDs
        self.protected_pids: Set[int] = {1, os.getpid()}
        parent_pid = os.getppid()
        if parent_pid > 1:
            self.protected_pids.add(parent_pid)

        # Per-PID state mapping: pid -> ProcessThreatState
        self.process_states: Dict[int, ProcessThreatState] = {}
        # In-memory history of interventions (bounded deque)
        self.response_history: deque = deque(maxlen=200)

        # Load persisted config from DB if available
        if self.db and hasattr(self.db, "get_threat_config"):
            self._load_config_from_db()

    def register_protected_pid(self, pid: int) -> None:
        """Registers a system PID (e.g. detector PID or server PID) as protected."""
        if pid and pid > 0:
            with self.lock:
                self.protected_pids.add(pid)

    def _load_config_from_db(self) -> None:
        """Loads configuration from persistent database store if present."""
        try:
            cfg = self.db.get_threat_config()
            if cfg:
                self.enabled = bool(cfg.get("enabled", self.enabled))
                self.dry_run = bool(cfg.get("dry_run", self.dry_run))
                self.consecutive_threshold = int(cfg.get("consecutive_threshold", self.consecutive_threshold))
                self.observation_window_seconds = int(cfg.get("observation_window_seconds", self.observation_window_seconds))
                if "allowlist" in cfg and isinstance(cfg["allowlist"], (list, set)):
                    self.allowlist.update(cfg["allowlist"])
        except Exception:
            pass

    def update_config(self,
                      enabled: Optional[bool] = None,
                      dry_run: Optional[bool] = None,
                      consecutive_threshold: Optional[int] = None,
                      observation_window_seconds: Optional[int] = None,
                      add_to_allowlist: Optional[List[str]] = None,
                      remove_from_allowlist: Optional[List[str]] = None) -> Dict[str, Any]:
        """Dynamically updates configuration settings with thread safety and database persistence."""
        with self.lock:
            if enabled is not None:
                self.enabled = bool(enabled)
            if dry_run is not None:
                self.dry_run = bool(dry_run)
            if consecutive_threshold is not None:
                self.consecutive_threshold = max(2, int(consecutive_threshold))
            if observation_window_seconds is not None:
                self.observation_window_seconds = max(5, int(observation_window_seconds))
            if add_to_allowlist:
                for item in add_to_allowlist:
                    if item:
                        self.allowlist.add(str(item).strip().lower())
            if remove_from_allowlist:
                for item in remove_from_allowlist:
                    clean = str(item).strip().lower()
                    if clean not in DEFAULT_PROTECTED_ALLOWLIST:
                        self.allowlist.discard(clean)

            config_snapshot = self.get_config()

        if self.db and hasattr(self.db, "save_threat_config"):
            try:
                self.db.save_threat_config(config_snapshot)
            except Exception:
                pass

        return config_snapshot

    def get_config(self) -> Dict[str, Any]:
        """Returns the current engine configuration."""
        return {
            "enabled": self.enabled,
            "dry_run": self.dry_run,
            "consecutive_threshold": self.consecutive_threshold,
            "observation_window_seconds": self.observation_window_seconds,
            "allowlist": sorted(list(self.allowlist)),
            "protected_pids": sorted(list(self.protected_pids))
        }

    def process_event(self, event: Dict[str, Any]) -> Optional[Dict[str, Any]]:
        """
        Consumes an event emitted by the detection pipeline.
        Identifies sequential high-risk patterns and initiates preventive response if triggered.
        """
        pid = event.get("pid")
        if pid is None or pid <= 0:
            return None

        process_name = event.get("process_name", "unknown")
        is_suspicious = event.get("is_suspicious", False)
        timestamp_ns = event.get("timestamp_ns") or int(time.time() * 1e9)
        window_ns = int(self.observation_window_seconds * 1e9)

        with self.lock:
            # 1. PID Reuse verification using start_time
            current_start_time = get_process_start_time(pid)
            state = self.process_states.get(pid)

            if state is not None:
                # If start_time changed, PID was recycled -> create fresh state
                if current_start_time is not None and state.start_time is not None:
                    if current_start_time != state.start_time:
                        state = ProcessThreatState(pid, process_name, current_start_time)
                        self.process_states[pid] = state
            else:
                state = ProcessThreatState(pid, process_name, current_start_time)
                self.process_states[pid] = state

            # Update process name if refreshed
            state.process_name = process_name

            # 2. Handle Normal events
            if not is_suspicious:
                state.record_normal()
                return None

            # 3. Handle Anomaly events
            advanced = state.add_anomaly(event, timestamp_ns, window_ns)
            if not advanced:
                return None

            # 4. Check if consecutive threshold is reached
            if state.consecutive_count >= self.consecutive_threshold:
                # Threshold reached! Execute threat response logic
                response_event = self._evaluate_and_respond(state, event)
                return response_event

        return None

    def _evaluate_and_respond(self, state: ProcessThreatState, triggering_event: Dict[str, Any]) -> Dict[str, Any]:
        """
        Evaluates safety constraints and performs the configured intervention.
        Must be called with self.lock held.
        """
        pid = state.pid
        proc_name = state.process_name.lower()
        now = time.time()

        # Build attack progression timeline
        progression = []
        for a in state.qualifying_anomalies:
            s1, s2, s3 = a.get("syscalls", (0, 0, 0))
            progression.append({
                "step": a.get("index", 1),
                "timestamp_ns": a["timestamp_ns"],
                "wall_time": a.get("wall_time", now),
                "severity": a.get("severity", "HIGH"),
                "score": a.get("anomaly_score", 1.0),
                "syscalls": f"{s1} -> {s2} -> {s3}",
                "explanation": a.get("explanation", ""),
                "reason": a.get("severity_reason", "")
            })

        intervention_record = {
            "pid": pid,
            "process_name": state.process_name,
            "start_time": state.start_time,
            "consecutive_count": state.consecutive_count,
            "threshold": self.consecutive_threshold,
            "window_seconds": self.observation_window_seconds,
            "detected_at": now,
            "timeline": progression,
            "triggering_event": triggering_event,
            "dry_run": self.dry_run,
            "action_taken": "NONE",
            "action_status": "PENDING",
            "reason": "",
            "is_suspended": False
        }

        # Safety Check 1: Engine Enabled Check
        if not self.enabled:
            intervention_record["action_taken"] = "MONITORED_ONLY"
            intervention_record["action_status"] = "AUTOMATED_RESPONSE_DISABLED"
            intervention_record["reason"] = (
                f"Consecutive high-risk threshold ({state.consecutive_count}/{self.consecutive_threshold}) reached, "
                "but automated response is currently disabled."
            )
            state.action_taken = "DISABLED"
            state.action_reason = intervention_record["reason"]
            self._finalize_intervention(intervention_record)
            return intervention_record

        # Safety Check 2: Protected PID
        if pid in self.protected_pids:
            intervention_record["action_taken"] = "BLOCKED_SAFETY_PID"
            intervention_record["action_status"] = "SAFETY_CHECK_FAILED"
            intervention_record["reason"] = f"PID {pid} is registered as an essential protected system/internal process."
            state.action_taken = "BLOCKED"
            state.action_reason = intervention_record["reason"]
            self._finalize_intervention(intervention_record)
            return intervention_record

        # Safety Check 3: Protected Allowlist (Exact name match or basename match)
        clean_proc = os.path.basename(proc_name).strip()
        if clean_proc in self.allowlist or proc_name in self.allowlist:
            intervention_record["action_taken"] = "BLOCKED_SAFETY_ALLOWLIST"
            intervention_record["action_status"] = "SAFETY_CHECK_FAILED"
            intervention_record["reason"] = f"Process '{state.process_name}' matches protected process allowlist."
            state.action_taken = "BLOCKED"
            state.action_reason = intervention_record["reason"]
            self._finalize_intervention(intervention_record)
            return intervention_record

        # Check 6: Dry Run Mode
        if self.dry_run:
            intervention_record["action_taken"] = "SIMULATED_SUSPENSION"
            intervention_record["action_status"] = "SIMULATED_SUCCESSFUL"
            intervention_record["reason"] = (
                f"DRY-RUN: Process {state.process_name} (PID {pid}) met criteria for suspension "
                f"({state.consecutive_count}/{self.consecutive_threshold} consecutive high-risk anomalies). "
                "Process left running because dry-run mode is enabled."
            )
            state.action_taken = "SIMULATED"
            state.action_reason = intervention_record["reason"]
            state.action_timestamp = now
            self._finalize_intervention(intervention_record)
            return intervention_record

        # Active Actuation Safety Checks: Host Verification & PID Alive
        if not is_pid_alive(pid):
            intervention_record["action_taken"] = "SKIPPED_PROCESS_TERMINATED"
            intervention_record["action_status"] = "PROCESS_NOT_RUNNING"
            intervention_record["reason"] = f"Process PID {pid} has already terminated before intervention."
            state.action_taken = "TERMINATED"
            state.action_reason = intervention_record["reason"]
            self._finalize_intervention(intervention_record)
            return intervention_record

        # Safety Check 5: PID Reuse Check
        live_start_time = get_process_start_time(pid)
        if live_start_time is not None and state.start_time is not None:
            if live_start_time != state.start_time:
                intervention_record["action_taken"] = "BLOCKED_PID_REUSED"
                intervention_record["action_status"] = "SAFETY_CHECK_FAILED"
                intervention_record["reason"] = "PID reuse detected during actuation safety gate."
                state.action_taken = "BLOCKED"
                state.action_reason = intervention_record["reason"]
                self._finalize_intervention(intervention_record)
                return intervention_record

        # Active Enforcement: Suspend via SIGSTOP
        try:
            os.kill(pid, signal.SIGSTOP)
            intervention_record["action_taken"] = "SUSPENDED"
            intervention_record["action_status"] = "SUCCESSFUL"
            intervention_record["is_suspended"] = True
            intervention_record["suspended_at"] = now
            intervention_record["reason"] = (
                f"SUCCESS: Suspended process {state.process_name} (PID {pid}) via SIGSTOP after "
                f"{state.consecutive_count} consecutive high-risk anomalies within {self.observation_window_seconds}s."
            )
            state.action_taken = "SUSPENDED"
            state.action_reason = intervention_record["reason"]
            state.action_timestamp = now
            state.is_suspended = True
        except PermissionError:
            intervention_record["action_taken"] = "FAILED_PERMISSION"
            intervention_record["action_status"] = "INSUFFICIENT_PRIVILEGES"
            intervention_record["reason"] = f"Failed to signal PID {pid}: Insufficient privileges (EPERM)."
            state.action_taken = "FAILED"
            state.action_reason = intervention_record["reason"]
        except ProcessLookupError:
            intervention_record["action_taken"] = "FAILED_NOT_FOUND"
            intervention_record["action_status"] = "PROCESS_NOT_RUNNING"
            intervention_record["reason"] = f"Failed to signal PID {pid}: Process exited immediately before signal."
            state.action_taken = "FAILED"
            state.action_reason = intervention_record["reason"]
        except Exception as e:
            intervention_record["action_taken"] = "FAILED_ERROR"
            intervention_record["action_status"] = "EXCEPTION"
            intervention_record["reason"] = f"Error suspending PID {pid}: {str(e)}"
            state.action_taken = "FAILED"
            state.action_reason = intervention_record["reason"]

        self._finalize_intervention(intervention_record)
        return intervention_record

    def _finalize_intervention(self, record: Dict[str, Any]) -> None:
        """Stores the intervention record in memory and persists to the database."""
        self.response_history.appendleft(record)
        if self.db and hasattr(self.db, "record_threat_event"):
            try:
                self.db.record_threat_event(record)
            except Exception:
                pass

    def resume_process(self, pid: int, admin_user: str = "admin") -> Dict[str, Any]:
        """
        Safely resumes a suspended process using SIGCONT with identity validation.
        """
        now = time.time()
        with self.lock:
            state = self.process_states.get(pid)
            expected_start_time = state.start_time if state else None
            proc_name = state.process_name if state else get_process_comm(pid) or "unknown"

        # Check process exists
        if not is_pid_alive(pid):
            return {
                "success": False,
                "pid": pid,
                "error": f"Process PID {pid} is no longer running."
            }

        # PID reuse check
        current_start_time = get_process_start_time(pid)
        if expected_start_time is not None and current_start_time is not None:
            if current_start_time != expected_start_time:
                return {
                    "success": False,
                    "pid": pid,
                    "error": "Safety violation: PID was reused by another process instance."
                }

        try:
            os.kill(pid, signal.SIGCONT)
            with self.lock:
                if state:
                    state.is_suspended = False
                    state.recovery_timestamp = now
                    state.action_taken = "RESUMED"
                    state.action_reason = f"Process resumed by {admin_user} via SIGCONT."
                    state.consecutive_count = 0
                    state.qualifying_anomalies.clear()

            res_record = {
                "pid": pid,
                "process_name": proc_name,
                "resumed_at": now,
                "resumed_by": admin_user,
                "status": "RESUMED"
            }

            if self.db and hasattr(self.db, "record_process_recovery"):
                try:
                    self.db.record_process_recovery(pid, now, admin_user)
                except Exception:
                    pass

            return {
                "success": True,
                "pid": pid,
                "process_name": proc_name,
                "message": f"Successfully sent SIGCONT to process {proc_name} (PID {pid})."
            }
        except Exception as e:
            return {
                "success": False,
                "pid": pid,
                "error": f"Failed to send SIGCONT to PID {pid}: {str(e)}"
            }

    def get_status(self) -> Dict[str, Any]:
        """Returns the real-time threat prevention engine status for dashboard consumption."""
        now = time.time()
        now_ns = int(now * 1e9)
        window_ns = int(self.observation_window_seconds * 1e9)

        with self.lock:
            active_threat_processes = []
            for pid, state in list(self.process_states.items()):
                # Purge stale tracking entries inactive for > 5 minutes
                if now - state.last_seen_wall_time > 300 and not state.is_suspended:
                    continue

                state.purge_expired(now_ns, window_ns)

                if state.consecutive_count > 0 or state.is_suspended or state.action_taken:
                    active_threat_processes.append({
                        "pid": pid,
                        "process_name": state.process_name,
                        "consecutive_count": state.consecutive_count,
                        "threshold": self.consecutive_threshold,
                        "window_seconds": self.observation_window_seconds,
                        "is_threshold_reached": state.consecutive_count >= self.consecutive_threshold,
                        "action_taken": state.action_taken or "MONITORING",
                        "action_reason": state.action_reason,
                        "is_suspended": state.is_suspended,
                        "is_alive": is_pid_alive(pid),
                        "last_seen_seconds_ago": round(now - state.last_seen_wall_time, 1),
                        "timeline_count": len(state.qualifying_anomalies)
                    })

            # Sort by highest consecutive count first, then suspended
            active_threat_processes.sort(
                key=lambda x: (x["is_suspended"], x["consecutive_count"]),
                reverse=True
            )

            recent_responses = list(self.response_history)[:50]

            return {
                "config": self.get_config(),
                "active_processes": active_threat_processes,
                "active_count": len(active_threat_processes),
                "recent_interventions": recent_responses,
                "total_interventions": len(self.response_history)
            }

    def get_process_timeline(self, pid: int) -> Optional[Dict[str, Any]]:
        """Returns the full attack progression timeline for a specific PID."""
        with self.lock:
            state = self.process_states.get(pid)
            if not state:
                return None

            return {
                "pid": state.pid,
                "process_name": state.process_name,
                "consecutive_count": state.consecutive_count,
                "threshold": self.consecutive_threshold,
                "is_suspended": state.is_suspended,
                "action_taken": state.action_taken,
                "action_reason": state.action_reason,
                "timeline": [
                    {
                        "step": a.get("index", idx + 1),
                        "timestamp_ns": a["timestamp_ns"],
                        "wall_time": a.get("wall_time", time.time()),
                        "severity": a.get("severity", "HIGH"),
                        "score": a.get("anomaly_score", 1.0),
                        "syscalls": f"{a.get('syscalls', (0,0,0))[0]} -> {a.get('syscalls', (0,0,0))[1]} -> {a.get('syscalls', (0,0,0))[2]}",
                        "explanation": a.get("explanation", ""),
                        "reason": a.get("severity_reason", "")
                    }
                    for idx, a in enumerate(state.qualifying_anomalies)
                ]
            }
