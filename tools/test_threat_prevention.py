#!/usr/bin/env python3
"""
test_threat_prevention.py — Comprehensive Test Suite for Sequential High-Risk Anomaly Detection
and Automated Threat Prevention Engine

Validates all 14 mandatory test cases:
 TEST 1 : One HIGH anomaly -> No preventive action
 TEST 2 : Two consecutive HIGH anomalies -> No preventive action
 TEST 3 : Three consecutive HIGH anomalies in window -> Threshold reached
 TEST 4 : Three HIGH anomalies from different PIDs -> Not combined
 TEST 5 : LOW or MEDIUM anomaly occurs between HIGH anomalies -> Sequence resets
 TEST 6 : High-risk anomalies outside observation window -> Expired, does not trigger
 TEST 7 : Dry-run mode enabled -> Simulation recorded, process continues running
 TEST 8 : Automated response disabled -> Detection continues, no automatic intervention
 TEST 9 : Protected process crosses threshold -> Suspension blocked by safety filter
 TEST 10: Harmless test process crosses threshold with active enforcement -> Process suspended (SIGSTOP)
 TEST 11: Suspended process is resumed -> Continues execution (SIGCONT)
 TEST 12: Duplicate alerts -> Deduplicated, no premature trigger
 TEST 13: Process terminates before intervention -> Handled cleanly without errors
 TEST 14: PID reuse -> Start-time identity prevents cross-instance state contamination
"""

import os
import sys
import time
import signal
import subprocess
import tempfile
import unittest

# Ensure project root is in sys.path
PROJECT_DIR = os.path.abspath(os.path.join(os.path.dirname(__file__), ".."))
if PROJECT_DIR not in sys.path:
    sys.path.insert(0, PROJECT_DIR)

from dashboard.database import AlertDatabase
from dashboard.threat_prevention import (
    ThreatPreventionEngine,
    ProcessThreatState,
    get_process_start_time,
    is_pid_alive
)

class TestSequentialThreatPrevention(unittest.TestCase):

    def setUp(self):
        self.temp_dir = tempfile.TemporaryDirectory()
        self.db_path = os.path.join(self.temp_dir.name, "test_threat.db")
        self.db = AlertDatabase(self.db_path)
        self.engine = ThreatPreventionEngine(
            db=self.db,
            enabled=True,
            dry_run=True,
            consecutive_threshold=3,
            observation_window_seconds=30
        )

    def tearDown(self):
        self.temp_dir.cleanup()

    def _make_event(self, pid: int, proc_name: str, severity: str, ts_ns: int, offset: int = 0, is_suspicious: bool = True):
        return {
            "pid": pid,
            "process_name": proc_name,
            "timestamp_ns": ts_ns,
            "anomaly_score": 1.0 if is_suspicious else 0.001,
            "is_suspicious": is_suspicious,
            "severity": severity,
            "syscalls": (59, 10, 42),
            "explanation": f"Test {severity} anomaly",
            "severity_reason": f"Execution primitive {severity}",
            "offset": offset
        }

    # TEST 1: One HIGH anomaly occurs -> Expected: No preventive action
    def test_01_single_high_anomaly_no_action(self):
        now_ns = int(time.time() * 1e9)
        ev1 = self._make_event(pid=4001, proc_name="worker", severity="HIGH", ts_ns=now_ns, offset=1)
        res = self.engine.process_event(ev1)
        self.assertIsNone(res, "Single HIGH anomaly must not trigger preventive action.")
        state = self.engine.process_states[4001]
        self.assertEqual(state.consecutive_count, 1)

    # TEST 2: Two consecutive HIGH anomalies occur -> Expected: No preventive action
    def test_02_two_consecutive_high_no_action(self):
        now_ns = int(time.time() * 1e9)
        ev1 = self._make_event(pid=4002, proc_name="worker", severity="HIGH", ts_ns=now_ns, offset=1)
        ev2 = self._make_event(pid=4002, proc_name="worker", severity="HIGH", ts_ns=now_ns + 1_000_000_000, offset=2)
        self.engine.process_event(ev1)
        res = self.engine.process_event(ev2)
        self.assertIsNone(res, "Two consecutive HIGH anomalies must not reach threshold of 3.")
        state = self.engine.process_states[4002]
        self.assertEqual(state.consecutive_count, 2)

    # TEST 3: Three consecutive HIGH anomalies occur within configured window -> Expected: Response threshold reached
    def test_03_three_consecutive_high_triggers_threshold(self):
        now_ns = int(time.time() * 1e9)
        ev1 = self._make_event(pid=4003, proc_name="suspicious_task", severity="HIGH", ts_ns=now_ns, offset=1)
        ev2 = self._make_event(pid=4003, proc_name="suspicious_task", severity="HIGH", ts_ns=now_ns + 1_000_000_000, offset=2)
        ev3 = self._make_event(pid=4003, proc_name="suspicious_task", severity="CRITICAL", ts_ns=now_ns + 2_000_000_000, offset=3)
        self.engine.process_event(ev1)
        self.engine.process_event(ev2)
        res = self.engine.process_event(ev3)
        self.assertIsNotNone(res, "Three consecutive high-risk anomalies must trigger threshold response.")
        self.assertEqual(res["consecutive_count"], 3)
        self.assertEqual(res["pid"], 4003)
        self.assertEqual(len(res["timeline"]), 3)

    # TEST 4: Three HIGH anomalies occur, but one is from another PID -> Expected: Must not be combined
    def test_04_different_pids_not_combined(self):
        now_ns = int(time.time() * 1e9)
        ev1 = self._make_event(pid=5001, proc_name="task_a", severity="HIGH", ts_ns=now_ns, offset=1)
        ev2 = self._make_event(pid=5002, proc_name="task_b", severity="HIGH", ts_ns=now_ns + 1_000_000_000, offset=2)
        ev3 = self._make_event(pid=5001, proc_name="task_a", severity="HIGH", ts_ns=now_ns + 2_000_000_000, offset=3)
        self.engine.process_event(ev1)
        self.engine.process_event(ev2)
        res = self.engine.process_event(ev3)
        self.assertIsNone(res, "Anomalies from different PIDs must never be combined.")
        self.assertEqual(self.engine.process_states[5001].consecutive_count, 2)
        self.assertEqual(self.engine.process_states[5002].consecutive_count, 1)

    # TEST 5: A LOW or MEDIUM anomaly occurs between HIGH anomalies -> Expected: Consecutive high-risk resets
    def test_05_low_or_medium_resets_streak(self):
        now_ns = int(time.time() * 1e9)
        ev1 = self._make_event(pid=6001, proc_name="app", severity="HIGH", ts_ns=now_ns, offset=1)
        ev2 = self._make_event(pid=6001, proc_name="app", severity="HIGH", ts_ns=now_ns + 1_000_000_000, offset=2)
        # Interleaved MEDIUM anomaly
        ev_med = self._make_event(pid=6001, proc_name="app", severity="MEDIUM", ts_ns=now_ns + 2_000_000_000, offset=3)
        ev3 = self._make_event(pid=6001, proc_name="app", severity="HIGH", ts_ns=now_ns + 3_000_000_000, offset=4)

        self.engine.process_event(ev1)
        self.engine.process_event(ev2)
        self.assertEqual(self.engine.process_states[6001].consecutive_count, 2)

        self.engine.process_event(ev_med)
        # Sequence must be reset by MEDIUM anomaly
        self.assertEqual(self.engine.process_states[6001].consecutive_count, 0)

        res = self.engine.process_event(ev3)
        self.assertIsNone(res, "After reset, 1 new HIGH anomaly must not reach threshold.")
        self.assertEqual(self.engine.process_states[6001].consecutive_count, 1)

    # TEST 6: High-risk anomalies occur outside the observation window -> Expected: Expired anomalies must not contribute
    def test_06_expired_anomalies_do_not_contribute(self):
        now_ns = int(time.time() * 1e9)
        # Event 1 is 45 seconds ago (outside 30s window)
        ev1 = self._make_event(pid=7001, proc_name="service", severity="HIGH", ts_ns=now_ns - 45_000_000_000, offset=1)
        ev2 = self._make_event(pid=7001, proc_name="service", severity="HIGH", ts_ns=now_ns - 5_000_000_000, offset=2)
        ev3 = self._make_event(pid=7001, proc_name="service", severity="HIGH", ts_ns=now_ns, offset=3)

        self.engine.process_event(ev1)
        self.engine.process_event(ev2)
        res = self.engine.process_event(ev3)
        # Event 1 expired, only ev2 and ev3 are valid -> consecutive count = 2
        self.assertIsNone(res, "Expired events outside observation window must not trigger threshold.")
        self.assertEqual(self.engine.process_states[7001].consecutive_count, 2)

    # TEST 7: Dry-run mode is enabled -> Expected: Intervention recorded as simulated, process continues running
    def test_07_dry_run_simulation(self):
        # Spawn a harmless sleep process
        proc = subprocess.Popen(["sleep", "60"])
        try:
            pid = proc.pid
            self.engine.dry_run = True
            now_ns = int(time.time() * 1e9)

            ev1 = self._make_event(pid=pid, proc_name="sleep", severity="HIGH", ts_ns=now_ns, offset=1)
            ev2 = self._make_event(pid=pid, proc_name="sleep", severity="HIGH", ts_ns=now_ns + 1_000_000_000, offset=2)
            ev3 = self._make_event(pid=pid, proc_name="sleep", severity="CRITICAL", ts_ns=now_ns + 2_000_000_000, offset=3)

            # Temporarily remove "sleep" from allowlist if present
            self.engine.allowlist.discard("sleep")

            self.engine.process_event(ev1)
            self.engine.process_event(ev2)
            res = self.engine.process_event(ev3)

            self.assertIsNotNone(res)
            self.assertEqual(res["action_taken"], "SIMULATED_SUSPENSION")
            self.assertTrue(res["dry_run"])
            self.assertFalse(res["is_suspended"])
            # Process must still be alive and running
            self.assertTrue(is_pid_alive(pid))
        finally:
            proc.kill()
            proc.wait()

    # TEST 8: Automated response is disabled -> Expected: Detection continues, no automatic intervention
    def test_08_automated_response_disabled(self):
        self.engine.enabled = False
        now_ns = int(time.time() * 1e9)
        ev1 = self._make_event(pid=8001, proc_name="batch_tool", severity="HIGH", ts_ns=now_ns, offset=1)
        ev2 = self._make_event(pid=8001, proc_name="batch_tool", severity="HIGH", ts_ns=now_ns + 1_000_000_000, offset=2)
        ev3 = self._make_event(pid=8001, proc_name="batch_tool", severity="HIGH", ts_ns=now_ns + 2_000_000_000, offset=3)

        self.engine.process_event(ev1)
        self.engine.process_event(ev2)
        res = self.engine.process_event(ev3)

        self.assertIsNotNone(res)
        self.assertEqual(res["action_taken"], "MONITORED_ONLY")
        self.assertEqual(res["action_status"], "AUTOMATED_RESPONSE_DISABLED")

    # TEST 9: A protected process crosses threshold -> Expected: Suspension is blocked
    def test_09_protected_process_blocked(self):
        self.engine.dry_run = False
        now_ns = int(time.time() * 1e9)

        # Case A: System PID 1
        ev_p1 = self._make_event(pid=1, proc_name="systemd", severity="CRITICAL", ts_ns=now_ns, offset=1)
        self.engine.process_event(ev_p1)
        self.engine.process_event(self._make_event(pid=1, proc_name="systemd", severity="CRITICAL", ts_ns=now_ns + 10, offset=2))
        res_p1 = self.engine.process_event(self._make_event(pid=1, proc_name="systemd", severity="CRITICAL", ts_ns=now_ns + 20, offset=3))
        self.assertIsNotNone(res_p1)
        self.assertEqual(res_p1["action_taken"], "BLOCKED_SAFETY_PID")

        # Case B: Allowlist binary (e.g., sshd)
        ev_ssh = self._make_event(pid=9999, proc_name="sshd", severity="CRITICAL", ts_ns=now_ns, offset=10)
        self.engine.process_event(ev_ssh)
        self.engine.process_event(self._make_event(pid=9999, proc_name="sshd", severity="CRITICAL", ts_ns=now_ns + 10, offset=11))
        res_ssh = self.engine.process_event(self._make_event(pid=9999, proc_name="sshd", severity="CRITICAL", ts_ns=now_ns + 20, offset=12))
        self.assertIsNotNone(res_ssh)
        self.assertEqual(res_ssh["action_taken"], "BLOCKED_SAFETY_ALLOWLIST")

    # TEST 10: Test process crosses threshold with active enforcement -> Expected: Suspended via SIGSTOP
    def test_10_active_suspension_sigstop(self):
        proc = subprocess.Popen(["sleep", "60"])
        try:
            pid = proc.pid
            self.engine.enabled = True
            self.engine.dry_run = False # Active enforcement
            self.engine.allowlist.discard("sleep")

            now_ns = int(time.time() * 1e9)
            ev1 = self._make_event(pid=pid, proc_name="my_target", severity="HIGH", ts_ns=now_ns, offset=1)
            ev2 = self._make_event(pid=pid, proc_name="my_target", severity="HIGH", ts_ns=now_ns + 1_000_000_000, offset=2)
            ev3 = self._make_event(pid=pid, proc_name="my_target", severity="CRITICAL", ts_ns=now_ns + 2_000_000_000, offset=3)

            self.engine.process_event(ev1)
            self.engine.process_event(ev2)
            res = self.engine.process_event(ev3)

            self.assertIsNotNone(res)
            self.assertEqual(res["action_taken"], "SUSPENDED")
            self.assertTrue(res["is_suspended"])

            # Verify in /proc/{pid}/stat that process is stopped ('T')
            stat_path = f"/proc/{pid}/stat"
            if os.path.exists(stat_path):
                with open(stat_path, "r") as f:
                    fields = f.read().split()
                # Field 3 (index 2) is process state
                self.assertIn(fields[2], ("T", "t"), f"Process state should be Stopped (T), got: {fields[2]}")
        finally:
            proc.kill()
            proc.wait()

    # TEST 11: Suspended process is resumed -> Expected: Continues execution (SIGCONT)
    def test_11_resume_suspended_process(self):
        proc = subprocess.Popen(["sleep", "60"])
        try:
            pid = proc.pid
            self.engine.enabled = True
            self.engine.dry_run = False
            self.engine.allowlist.discard("sleep")

            # Suspend it first
            now_ns = int(time.time() * 1e9)
            self.engine.process_event(self._make_event(pid=pid, proc_name="my_target", severity="HIGH", ts_ns=now_ns, offset=1))
            self.engine.process_event(self._make_event(pid=pid, proc_name="my_target", severity="HIGH", ts_ns=now_ns + 10, offset=2))
            self.engine.process_event(self._make_event(pid=pid, proc_name="my_target", severity="HIGH", ts_ns=now_ns + 20, offset=3))

            self.assertTrue(self.engine.process_states[pid].is_suspended)

            # Resume via engine
            resume_res = self.engine.resume_process(pid, admin_user="sec_admin")
            self.assertTrue(resume_res["success"])
            self.assertFalse(self.engine.process_states[pid].is_suspended)

            # Process state should no longer be Stopped ('T')
            time.sleep(0.1)
            stat_path = f"/proc/{pid}/stat"
            if os.path.exists(stat_path):
                with open(stat_path, "r") as f:
                    fields = f.read().split()
                self.assertIn(fields[2], ("S", "R"), f"Resumed process should be Sleeping/Running, got {fields[2]}")
        finally:
            proc.kill()
            proc.wait()

    # TEST 12: Duplicate alerts -> Expected: Deduplicated, no premature intervention
    def test_12_duplicate_alerts_deduplicated(self):
        now_ns = int(time.time() * 1e9)
        ev1 = self._make_event(pid=8801, proc_name="dup_test", severity="HIGH", ts_ns=now_ns, offset=100)
        # Send exact same duplicate 5 times
        self.engine.process_event(ev1)
        self.engine.process_event(ev1)
        self.engine.process_event(ev1)
        self.engine.process_event(ev1)
        res = self.engine.process_event(ev1)

        self.assertIsNone(res, "Duplicate alerts must be deduplicated and not increment consecutive count.")
        self.assertEqual(self.engine.process_states[8801].consecutive_count, 1)

    # TEST 13: Process terminates before intervention -> Expected: Handled cleanly without errors
    def test_13_process_terminates_before_action(self):
        # Pick a PID that does not exist
        dead_pid = 999999
        self.engine.enabled = True
        self.engine.dry_run = False
        now_ns = int(time.time() * 1e9)

        ev1 = self._make_event(pid=dead_pid, proc_name="vanished_proc", severity="HIGH", ts_ns=now_ns, offset=1)
        ev2 = self._make_event(pid=dead_pid, proc_name="vanished_proc", severity="HIGH", ts_ns=now_ns + 10, offset=2)
        ev3 = self._make_event(pid=dead_pid, proc_name="vanished_proc", severity="HIGH", ts_ns=now_ns + 20, offset=3)

        self.engine.process_event(ev1)
        self.engine.process_event(ev2)
        res = self.engine.process_event(ev3)

        self.assertIsNotNone(res)
        self.assertEqual(res["action_taken"], "SKIPPED_PROCESS_TERMINATED")
        self.assertEqual(res["action_status"], "PROCESS_NOT_RUNNING")

    # TEST 14: PID reuse -> Expected: Start-time identity prevents contamination
    def test_14_pid_reuse_segregation(self):
        now_ns = int(time.time() * 1e9)
        # Instance 1: Old process with start_time 1000
        state = ProcessThreatState(pid=7777, process_name="old_job", start_time=1000)
        self.engine.process_states[7777] = state

        # Add 2 high risk anomalies for old instance
        state.add_anomaly(self._make_event(7777, "old_job", "HIGH", now_ns, offset=1), now_ns, 30_000_000_000)
        state.add_anomaly(self._make_event(7777, "old_job", "HIGH", now_ns + 10, offset=2), now_ns + 10, 30_000_000_000)
        self.assertEqual(state.consecutive_count, 2)

        # Now simulate PID reuse by mocking get_process_start_time returning a different start_time (2000)
        import dashboard.threat_prevention as tp_mod
        orig_fn = tp_mod.get_process_start_time
        try:
            tp_mod.get_process_start_time = lambda p: 2000 if p == 7777 else orig_fn(p)

            # New event arriving for PID 7777
            ev_new = self._make_event(7777, "new_job", "HIGH", now_ns + 100, offset=3)
            res = self.engine.process_event(ev_new)

            # Old state was wiped due to PID reuse: streak must be 1, not 3!
            self.assertIsNone(res, "Reused PID must not inherit historical anomalies from previous process.")
            new_state = self.engine.process_states[7777]
            self.assertEqual(new_state.consecutive_count, 1)
            self.assertEqual(new_state.start_time, 2000)
        finally:
            tp_mod.get_process_start_time = orig_fn

def main():
    print("=" * 65)
    print(" Sequential High-Risk Threat Prevention Engine Test Suite")
    print("=" * 65)
    suite = unittest.TestLoader().loadTestsFromTestCase(TestSequentialThreatPrevention)
    runner = unittest.TextTestRunner(verbosity=2)
    result = runner.run(suite)
    if result.wasSuccessful():
        print("=" * 65)
        print("ALL 14 THREAT PREVENTION TESTS PASSED SUCCESSFULLY!")
        print("=" * 65)
        sys.exit(0)
    else:
        sys.exit(1)

if __name__ == "__main__":
    main()
