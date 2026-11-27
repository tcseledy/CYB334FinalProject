"""
CYB 334 - Agentic AI Network Pen-Testing
File: agents/monitor.py

Purpose:
    Run Snort 3 on the target host, read its JSON alerts, and
    summarize them into a report for the Response agent.
"""

import ipaddress
import json
import shlex
import time
from collections import Counter


class MonitorAgent:
    """Owns the Snort lifecycle and turns alerts into a report."""

    def __init__(
        self,
        host,
        target_ip="10.0.0.2",
        logger=None,
        snort_conf="/usr/local/etc/snort/snort.lua",
        rules_file="local.rules",
        log_dir="/tmp/snort_logs",
    ):
        self.host = host
        self.target_ip = str(ipaddress.ip_address(target_ip))
        self.logger = logger
        self.snort_conf = snort_conf
        see = rules_file
        self.log_dir = log_dir

        if self.target_ip != "10.0.0.2":
            raise ValueError("Unauthorized monitoring target")

        # e.g. "h2-eth0"
        self.interface = str(host.defaultIntf())
        self.alert_file = f"{log_dir}/alert_json.txt"
        self.stdout_file = f"{log_dir}/snort_stdout.log"

        self.snort_pid = None
        self.offset = 0   # byte position already consumed

    def logEvent(self, action, message):
        if self.logger is not None:
            self.logger.logEvent("MonitorAgent", action, message)

    # ---------- Snort lifecycle ----------
    def startSnort(self, timeout=20):
        """Start Snort in the background and wait until it is sniffing."""
        print(f"\n[Monitor Agent] Starting Snort on {self.interface}")

        # Fresh log dir and no stale alerts from a previous run.
        self.host.cmd(
            f"mkdir -p {shlex.quote(self.log_dir)} && "
            f"rm -f {shlex.quote(self.alert_file)} "
            f"{shlex.quote(self.stdout_file)}"
        )
        self.offset = 0

        lua = (
            "alert_json = { file = true, fields = "
            "'timestamp proto src_addr src_port dst_addr dst_port "
            "msg sid priority action' }"
        )

        cmd = (
            f"snort -c {shlex.quote(self.snort_conf)} "
            f"-R {shlex.quote(self.rules_file)} "
            f"-i {self.interface} "
            f"-A alert_json "
            f"-l {shlex.quote(self.log_dir)} "
            f"-k none "                       # Mininet checksum offload
            f"--lua {shlex.quote(lua)} "
            f"> {shlex.quote(self.stdout_file)} 2>&1 & echo $!"
        )

        pid_text = self.host.cmd(cmd).strip()
        try:
            self.snort_pid = int(pid_text.splitlines()[-1])
        except (ValueError, IndexError):
            raise RuntimeError(f"Could not capture Snort PID: {pid_text}")

        # Wait for readiness, bail out early if Snort died.
        deadline = time.time() + timeout
        while time.time() < deadline:
            log = self.host.cmd(f"cat {shlex.quote(self.stdout_file)} 2>/dev/null")
            if "Commencing packet processing" in log:
                self.logEvent("Snort Started", f"PID {self.snort_pid} on {self.interface}")
                print("[Monitor Agent] Snort is ready")
                return
            alive = self.host.cmd(f"kill -0 {self.snort_pid} 2>/dev/null && echo up")
            if "up" not in alive:
                raise RuntimeError(f"Snort exited during startup:\n{log[-1500:]}")
            time.sleep(0.5)

        self.stopSnort()
        raise RuntimeError("Timed out waiting for Snort to start")

    def stopSnort(self):
        """Kill Snort (safe to call even if it never started)."""
        if self.snort_pid is None:
            return
        pid = self.snort_pid
        self.host.cmd(f"kill {pid} 2>/dev/null || true")
        time.sleep(1)
        self.host.cmd(f"kill -9 {pid} 2>/dev/null || true")  # only if still alive
        self.logEvent("Snort Stopped", f"PID {pid}")
        self.snort_pid = None

    # ---------- alert reading ----------
    def readAlerts(self):
        """Return a list of new alert dicts since the last read."""
        path = shlex.quote(self.alert_file)

        size_output = self.host.cmd(f"test -f {path} && wc -c < {path} || echo 0")
        try:
            size = int(size_output.strip().splitlines()[-1])
        except (ValueError, IndexError):
            self.logEvent("Snort Error", f"Bad alert file size: {size_output}")
            return []

        if size < self.offset:
            self.offset = 0
        if size == self.offset:
            return []

        raw = self.host.cmd(f"tail -c +{self.offset + 1} {path}")
        self.offset = size

        alerts = []
        for line in raw.splitlines():
            line = line.strip()
            if not line.startswith("{"):
                continue
            try:
                alerts.append(json.loads(line))
            except json.JSONDecodeError:
                continue   # partial line, skip
        return alerts

    def buildReport(self, alerts):
        """Compact, structured summary the Response agent can verify against."""
        return {
            "total": len(alerts),
            "first_seen": alerts[0].get("timestamp"),
            "last_seen": alerts[-1].get("timestamp"),
            "by_rule": dict(Counter(str(a.get("msg")) for a in alerts)),
            "by_source": dict(Counter(str(a.get("src_addr")) for a in alerts)),
            "by_dst_port": dict(Counter(str(a.get("dst_port")) for a in alerts)),
            "samples": alerts[:5],
        }

    def executeLoop(self, settle_seconds=3):
        """Read alerts produced during the attack and pass a report on."""
        print("\n[Monitor Agent] Reading Snort alerts")
        time.sleep(settle_seconds)   # let Snort finish writing

        alerts = self.readAlerts()
        if not alerts:
            print("[Monitor Agent] No new alerts")
            self.logEvent("No Alerts", "Snort produced no new alerts")
            return None

        report = self.buildReport(alerts)
        self.logEvent(
            "Report",
            f"{report['total']} alerts | rules={report['by_rule']} | "
            f"sources={report['by_source']}"
        )
        print(f"[Monitor Agent] {report['total']} alerts -> passing to Response agent")
        return report


