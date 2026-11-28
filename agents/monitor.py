from pathlib import Path
from datetime import datetime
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
        self.rules_file = rules_file
        self.log_dir = log_dir

        if self.target_ip != "10.0.0.2":
            raise ValueError("Unauthorized monitoring target")

        # e.g. "h2-eth0"
        self.interface = str(host.defaultIntf())
        self.alert_file = f"{log_dir}/alert_json.txt"
        self.stdout_file = f"{log_dir}/snort_stdout.log"

        self.snort_pid = None
        self.offset = 0
        self.report_number = 0
        self.report_dir = Path("logs/attacks") / datetime.now().strftime("%Y%m%d_%H%M%S")
        self.report_dir.mkdir(parents=True, exist_ok=True)

    def logEvent(self, action, message):
        if self.logger is not None:
            self.logger.logEvent("MonitorAgent", action, message)

    # ---------- Snort lifecycle ----------
    def startSnort(self, timeout=60):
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
            f"stdbuf -oL -eL snort -c {shlex.quote(self.snort_conf)} "
            f"-R {shlex.quote(self.rules_file)} "
            f"-i {self.interface} "
            f"--daq pcap --daq-batch-size 1 "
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
        time.sleep(10)
        self.host.cmd(f"kill -9 {pid} 2>/dev/null || true")  # only if still alive
        self.logEvent("Snort Stopped", f"PID {pid}")
        self.snort_pid = None

    # ---------- alert reading ----------

    def readAlerts(self):
        """Read complete JSON alerts without losing partial records."""

        path = Path(self.alert_file)

        if not path.exists():
            return []

        alerts = []

        with path.open("rb") as stream:
            stream.seek(0, 2)

            if stream.tell() < self.offset:
                self.offset = 0

            stream.seek(self.offset)

            while True:
                position = stream.tell()
                line = stream.readline()

                if not line:
                    break

                if not line.endswith(bytes([10])):
                    stream.seek(position)
                    break

                try:
                    alerts.append(json.loads(line))
                except json.JSONDecodeError:
                    pass

            self.offset = stream.tell()

        return alerts

    def correlateAlerts(self, alerts):
        incidents = {}

        for alert in alerts:
            signature = alert.get("msg", "Unknown")
            source = alert.get("src_addr", "Unknown")
            destination = alert.get("dst_addr", "Unknown")
            timestamp = alert.get("timestamp", "")
            port = alert.get("dst_port")

            key = (signature, source, destination)

            if key not in incidents:
                incidents[key] = {
                    "signature": signature,
                    "source_ip": source,
                    "destination_ip": destination,
                    "destination_ports": [],
                    "alert_count": 0,
                    "first_seen": timestamp,
                    "last_seen": timestamp,
                    "severity": "low"
                }

            incident = incidents[key]
            incident["alert_count"] += 1
            incident["last_seen"] = timestamp

            if port is not None:
                if port not in incident["destination_ports"]:
                    incident["destination_ports"].append(port)

            name = signature.lower()

            if "flood" in name or "port scan" in name:
                incident["severity"] = "high"
            elif "traversal" in name or "excessive" in name:
                incident["severity"] = "medium"
            elif "repeated ssh" in name:
                incident["severity"] = "medium"

        return list(incidents.values())

    def buildCorrelatedReport(self, alerts):
        report = self.buildReport(alerts)
        incidents = self.correlateAlerts(alerts)

        report["raw_alert_count"] = len(alerts)
        report["incident_count"] = len(incidents)
        report["incidents"] = incidents
        report["alert_count"] = len(incidents)

        levels = {"low": 1, "medium": 2, "high": 3}

        report["severity"] = max(
            (i["severity"] for i in incidents),
            key=lambda s: levels[s],
            default="low"
        )

        print(
            f"[Monitor Agent] {len(alerts)} raw alerts "
            f"correlated into {len(incidents)} incidents"
        )

        for incident in incidents:
            print(
                f"[Incident] {incident['signature']} | "
                f"Source: {incident['source_ip']} | "
                f"Related alerts: {incident['alert_count']} | "
                f"Severity: {incident['severity'].upper()}"
            )

        return report

    def buildReport(self, alerts):
        """Compact, structured summary the Response agent can verify against."""
        return {
            "total": len(alerts),
            "alert_count": len(alerts),
            "source_ips": list(dict.fromkeys(
                a.get("src_addr") for a in alerts
                if a.get("src_addr")
            )),
            "destination_ports": list(dict.fromkeys(
                a.get("dst_port") for a in alerts
                if a.get("dst_port")
            )),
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

        self.report_number += 1
        report_file = self.report_dir / f"attack_{self.report_number:03d}.json"

        report_file.write_text(json.dumps({
            "cycle": self.report_number,
            "timestamp": datetime.now().isoformat(),
            "target": self.target_ip,
            "alert_count": len(alerts),
            "alerts": alerts
        }, indent=4))

        print(f"[Monitor Agent] Report saved: {report_file}")
        if not alerts:
            print("[Monitor Agent] No new alerts")
            self.logEvent("No Alerts", "Snort produced no new alerts")
            return None

        report = self.buildCorrelatedReport(alerts)
        self.logEvent(
            "Report",
            f"{report['total']} alerts | rules={report['by_rule']} | "
            f"sources={report['by_source']}"
        )
        print(f"[Monitor Agent] {report['total']} alerts -> passing to Response agent")
        return report


