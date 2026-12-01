"""
CYB 334 - Agentic AI Network Pen-Testing
File: agents/monitor.py

Purpose:
    Run Snort 3 on the target host, read its JSON alerts, and
    summarize them into a report for the Response agent.

    The monitor agent handles:
        - Snort initialization and shutdown
        - Network traffic monitoring
        - JSON alert collection and parsing
        - Alert correlation and incident classification
        - Severity assessment
        - Report generation and storage
        - Audit logging
"""

# Standard Python libraries.
import ipaddress
import json
import shlex
import time

# Import utilities for alert counting, file management, and timestamps.
from collections import Counter
from pathlib import Path
from datetime import datetime


class MonitorAgent:
    """Manage the Snort lifecycle and convert alerts into structured reports."""

    def __init__(
        self,
        host,
        target_ip="10.0.0.2",
        logger=None,
        snort_conf="/usr/local/etc/snort/snort.lua",
        rules_file="local.rules",
        log_dir="/tmp/snort_logs",
    ):
        """Initialize the monitor agent and its configuration."""

        # Store the Mininet host responsible for monitoring traffic.
        self.host = host

        # Validate and store the target IP address.
        self.target_ip = str(ipaddress.ip_address(target_ip))

        # Store the project audit logger.
        self.logger = logger

        # Store the Snort configuration and local detection rules.
        self.snort_conf = snort_conf
        self.rules_file = rules_file

        # Store the directory used for Snort logs.
        self.log_dir = log_dir

        # Restrict monitoring to the authorized Mininet target.
        if self.target_ip != "10.0.0.2":
            raise ValueError("Unauthorized monitoring target")

        # Retrieve the target host's default network interface.
        # For example, the target host uses h2-eth0.
        self.interface = str(host.defaultIntf())

        # Define the paths for JSON alerts and Snort console output.
        self.alert_file = f"{log_dir}/alert_json.txt"
        self.stdout_file = f"{log_dir}/snort_stdout.log"

        # Initialize the Snort process ID.
        self.snort_pid = None

        # Track the current reading position within the alert file.
        self.offset = 0

        # Initialize the report counter.
        self.report_number = 0

        # Create a timestamped directory for storing simulation reports.
        self.report_dir = Path("logs/attacks") / datetime.now().strftime(
            "%Y%m%d_%H%M%S"
        )

        # Create the report directory and any missing parent directories.
        self.report_dir.mkdir(parents=True, exist_ok=True)

    def logEvent(self, action, message):
        """Record an event if a project logger is available."""

        # Verify that an audit logger has been provided.
        if self.logger is not None:

            # Record the monitor agent's action and associated details.
            self.logger.logEvent("MonitorAgent", action, message)

    # ---------- Snort lifecycle ----------

    def startSnort(self, timeout=60):
        """Start Snort in the background and wait until it is ready."""

        # Display the network interface being monitored.
        print(f"\n[Monitor Agent] Starting Snort on {self.interface}")

        # Create the Snort log directory and remove stale log files
        # from previous simulation runs.
        self.host.cmd(
            f"mkdir -p {shlex.quote(self.log_dir)} && "
            f"rm -f {shlex.quote(self.alert_file)} "
            f"{shlex.quote(self.stdout_file)}"
        )

        # Reset the alert file reading position.
        self.offset = 0

        # Configure Snort to generate structured JSON alerts containing
        # timestamps, protocols, addresses, ports, signatures, rule IDs,
        # priorities, and detection actions.
        lua = (
            "alert_json = { file = true, fields = "
            "'timestamp proto src_addr src_port dst_addr dst_port "
            "msg sid priority action' }"
        )

        # Construct the Snort startup command.
        cmd = (
            # Enable line-buffered output and load the Snort configuration.
            f"stdbuf -oL -eL snort -c {shlex.quote(self.snort_conf)} "

            # Load the project's local detection rules.
            f"-R {shlex.quote(self.rules_file)} "

            # Specify the target host's network interface.
            f"-i {self.interface} "

            # Use the PCAP data acquisition module for packet capture.
            f"--daq pcap --daq-batch-size 1 "

            # Enable JSON alert output.
            f"-A alert_json "

            # Specify the directory used for Snort logs.
            f"-l {shlex.quote(self.log_dir)} "

            # Disable checksum validation to accommodate Mininet traffic.
            f"-k none "

            # Apply the custom JSON alert configuration.
            f"--lua {shlex.quote(lua)} "

            # Redirect console output and errors to a log file,
            # run Snort in the background, and return its process ID.
            f"> {shlex.quote(self.stdout_file)} 2>&1 & echo $!"
        )

        # Execute the Snort startup command and capture its process ID.
        pid_text = self.host.cmd(cmd).strip()

        try:
            # Extract the process ID from the last line of command output.
            self.snort_pid = int(pid_text.splitlines()[-1])

        except (ValueError, IndexError):
            # Report an error if a valid Snort PID cannot be captured.
            raise RuntimeError(f"Could not capture Snort PID: {pid_text}")

        # Calculate the deadline for Snort initialization.
        deadline = time.time() + timeout

        # Wait until Snort begins processing packets or the timeout expires.
        while time.time() < deadline:

            # Read Snort's console output to determine its startup status.
            log = self.host.cmd(
                f"cat {shlex.quote(self.stdout_file)} 2>/dev/null"
            )

            # Verify that Snort has successfully started packet processing.
            if "Commencing packet processing" in log:

                # Record the successful startup in the audit log.
                self.logEvent(
                    "Snort Started",
                    f"PID {self.snort_pid} on {self.interface}"
                )

                # Notify the operator that monitoring is active.
                print("[Monitor Agent] Snort is ready")
                return

            # Check whether the Snort process is still running.
            alive = self.host.cmd(
                f"kill -0 {self.snort_pid} 2>/dev/null && echo up"
            )

            # Report startup errors if Snort terminates unexpectedly.
            if "up" not in alive:
                raise RuntimeError(
                    f"Snort exited during startup:\n{log[-1500:]}"
                )

            # Wait briefly before checking Snort's status again.
            time.sleep(0.5)

        # Stop Snort if initialization exceeds the permitted timeout.
        self.stopSnort()

        # Report that Snort failed to initialize within the time limit.
        raise RuntimeError("Timed out waiting for Snort to start")

    def stopSnort(self):
        """Terminate Snort safely during simulation cleanup."""

        # Return immediately if no Snort process has been initialized.
        if self.snort_pid is None:
            return

        # Retrieve the stored Snort process ID.
        pid = self.snort_pid

        # Request graceful termination of the Snort process.
        self.host.cmd(f"kill {pid} 2>/dev/null || true")

        # Allow Snort time to finish processing and writing its logs.
        time.sleep(10)

        # Force termination if the process is still running.
        self.host.cmd(f"kill -9 {pid} 2>/dev/null || true")

        # Record the Snort shutdown in the audit log.
        self.logEvent("Snort Stopped", f"PID {pid}")

        # Reset the stored process ID.
        self.snort_pid = None

    # ---------- Alert reading ----------

    def readAlerts(self):
        """Read complete JSON alerts without losing partial records."""

        # Create a Path object for the Snort JSON alert file.
        path = Path(self.alert_file)

        # Return an empty list if Snort has not generated an alert file.
        if not path.exists():
            return []

        # Initialize a list to store newly collected alerts.
        alerts = []

        # Open the alert file in binary mode for accurate byte tracking.
        with path.open("rb") as stream:

            # Move to the end of the file to determine its current size.
            stream.seek(0, 2)

            # Reset the reading position if the file has been truncated.
            if stream.tell() < self.offset:
                self.offset = 0

            # Resume reading from the previously stored position.
            stream.seek(self.offset)

            # Continue reading until all complete alert records are processed.
            while True:

                # Store the current position before reading the next line.
                position = stream.tell()

                # Read the next JSON alert record.
                line = stream.readline()

                # Stop reading when the end of the file is reached.
                if not line:
                    break

                # Check whether the alert ends with a newline character.
                # Preserve incomplete records for the next reading cycle.
                if not line.endswith(bytes([10])):
                    stream.seek(position)
                    break

                try:
                    # Parse the JSON alert and add it to the alert list.
                    alerts.append(json.loads(line))

                except json.JSONDecodeError:
                    # Skip malformed JSON records without stopping monitoring.
                    pass

            # Save the current reading position for the next execution cycle.
            self.offset = stream.tell()

        # Return all newly collected alerts.
        return alerts

    # ---------- Alert correlation ----------

    def correlateAlerts(self, alerts):
        """Group related Snort alerts into security incidents."""

        # Initialize a dictionary to store correlated security incidents.
        incidents = {}

        # Process each alert collected from Snort.
        for alert in alerts:

            # Extract the detection signature and network information.
            signature = alert.get("msg", "Unknown")
            source = alert.get("src_addr", "Unknown")
            destination = alert.get("dst_addr", "Unknown")
            timestamp = alert.get("timestamp", "")
            port = alert.get("dst_port")

            # Group alerts sharing the same signature, source, and destination.
            key = (signature, source, destination)

            # Create a new incident if a matching incident does not exist.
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

            # Retrieve the incident associated with the current alert.
            incident = incidents[key]

            # Increment the number of related alerts.
            incident["alert_count"] += 1

            # Update the incident's most recent detection timestamp.
            incident["last_seen"] = timestamp

            # Record unique destination ports associated with the incident.
            if port is not None:
                if port not in incident["destination_ports"]:
                    incident["destination_ports"].append(port)

            # Normalize the signature name for severity classification.
            name = signature.lower()

            # Classify flood and port scan signatures as high severity.
            if "flood" in name or "port scan" in name:
                incident["severity"] = "high"

            # Classify traversal and excessive traffic as medium severity.
            elif "traversal" in name or "excessive" in name:
                incident["severity"] = "medium"

            # Classify repeated SSH activity as medium severity.
            elif "repeated ssh" in name:
                incident["severity"] = "medium"

        # Return the correlated incidents as a list.
        return list(incidents.values())

    # ---------- Report generation ----------

    def buildCorrelatedReport(self, alerts):
        """Generate a structured report containing correlated incidents."""

        # Generate the initial summary of raw Snort alerts.
        report = self.buildReport(alerts)

        # Group related alerts into security incidents.
        incidents = self.correlateAlerts(alerts)

        # Record the total number of raw alerts.
        report["raw_alert_count"] = len(alerts)

        # Record the total number of correlated incidents.
        report["incident_count"] = len(incidents)

        # Include the correlated incident details in the report.
        report["incidents"] = incidents

        # Set the report's alert count to the number of correlated incidents.
        report["alert_count"] = len(incidents)

        # Define numerical values for comparing incident severity levels.
        levels = {"low": 1, "medium": 2, "high": 3}

        # Assign the highest detected incident severity to the report.
        # Default to low severity if no incidents are present.
        report["severity"] = max(
            (i["severity"] for i in incidents),
            key=lambda s: levels[s],
            default="low"
        )

        # Display the number of raw alerts and correlated incidents.
        print(
            f"[Monitor Agent] {len(alerts)} raw alerts "
            f"correlated into {len(incidents)} incidents"
        )

        # Display a summary of each correlated security incident.
        for incident in incidents:
            print(
                f"[Incident] {incident['signature']} | "
                f"Source: {incident['source_ip']} | "
                f"Related alerts: {incident['alert_count']} | "
                f"Severity: {incident['severity'].upper()}"
            )

        # Return the completed correlated report.
        return report

    def buildReport(self, alerts):
        """Generate a structured summary for the Response agent."""

        # Construct a dictionary containing alert statistics,
        # network information, timestamps, and representative samples.
        return {
            # Record the total number of raw alerts.
            "total": len(alerts),
            "alert_count": len(alerts),

            # Collect unique source IP addresses.
            "source_ips": list(dict.fromkeys(
                a.get("src_addr") for a in alerts
                if a.get("src_addr")
            )),

            # Collect unique destination ports.
            "destination_ports": list(dict.fromkeys(
                a.get("dst_port") for a in alerts
                if a.get("dst_port")
            )),

            # Record the timestamps of the first and last alert records.
            "first_seen": alerts[0].get("timestamp"),
            "last_seen": alerts[-1].get("timestamp"),

            # Count alerts associated with each detection signature.
            "by_rule": dict(Counter(
                str(a.get("msg")) for a in alerts
            )),

            # Count alerts associated with each source IP address.
            "by_source": dict(Counter(
                str(a.get("src_addr")) for a in alerts
            )),

            # Count alerts associated with each destination port.
            "by_dst_port": dict(Counter(
                str(a.get("dst_port")) for a in alerts
            )),

            # Include up to five representative alert records.
            "samples": alerts[:5],
        }

    # ---------- Agent execution ----------

    def executeLoop(self, settle_seconds=3):
        """Collect alerts and pass a structured report to the Response agent."""

        # Display the beginning of the alert collection phase.
        print("\n[Monitor Agent] Reading Snort alerts")

        # Allow Snort time to finish processing and writing alert records.
        time.sleep(settle_seconds)

        # Retrieve newly generated Snort alerts.
        alerts = self.readAlerts()

        # Increment the report counter for the current execution cycle.
        self.report_number += 1

        # Generate a unique filename for the current attack report.
        report_file = self.report_dir / f"attack_{self.report_number:03d}.json"

        # Save the raw alert records and simulation metadata to a JSON file.
        report_file.write_text(json.dumps({
            "cycle": self.report_number,
            "timestamp": datetime.now().isoformat(),
            "target": self.target_ip,
            "alert_count": len(alerts),
            "alerts": alerts
        }, indent=4))

        # Display the location of the saved JSON report.
        print(f"[Monitor Agent] Report saved: {report_file}")

        # Check whether Snort generated any new alerts.
        if not alerts:

            # Notify the operator that no new alerts were detected.
            print("[Monitor Agent] No new alerts")

            # Record the absence of alerts in the audit log.
            self.logEvent("No Alerts", "Snort produced no new alerts")

            # Return without generating a response report.
            return None

        # Generate a structured report containing correlated incidents.
        report = self.buildCorrelatedReport(alerts)

        # Record the alert totals, detection signatures, and source addresses.
        self.logEvent(
            "Report",
            f"{report['total']} alerts | rules={report['by_rule']} | "
            f"sources={report['by_source']}"
        )

        # Notify the operator that the report is ready for evaluation.
        print(
            f"[Monitor Agent] {report['total']} alerts "
            f"-> passing to Response agent"
        )

        # Return the completed report to the Response agent.
        return report
