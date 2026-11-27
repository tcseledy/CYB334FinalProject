
"""
CYB 334 - Agentic AI Network Pen-Testing
File: agents/defender.py

Purpose:
    Monitor network traffic with tcpdump and Snort 3,
    analyze suspicious activity using Luna, and apply
    approved firewall mitigations using iptables.
"""

import ipaddress
import re
import shlex

import luna


class DefenseAgent:
    """AI-assisted monitoring and defensive response agent."""

    def __init__(
        self,
        host,
        target_ip="10.0.0.2",
        logger=None,
        snort_alert_file="/tmp/alert_json.txt"
    ):
        self.host = host
        self.target_ip = str(ipaddress.ip_address(target_ip))
        self.logger = logger
        self.snort_alert_file = snort_alert_file

        if self.target_ip != "10.0.0.2":
            raise ValueError("Unauthorized monitoring target")

        # Track alert-file position so old alerts aren't
        # repeatedly processed during subsequent cycles.
        self.snort_offset = 0

    def logEvent(self, action, message):
        """Write to the project logger if available."""
        if self.logger is not None:
            self.logger.logEvent(
                "DefenseAgent",
                action,
                message
            )

    def runCommand(self, cmd):
        """Run a command on the assigned Mininet host."""
        print(f"[Defense Agent] Executing: {cmd}")

        result = self.host.cmd(cmd)

        print(f"[Defense Agent] Output:\n{result}")

        return result

    def capture(self, count=50):
        """Capture traffic for up to 10 seconds."""
        count = int(count)

        if not 1 <= count <= 100:
            raise ValueError("Capture count must be 1-100")

        print("\n[Defense Agent] Capturing network traffic")

        cmd = (
            f"timeout 10 tcpdump -i any -c {count} "
            f"-n -tttt host {self.target_ip} 2>&1"
        )

        result = self.runCommand(cmd)

        self.logEvent(
            "capture",
            f"Traffic capture: {result[:500]}"
        )

        return result

    def readSnortAlerts(self):
        """
        Read new alerts from Snort 3's JSON alert file.

        Snort must be configured separately to write
        alert_json output to this file.
        """
        print("\n[Defense Agent] Checking Snort 3 alerts")

        path = shlex.quote(self.snort_alert_file)

        # Read the file size and content from the Mininet host.
        exists = self.host.cmd(
            f"test -f {path} && echo yes || echo no"
        ).strip()

        if exists != "yes":
            raise FileNotFoundError(
            f"Snort alert file not found: {self.snort_alert_file}"
        )

        size_output = self.host.cmd(
        f"wc -c < {path}"
        )

        try:
            size = int(size_output.strip())
        except ValueError:
            self.logEvent(
                "Snort Error",
                f"Could not read alert file size: {size_output}"
            )
            return ""

        if size < self.snort_offset:
            # Snort restarted or rotated its alert file.
            self.snort_offset = 0

        if size == self.snort_offset:
            print("[Defense Agent] No new Snort alerts")
            return ""

        start = self.snort_offset + 1

        cmd = f"tail -c +{start} {path}"
        alerts = self.host.cmd(cmd)

        self.snort_offset = size

        print(f"[Defense Agent] New Snort alerts:\n{alerts}")

        self.logEvent(
            "Snort Alerts",
            alerts[:1000]
        )

        return alerts

    def validateIP(self, ip):
        """Validate an IP address within the Mininet lab."""
        try:
            address = ipaddress.ip_address(ip)
        except ValueError as error:
            raise ValueError("Invalid IP address") from error

        if address not in ipaddress.ip_network("10.0.0.0/24"):
            raise ValueError("IP is outside the Mininet lab")

        if str(address) == self.target_ip:
            raise ValueError("Cannot block the protected target")

        return str(address)

    def validatePort(self, port):
        """Validate a TCP or UDP port number."""
        try:
            port = int(port)
        except (TypeError, ValueError) as error:
            raise ValueError("Port must be numeric") from error

        if not 1 <= port <= 65535:
            raise ValueError("Invalid port number")

        return port

    def blockIP(self, ip):
        """Block incoming traffic from an approved source."""
        ip = self.validateIP(ip)

        print(f"\n[Defense Agent] Blocking IP: {ip}")

        check = (
            f"iptables -C INPUT -s {ip} "
            "-j DROP 2>/dev/null"
        )

        add = (
            f"iptables -I INPUT 1 -s {ip} -j DROP"
        )

        result = self.runCommand(f"{check} || {add}")

        self.logEvent(
            "blockIP",
            f"Blocked IP: {ip} | Output: {result.strip()}"
        )

        return result

    def blockPort(self, port):
        """Block incoming TCP and UDP traffic to a port."""
        port = self.validatePort(port)

        print(f"\n[Defense Agent] Blocking port: {port}")

        results = []

        for protocol in ("tcp", "udp"):
            check = (
                f"iptables -C INPUT -p {protocol} "
                f"--dport {port} -j DROP 2>/dev/null"
            )

            add = (
                f"iptables -I INPUT 1 -p {protocol} "
                f"--dport {port} -j DROP"
            )

            result = self.runCommand(f"{check} || {add}")
            results.append(result)

        combined = "\n".join(results)

        self.logEvent(
            "blockPort",
            f"Blocked port: {port} | Output: {combined.strip()}"
        )

        return combined

    def executeLoop(self):
        """
        Run one monitoring and defensive decision cycle.

        1. Capture network traffic.
        2. Retrieve new Snort 3 alerts.
        3. Ask Luna to analyze the evidence.
        4. Validate and optionally execute mitigation.
        """
        print("\n[Defense Agent] Step 1: Capturing traffic")

        try:
            traffic = self.capture()

            print("\n[Defense Agent] Step 2: Reading Snort alerts")

            alerts = self.readSnortAlerts()

            if not alerts.strip():
                print(
                    "[Defense Agent] No new Snort alerts. "
                    "No automatic mitigation requested."
                )

                self.logEvent(
                    "Pass",
                    "No new Snort alerts"
                )

                return None

            print("\n[Defense Agent] Step 3: Asking Luna")

            prompt = (
                "You are an AI defensive network security agent "
                "in an authorized, isolated Mininet laboratory.\n\n"

                f"Protected host: {self.target_ip}\n\n"

                "Recent tcpdump traffic:\n"
                f"{traffic[:10000]}\n\n"

                "New Snort 3 alerts:\n"
                f"{alerts[:10000]}\n\n"

                "Analyze the alerts and traffic together. "
                "Choose an appropriate defensive action.\n\n"

                "Available actions:\n"
                "pass\n"
                "blockIP:SOURCE_IP\n"
                "blockPort:PORT\n\n"

                "Rules:\n"
                "- Prefer pass when evidence is insufficient.\n"
                "- Only block a source IP identified in the evidence.\n"
                "- Only block a destination port identified "
                "in the evidence.\n"
                "- Never block the protected host IP.\n"
                "- Do not generate shell commands.\n"
                "- Respond with exactly one action.\n"
                "- No explanations or additional text.\n"
            )

            response = luna.run_luna(
                prompt,
                reasoning=False,
                role="system"
            )

            message = response["choices"][0]["message"]

            self.logEvent(
                "AI Decision",
                str(message.get("content"))
            )

            return self.parseChoice(
                message,
                evidence=alerts
            )

        except Exception as error:
            print(f"[Defense Agent] Error: {error}")

            self.logEvent(
                "Error",
                str(error)
            )

            return None

    def parseChoice(self, response, evidence=None):
        """Validate Luna's selected defensive action."""
        content = response.get("content") or ""

        if not isinstance(content, str):
            print("[Defense Agent] Invalid AI response")
            return None

        content = content.strip()

        if content == "pass":
            print("[Defense Agent] Luna chose to pass")

            self.logEvent(
                "Pass",
                "Luna selected no mitigation"
            )

            return None

        try:
            command, argument = content.split(":", 1)

            command = command.strip()
            argument = argument.strip()

            if command not in ("blockIP", "blockPort"):
                raise ValueError("Unsupported command")

            if not evidence:
                raise ValueError("Snort alert evidence is required")

            if command == "blockIP":
                argument = self.validateIP(argument)

                # Require an exact IP token in Snort evidence.
                observed_ips = set(
                    re.findall(
                        r"(?<![\d.])(?:\d{1,3}\.){3}\d{1,3}(?![\d.])",
                        evidence
                    )
                )

                if argument not in observed_ips:
                    raise ValueError(
                        "IP not found in Snort alerts"
                    )

            else:
                argument = self.validatePort(argument)

                # Match destination port in Snort JSON alerts.
                observed_ports = {
                    int(value)
                    for value in re.findall(
                        r'"dst_port"\s*:\s*"?(\d+)"?',
                        evidence
                    )
                }

                if argument not in observed_ports:
                    raise ValueError(
                        "Destination port not found in Snort alerts"
                    )

            self.logEvent(
                "Decision",
                f"Luna selected {command}:{argument}"
            )

            print(
                f"\n[Defense Agent] Proposed mitigation: "
                f"{command}:{argument}"
            )

            approval = input(
                "Authorize firewall mitigation? [y/N]: "
            )

            if approval.strip().lower() != "y":
                print("[Defense Agent] Mitigation cancelled")

                self.logEvent(
                    "Mitigation Denied",
                    f"{command}:{argument}"
                )

                return None

            if command == "blockIP":
                return self.blockIP(argument)

            return self.blockPort(argument)

        except (ValueError, TypeError) as error:
            print(f"[Defense Agent] Invalid decision: {error}")

            self.logEvent(
                "Invalid Decision",
                f"{content} | {error}"
            )

            return None
