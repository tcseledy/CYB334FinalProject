"""
CYB 334 - Agentic AI Network Pen-Testing
File: agents/response.py

Purpose:
    Classify alert severity, determine appropriate firewall
    mitigations, and apply approved iptables rules.
"""

import ipaddress
import json
import re



class ResponseAgent:
    """AI-assisted defensive response and mitigation agent."""

    def __init__(
        self,
        host,
        target_ip="10.0.0.2",
        logger=None,
        auto_approve=False
    ):
        self.host = host
        self.target_ip = str(ipaddress.ip_address(target_ip))
        self.logger = logger
        self.auto_approve = bool(auto_approve)

        if self.target_ip != "10.0.0.2":
            raise ValueError("Unauthorized monitoring target")



    def logEvent(self, action, message):
        """Write to the project logger if available."""
        if self.logger is not None:
            self.logger.logEvent(
                "ResponseAgent",
                action,
                message
            )

    def runCommand(self, cmd):
        """Run a command on the assigned Mininet host."""
        print(f"[Response Agent] Executing: {cmd}")
        result = self.host.cmd(cmd)
        print(f"[Response Agent] Output:\n{result}")

        return result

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
        print(f"\n[Response Agent] Blocking IP: {ip}")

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
        print(f"\n[Response Agent] Blocking port: {port}")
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

    def classifySeverity(self, report):
        """Classify monitor report severity as low, medium, or high."""
        if not report:
            return "low"
        if isinstance(report, str):
            try:
                report = json.loads(report)
            except json.JSONDecodeError:
                lowered = report.lower()

                if any(k in lowered for k in ("critical", "high", "flood", "exploit")):
                    return "high"
                if any(k in lowered for k in ("medium", "scan", "suspicious")):
                    return "medium"
                return "low"

        if not isinstance(report, dict):
            return "low"

        explicit = str(report.get("severity", "")).strip().lower()

        if explicit in ("low", "medium", "high"):
            return explicit

        alert_count = int(report.get("alert_count", 0) or 0)
        if alert_count >= 25:
            return "high"
        if alert_count >= 5:
            return "medium"
        return "low"



    def _extractCandidateAction(self, report, severity):
        """Derive a validated mitigation action from a monitor report."""

        if severity == "low" or not isinstance(report, dict):
            return None

        src_ip = report.get("source_ip") or report.get("src_ip")

        if not src_ip:
            sources = report.get("source_ips") or []
            if isinstance(sources, list) and sources:
                src_ip = sources[0]

        if src_ip:
            try:
                return ("blockIP", self.validateIP(src_ip))
            except ValueError:
                pass

        dst_port = report.get("destination_port") or report.get("dst_port")

        if not dst_port:
            ports = report.get("destination_ports") or []
            if isinstance(ports, list) and ports:
                dst_port = ports[0]

        if dst_port:
            try:
                return ("blockPort", self.validatePort(dst_port))
            except ValueError:
                pass

        return None

    def respond(self, report):
        import luna

        severity = self.classifySeverity(report)

        print(f"[Response Agent] Assessed severity: {severity}")

        recommendations = {
            "high": "Investigate source and consider firewall restrictions.",
            "medium": "Investigate suspicious activity and increase monitoring.",
            "low": "Continue monitoring."
        }

        recommendation = recommendations.get(
            severity, "Continue monitoring."
        )

        print(f"[Response Agent] Recommendation: {recommendation}")

        self.logEvent(
            "Severity Assessment",
            f"{severity}: {recommendation}"
        )

        if severity != "high":
            return

        print("[Response Agent] Requesting AI mitigation recommendation.")

        prompt = (
            "You are a defensive network security agent operating "
            "inside an isolated Mininet laboratory. "
            "Analyze the following IDS report and recommend one "
            "appropriate defensive iptables command. "
            "Only recommend rules relevant to the detected activity. "
            "Restrict recommendations to the protected Mininet host "
            "and the authorized 10.0.0.0/24 laboratory network. "
            "Do not recommend flushing rules or changing default policies. "
            "Return the recommended command and a brief explanation. "
            "The command will be displayed and logged, never executed. "
            "IDS report: " + json.dumps(report, default=str)
        )

        try:
            response = luna.run_luna(
                prompt,
                reasoning=False,
                role="system"
            )

            suggestion = (
                response["choices"][0]["message"].get("content") or ""
            ).strip()

            if not suggestion:
                raise ValueError("Empty AI recommendation")

            print("[Response Agent] AI Suggested Mitigation:")
            print(suggestion)

            self.logEvent(
                "AI Mitigation Recommendation",
                suggestion
            )

        except Exception as error:
            print(f"[Response Agent] AI error: {error}")
            self.logEvent("AI Error", str(error))
