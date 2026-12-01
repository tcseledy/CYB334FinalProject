"""
CYB 334 - Agentic AI Network Pen-Testing
File: agents/response.py

Purpose:
    Classify alert severity, determine appropriate firewall
    mitigations, and provide AI-assisted defensive recommendations.

    The response agent handles:
        - IP address and port validation
        - Alert severity classification
        - Firewall mitigation identification
        - IP address and port blocking capabilities
        - AI-assisted mitigation recommendations
        - Audit logging and error handling
"""

# Standard Python libraries.
import ipaddress
import json


class ResponseAgent:
    """AI-assisted defensive response and mitigation agent."""

    def __init__(
        self,
        host,
        target_ip="10.0.0.2",
        logger=None,
        auto_approve=False
    ):
        """Initialize the response agent and its configuration."""

        # Store the Mininet host responsible for defensive actions.
        self.host = host

        # Validate and store the protected target IP address.
        self.target_ip = str(ipaddress.ip_address(target_ip))

        # Store the project audit logger.
        self.logger = logger

        # Store the automatic approval configuration.
        self.auto_approve = bool(auto_approve)

        # Restrict defensive operations to the authorized Mininet target.
        if self.target_ip != "10.0.0.2":
            raise ValueError("Unauthorized monitoring target")

    # ---------- Logging and command execution ----------

    def logEvent(self, action, message):
        """Write to the project logger if available."""

        # Verify that an audit logger has been provided.
        if self.logger is not None:

            # Record the response agent's action and associated details.
            self.logger.logEvent(
                "ResponseAgent",
                action,
                message
            )

    def runCommand(self, cmd):
        """Run a command on the assigned Mininet host."""

        # Display the command being executed.
        print(f"[Response Agent] Executing: {cmd}")

        # Execute the command within the assigned Mininet host.
        result = self.host.cmd(cmd)

        # Display the command output.
        print(f"[Response Agent] Output:\n{result}")

        # Return the command output to the calling method.
        return result

    # ---------- Input validation ----------

    def validateIP(self, ip):
        """Validate an IP address within the Mininet lab."""

        try:
            # Validate the supplied IP address.
            address = ipaddress.ip_address(ip)

        except ValueError as error:
            # Reject improperly formatted IP addresses.
            raise ValueError("Invalid IP address") from error

        # Ensure the IP address belongs to the authorized lab subnet.
        if address not in ipaddress.ip_network("10.0.0.0/24"):
            raise ValueError("IP is outside the Mininet lab")

        # Prevent the response agent from blocking the protected target.
        if str(address) == self.target_ip:
            raise ValueError("Cannot block the protected target")

        # Return the validated IP address as a string.
        return str(address)

    def validatePort(self, port):
        """Validate a TCP or UDP port number."""

        try:
            # Convert the supplied port into an integer.
            port = int(port)

        except (TypeError, ValueError) as error:
            # Reject non-numeric or invalid port values.
            raise ValueError("Port must be numeric") from error

        # Ensure the port is within the valid network port range.
        if not 1 <= port <= 65535:
            raise ValueError("Invalid port number")

        # Return the validated port number.
        return port

    # ---------- Firewall mitigation ----------

    def blockIP(self, ip):
        """Block incoming traffic from an approved source."""

        # Validate the source IP address before modifying firewall rules.
        ip = self.validateIP(ip)

        # Display the source IP address being blocked.
        print(f"\n[Response Agent] Blocking IP: {ip}")

        # Construct a command to check whether the firewall rule exists.
        check = (
            f"iptables -C INPUT -s {ip} "
            "-j DROP 2>/dev/null"
        )

        # Construct a command to insert a DROP rule at the beginning
        # of the INPUT chain.
        add = (
            f"iptables -I INPUT 1 -s {ip} -j DROP"
        )

        # Check for an existing rule before adding a new one.
        # This prevents duplicate firewall rules.
        result = self.runCommand(f"{check} || {add}")

        # Record the IP blocking operation and its command output.
        self.logEvent(
            "blockIP",
            f"Blocked IP: {ip} | Output: {result.strip()}"
        )

        # Return the firewall command output.
        return result

    def blockPort(self, port):
        """Block incoming TCP and UDP traffic to a port."""

        # Validate the destination port before modifying firewall rules.
        port = self.validatePort(port)

        # Display the destination port being blocked.
        print(f"\n[Response Agent] Blocking port: {port}")

        # Initialize a list to store firewall command results.
        results = []

        # Apply firewall restrictions to both TCP and UDP traffic.
        for protocol in ("tcp", "udp"):

            # Check whether a matching firewall rule already exists.
            check = (
                f"iptables -C INPUT -p {protocol} "
                f"--dport {port} -j DROP 2>/dev/null"
            )

            # Construct a DROP rule for the specified protocol and port.
            add = (
                f"iptables -I INPUT 1 -p {protocol} "
                f"--dport {port} -j DROP"
            )

            # Add the firewall rule only if it does not already exist.
            result = self.runCommand(f"{check} || {add}")

            # Store the command output for the current protocol.
            results.append(result)

        # Combine the TCP and UDP command outputs.
        combined = "\n".join(results)

        # Record the port blocking operation in the audit log.
        self.logEvent(
            "blockPort",
            f"Blocked port: {port} | Output: {combined.strip()}"
        )

        # Return the combined firewall command results.
        return combined

    # ---------- Severity classification ----------

    def classifySeverity(self, report):
        """Classify monitor report severity as low, medium, or high."""

        # Default to low severity if no report is available.
        if not report:
            return "low"

        # Check whether the supplied report is a string.
        if isinstance(report, str):

            try:
                # Attempt to convert the JSON string into a dictionary.
                report = json.loads(report)

            except json.JSONDecodeError:

                # Normalize the report text for keyword-based classification.
                lowered = report.lower()

                # Classify reports containing high-risk keywords
                # as high severity.
                if any(k in lowered for k in ("critical", "high", "flood", "exploit")):
                    return "high"

                # Classify reports containing suspicious activity
                # keywords as medium severity.
                if any(k in lowered for k in ("medium", "scan", "suspicious")):
                    return "medium"

                # Default to low severity if no matching keywords exist.
                return "low"

        # Reject unsupported report formats by returning low severity.
        if not isinstance(report, dict):
            return "low"

        # Retrieve and normalize the severity assigned by the Monitor agent.
        explicit = str(report.get("severity", "")).strip().lower()

        # Use the Monitor agent's severity if it is a recognized value.
        if explicit in ("low", "medium", "high"):
            return explicit

        # Retrieve the alert count for fallback severity classification.
        alert_count = int(report.get("alert_count", 0) or 0)

        # Classify 25 or more alerts as high severity.
        if alert_count >= 25:
            return "high"

        # Classify 5 to 24 alerts as medium severity.
        if alert_count >= 5:
            return "medium"

        # Classify fewer than 5 alerts as low severity.
        return "low"

    # ---------- Mitigation identification ----------

    def _extractCandidateAction(self, report, severity):
        """Derive a validated mitigation action from a monitor report."""

        # Do not select a firewall mitigation for low-severity activity
        # or unsupported report formats.
        if severity == "low" or not isinstance(report, dict):
            return None

        # Attempt to retrieve the source IP address from the report.
        src_ip = report.get("source_ip") or report.get("src_ip")

        # If no individual source IP is provided, retrieve the first
        # available address from the source IP list.
        if not src_ip:
            sources = report.get("source_ips") or []

            if isinstance(sources, list) and sources:
                src_ip = sources[0]

        # Prioritize blocking a validated source IP address.
        if src_ip:

            try:
                # Return an IP blocking action with a validated address.
                return ("blockIP", self.validateIP(src_ip))

            except ValueError:
                # Continue evaluating alternative mitigations if invalid.
                pass

        # Attempt to retrieve the destination port from the report.
        dst_port = report.get("destination_port") or report.get("dst_port")

        # If no individual destination port is provided, retrieve the
        # first available port from the destination port list.
        if not dst_port:
            ports = report.get("destination_ports") or []

            if isinstance(ports, list) and ports:
                dst_port = ports[0]

        # Consider blocking the destination port if IP blocking
        # is unavailable.
        if dst_port:

            try:
                # Return a port blocking action with a validated port.
                return ("blockPort", self.validatePort(dst_port))

            except ValueError:
                # Ignore invalid destination ports.
                pass

        # Return no mitigation if a valid candidate cannot be identified.
        return None

    # ---------- AI-assisted defensive response ----------

    def respond(self, report):
        """Evaluate a monitor report and request an AI mitigation recommendation."""

        # Import the Luna AI decision-making module.
        import luna

        # Determine the severity of the detected security activity.
        severity = self.classifySeverity(report)

        # Display the assessed severity to the operator.
        print(f"[Response Agent] Assessed severity: {severity}")

        # Define defensive recommendations for each severity level.
        recommendations = {
            "high": "Investigate source and consider firewall restrictions.",
            "medium": "Investigate suspicious activity and increase monitoring.",
            "low": "Continue monitoring."
        }

        # Retrieve the recommendation associated with the assessed severity.
        # Default to continued monitoring if the severity is unrecognized.
        recommendation = recommendations.get(
            severity, "Continue monitoring."
        )

        # Display the severity-based defensive recommendation.
        print(f"[Response Agent] Recommendation: {recommendation}")

        # Record the severity assessment and recommendation in the audit log.
        self.logEvent(
            "Severity Assessment",
            f"{severity}: {recommendation}"
        )

        # Notify the operator that an AI recommendation is being requested.
        print("[Response Agent] Requesting AI mitigation recommendation.")

        # Construct the AI prompt using the IDS report and defensive
        # restrictions for the authorized Mininet laboratory.
        #
        # The prompt instructs Luna to:
        # - Recommend one relevant defensive iptables command.
        # - Restrict recommendations to the authorized laboratory network.
        # - Avoid flushing rules or modifying default firewall policies.
        # - Provide a brief explanation of the recommended mitigation.
        # - Generate recommendations for display and logging only.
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
            "For ICMP Echo Request Detected incidents, always provide an ICMP-specific iptables command, even at LOW severity. Explain that blocking is optional for authorized tests. "
            "IDS report: " + json.dumps({k: v for k, v in report.items() if k != "alerts"}, default=str)
        )

        try:
            # Request a defensive mitigation recommendation from Luna.
            response = luna.run_luna(
                prompt,
                reasoning=False,
                role="system"
            )

            # Extract and normalize the AI-generated recommendation.
            suggestion = (
                response["choices"][0]["message"].get("content") or ""
            ).strip()

            # Reject empty AI recommendations.
            if not suggestion:
                raise ValueError("Empty AI recommendation")

            # Display the AI-generated mitigation recommendation.
            # The recommended command is not executed.
            print("[Response Agent] AI Suggested Mitigation:")
            print(suggestion)

            # Store the AI-generated recommendation in the audit log.
            self.logEvent(
                "AI Mitigation Recommendation",
                suggestion
            )

        except Exception as error:
            # Display unexpected errors during AI recommendation generation.
            print(f"[Response Agent] AI error: {error}")

            # Record the AI error without terminating the simulation.
            self.logEvent("AI Error", str(error))
