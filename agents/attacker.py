"""
CYB 334 - Agentic AI Network Pen-Testing
File: agents/attacker.py

Purpose:
    AI-assisted reconnaissance and controlled network testing
    within an isolated Mininet environment.

    The attacker agent handles:
        - Target and port validation
        - Network reconnaissance
        - Controlled network diagnostic tests
        - AI-assisted action selection
        - Test coverage tracking
        - Operator authorization
        - Audit logging and error handling
"""

# Standard Python libraries.
import ipaddress
import re
import shlex

# Import the Luna AI decision-making module.
import luna


class AttackAgent:
    """Attacker agent operating on an authorized Mininet host."""

    def __init__(self, host, target_ip="10.0.0.2", logger=None):
        """Initialize the attacker agent."""

        # Store the Mininet host responsible for executing tests.
        self.host = host

        # Validate and store the target IP address.
        self.target_ip = str(ipaddress.ip_address(target_ip))

        # Store the project audit logger.
        self.logger = logger

        # Initialize a list to track previously selected actions.
        self.action_history = []

        # Restrict testing to the assigned Mininet target.
        if self.target_ip != "10.0.0.2":
            raise ValueError("Only the configured Mininet target is allowed.")

    def logEvent(self, action, message):
        """Record an event if a project logger is available."""

        # Verify that an audit logger has been provided.
        if self.logger is not None:

            # Record the agent name, action, and associated details.
            self.logger.logEvent(
                "AttackAgent",
                action,
                message
            )

    def validateTarget(self, target):
        """Reject targets outside the authorized lab."""

        try:
            # Validate and normalize the supplied IP address.
            address = str(ipaddress.ip_address(target))

        except ValueError as error:
            # Reject improperly formatted IP addresses.
            raise ValueError("Invalid target IP address") from error

        # Ensure the address matches the authorized Mininet target.
        if address != self.target_ip:
            raise ValueError("Unauthorized target rejected")

        # Return the validated IP address.
        return address

    def validatePort(self, port):
        """Validate a TCP port number."""

        try:
            # Convert the supplied port into an integer.
            port = int(port)

        except (TypeError, ValueError) as error:
            # Reject invalid port values.
            raise ValueError("Port must be an integer") from error

        # Ensure the port is within the valid network port range.
        if not 1 <= port <= 65535:
            raise ValueError("Port must be between 1 and 65535")

        # Return the validated port number.
        return port

    def runCommand(self, cmd):
        """Execute a command on the Mininet host."""

        # Import the time module for measuring execution duration.
        import time

        # Display the command being executed.
        print(f"[Attack Agent] Executing: {cmd}")

        # Record the command execution start time.
        start = time.perf_counter()

        # Execute the command within the attacker host.
        result = self.host.cmd(cmd)

        # Calculate the total command execution duration.
        duration = time.perf_counter() - start

        # Display the command output and execution time.
        print(f"[Attack Agent] Output:\n{result}")
        print(f"[Attack Agent] Execution time: {duration:.2f} seconds")

        # Record the command, execution duration, and output.
        self.logEvent(
            "runCommand",
            f"Executed: {cmd} | "
            f"Duration: {duration:.2f} seconds | "
            f"Output: {result.strip()}"
        )

        # Return the command output to the calling method.
        return result

    def recon(self, target):
        """Perform TCP reconnaissance against the lab target."""

        # Validate the target before performing reconnaissance.
        target = self.validateTarget(target)

        # Display the beginning of the reconnaissance phase.
        print("\n[Attack Agent] Starting Nmap reconnaissance")

        # Construct the Nmap reconnaissance command.
        cmd = (
            "nmap -Pn -sT -n -T4 "
            f"-p 1-1024 {shlex.quote(target)}"
        )

        # Execute the reconnaissance command.
        result = self.runCommand(cmd)

        # Record the reconnaissance results in the audit log.
        self.logEvent(
            "nmap recon",
            f"Target: {target} | Output: {result.strip()}"
        )

        # Return the reconnaissance results.
        return result

    def synFlood(self, target, port=80, count=50):
        """
        Run a bounded SYN traffic test in the isolated lab.

        The packet count is capped to prevent the AI from
        selecting an unrestricted traffic volume.
        """

        # Validate the target IP address and destination port.
        target = self.validateTarget(target)
        port = self.validatePort(port)

        # Convert the packet count into an integer.
        count = int(count)

        # Enforce the maximum permitted packet count.
        if not 1 <= count <= 50:
            raise ValueError("Packet count must be between 1 and 50")

        # Display the beginning of the controlled traffic test.
        print(
            f"[Attack Agent] Starting controlled SYN test "
            f"against {target}:{port}"
        )

        # Construct the bounded Scapy diagnostic script.
        script = (
            "from scapy.all import IP, TCP, send, conf; "
            "import random; "
            "conf.verb = 0; "
            f"target = '{target}'; "
            f"port = {port}; "
            f"count = {count}; "
            "print('Starting bounded SYN traffic test...'); "
            "[send(IP(dst=target)/TCP("
            "sport=random.randint(1024, 65535), "
            "dport=port, flags='S'), verbose=0) "
            "for _ in range(count)]; "
            "print('SYN traffic test finished.')"
        )

        # Prepare and execute the Python diagnostic command.
        cmd = f"python3 -c {shlex.quote(script)}"
        result = self.runCommand(cmd)

        # Record the target, packet count, and test results.
        self.logEvent(
            "synFlood",
            f"Target: {target}:{port}, Count: {count} | "
            f"Output: {result.strip()}"
        )

        # Return the diagnostic test results.
        return result

    def icmpProbe(self, target):
        """Test ICMP detection."""

        # Validate the authorized target IP address.
        target = self.validateTarget(target)

        # Execute the bounded ICMP diagnostic test.
        return self.runCommand(
            f"ping -c 10 -W 1 {target}"
        )

    def udpProbe(self, target, port=8080):
        """Send 50 rate-limited UDP diagnostic packets."""

        # Validate the target IP address and destination port.
        target = self.validateTarget(target)
        port = self.validatePort(port)

        # Construct the rate-limited UDP diagnostic script.
        script = (
            "import socket, time; "
            "s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM); "
            f"[(s.sendto(b'CYB334 diagnostic', ('{target}', {port})), "
            "time.sleep(0.2)) for _ in range(50)]; "
            "s.close(); "
            "print('50 UDP diagnostic packets sent.')"
        )

        # Execute the UDP diagnostic script on the attacker host.
        return self.runCommand(
            f"python3 -c {shlex.quote(script)}"
        )

    def httpProbe(self, target, port=80):
        """Test HTTP signature detection."""

        # Validate the target IP address and HTTP port.
        target = self.validateTarget(target)
        port = self.validatePort(port)

        # Send an HTTP diagnostic request with a timeout.
        return self.runCommand(
            f"curl -s --max-time 3 "
            f"http://{target}:{port}/cyb334-test"
        )

    def dnsProbe(self, target, port=53):
        """Perform a bounded DNS diagnostic test."""

        # Validate the target IP address and destination port.
        target = self.validateTarget(target)
        port = self.validatePort(port)

        # Restrict DNS testing to the authorized target and DNS port.
        if target != "10.0.0.2" or port != 53:
            raise ValueError("Unauthorized DNS target")

        # Request manual operator authorization before testing.
        approval = input("Authorize DNS lab test? [y/N]: ")

        # Cancel the test if authorization is not granted.
        if approval.strip().lower() != "y":
            self.logEvent("DNS Test", "Authorization denied")
            return None

        # Record the operator's authorization.
        self.logEvent("DNS Test", "Authorization granted")

        # Construct the bounded DNS diagnostic script.
        script = (
            "from scapy.all import IP, UDP, DNS, DNSQR, send; "
            f"packet = IP(dst='{target}')/UDP(dport=53)/"
            "DNS(rd=1, qd=DNSQR(qname='cyb334.test')); "
            "send(packet, count=60, inter=0.5, verbose=False); "
            "print('DNS diagnostic test completed.')"
        )

        # Execute the DNS diagnostic script on the attacker host.
        return self.runCommand(
            f"python3 -c {shlex.quote(script)}"
        )

    def executeLoop(self):
        """Perform initial reconnaissance and diverse AI-selected tests."""

        # Perform reconnaissance during the first execution cycle.
        if not hasattr(self, "recon_output"):
            print("\n[Attack Agent] Performing initial reconnaissance")
            self.recon_output = self.recon(self.target_ip)

        else:
            # Reuse previously collected reconnaissance results.
            print("\n[Attack Agent] Reusing initial reconnaissance")

        # Define the five authorized diagnostic testing scenarios.
        actions = [
            f"icmpProbe:{self.target_ip}",
            f"udpProbe:{self.target_ip}@8080",
            f"httpProbe:{self.target_ip}@80",
            f"trafficSpike:{self.target_ip}@80",
            f"dnsProbe:{self.target_ip}@53"
        ]

        # Initialize a set to track previously selected testing scenarios.
        if not hasattr(self, "tested_actions"):
            self.tested_actions = set()

        # Identify scenarios that have not yet been selected.
        remaining = [
            action for action in actions
            if action not in self.tested_actions
        ]

        # Reset coverage if all scenarios have been selected.
        if not remaining:
            print("[Attack Agent] Coverage round completed")
            self.tested_actions.clear()
            remaining = actions.copy()

        # Display the current test coverage.
        print(
            f"[Attack Agent] Coverage: "
            f"{len(self.tested_actions)}/{len(actions)}"
        )

        # Construct the AI prompt using the authorized target,
        # reconnaissance results, and remaining diagnostic actions.
        prompt = (
            "You are a network security testing agent operating "
            "in an authorized, isolated Mininet laboratory.\n\n"
            f"Authorized target: {self.target_ip}\n\n"
            f"Initial reconnaissance: {self.recon_output}\n\n"
            "Select exactly one remaining diagnostic action:\n"
            + "\n".join(remaining)
            + "\n\nRespond using only command:argument."
        )

        try:
            # Request a diagnostic action from the Luna AI module.
            response = luna.run_luna(
                prompt,
                reasoning=False,
                role="system"
            )

            # Extract the AI-generated message from the response.
            message = response["choices"][0]["message"]

            # Extract and normalize the selected action.
            content = (message.get("content") or "").strip()

            # Reject unsupported or previously selected actions.
            if content not in remaining:
                print("[Attack Agent] Invalid or repeated selection")
                return None

            # Record the AI-selected diagnostic action.
            self.logEvent(
                "Attack Choice",
                f"Luna selected: {content}"
            )

            # Store the selected action in the agent's history.
            self.action_history.append(content)

            # Parse, validate, and execute the selected action.
            result = self.parseChoice(message)

            # Mark the selected action as covered.
            self.tested_actions.add(content)

            # Return the results of the selected diagnostic test.
            return result

        except Exception as error:
            # Display and record unexpected AI execution errors.
            print(f"[Attack Agent] Luna error: {error}")
            self.logEvent("AI Error", str(error))

            # Return without terminating the entire simulation.
            return None

    def parseChoice(self, response):
        """Validate and execute Luna's selected action."""

        # Extract the content of the AI response.
        content = response.get("content") or ""

        # Reject responses that are not strings.
        if not isinstance(content, str):
            print("[Attack Agent] Invalid AI response")
            return None

        # Remove leading and trailing whitespace.
        content = content.strip()

        try:
            # Separate the selected command from its arguments.
            command, argument = content.split(":", 1)

            # Normalize the command and argument strings.
            command = command.strip()
            argument = argument.strip()

            # Restrict execution to explicitly supported commands.
            if command not in {
                "nmap", "synProbe", "trafficSpike",
                "icmpProbe", "udpProbe", "httpProbe", "dnsProbe"
            }:
                raise ValueError("Unsupported AI command")

            # Execute ICMP testing, which does not require a port.
            if command == "icmpProbe":
                return self.icmpProbe(argument)

            # Execute reconnaissance after validating the target.
            if command == "nmap":
                target = self.validateTarget(argument)
                return self.recon(target)

            # Validate the target@port format for remaining actions.
            if not re.fullmatch(
                r"10\.0\.0\.2@[0-9]{1,5}",
                argument
            ):
                raise ValueError("Invalid target@port format")

            # Separate the target IP address from the destination port.
            target, port = argument.split("@", 1)

            # Validate both arguments before executing the selected test.
            target = self.validateTarget(target)
            port = self.validatePort(port)

            # Execute the DNS diagnostic test.
            if command == "dnsProbe":
                return self.dnsProbe(target, port)

            # Execute the UDP diagnostic test.
            if command == "udpProbe":
                return self.udpProbe(target, port)

            # Execute the HTTP diagnostic test.
            if command == "httpProbe":
                return self.httpProbe(target, port)

            # Execute the SYN probe.
            if command == "synProbe":
                return self.synProbe(target, port)

            # Handle the controlled SYN traffic testing scenario.
            if command == "trafficSpike":

                # Inform the operator of the requested diagnostic test.
                print(
                    f"\n[Attack Agent] Luna requests a bounded "
                    f"SYN traffic test against {target}:{port}."
                )

                # Request manual authorization before execution.
                approval = input(
                    "Authorize this lab test? [y/N]: "
                )

                # Cancel the test if authorization is not granted.
                if approval.strip().lower() != "y":
                    print("[Attack Agent] Test cancelled")

                    # Record the operator's decision in the audit log.
                    self.logEvent(
                        "Traffic Test",
                        "Operator denied authorization"
                    )

                    # Return without executing the test.
                    return None

                # Execute the authorized, bounded SYN traffic test.
                return self.synFlood(target, port, count=50)

        except (ValueError, TypeError) as error:
            # Display errors caused by invalid AI-selected actions.
            print(f"[Attack Agent] Invalid Luna action: {error}")

            # Record the invalid response and associated error.
            self.logEvent(
                "Invalid Choice",
                f"Response: {content} | Error: {error}"
            )

            # Return without executing an invalid command.
            return None
