
"""
CYB 334 - Agentic AI Network Pen-Testing
File: agents/attacker.py

Purpose:
    AI-assisted reconnaissance and controlled network testing
    within an isolated Mininet environment.
"""

import ipaddress
import re
import shlex

import luna


class AttackAgent:
    """Attacker agent operating on an authorized Mininet host."""

    def __init__(self, host, target_ip="10.0.0.2", logger=None):
        self.host = host
        self.target_ip = str(ipaddress.ip_address(target_ip))
        self.logger = logger

        # Restrict testing to the assigned Mininet target.
        if self.target_ip != "10.0.0.2":
            raise ValueError("Only the configured Mininet target is allowed.")

    def logEvent(self, action, message):
        """Record an event if a project logger is available."""
        if self.logger is not None:
            self.logger.logEvent(
                "AttackAgent",
                action,
                message
            )

    def validateTarget(self, target):
        """Reject targets outside the authorized lab."""
        try:
            address = str(ipaddress.ip_address(target))
        except ValueError as error:
            raise ValueError("Invalid target IP address") from error

        if address != self.target_ip:
            raise ValueError("Unauthorized target rejected")

        return address

    def validatePort(self, port):
        """Validate a TCP port number."""
        try:
            port = int(port)
        except (TypeError, ValueError) as error:
            raise ValueError("Port must be an integer") from error

        if not 1 <= port <= 65535:
            raise ValueError("Port must be between 1 and 65535")

        return port

    def runCommand(self, cmd):
        """Execute a validated command on the Mininet host."""
        print(f"[Attack Agent] Executing: {cmd}")

        result = self.host.cmd(cmd)

        print(f"[Attack Agent] Output:\n{result}")

        self.logEvent(
            "runCommand",
            f"Executed: {cmd} | Output: {result.strip()}"
        )

        return result

    def recon(self, target):
        """Perform TCP reconnaissance against the lab target."""
        target = self.validateTarget(target)

        print("\n[Attack Agent] Starting Nmap reconnaissance")

        cmd = (
            "nmap -Pn -sT -n -T4 "
            f"-p 1-1024 {shlex.quote(target)}"
        )

        result = self.runCommand(cmd)

        self.logEvent(
            "nmap recon",
            f"Target: {target} | Output: {result.strip()}"
        )

        return result

    def synProbe(self, target, port=80):
        """Send one TCP SYN probe to the authorized target."""
        target = self.validateTarget(target)
        port = self.validatePort(port)

        print(
            f"[Attack Agent] SYN probe against {target}:{port}"
        )

        script = (
            "from scapy.all import IP, TCP, sr1, conf; "
            "conf.verb = 0; "
            f"pkt = IP(dst='{target}')/TCP(dport={port}, flags='S'); "
            "resp = sr1(pkt, timeout=2); "
            "print('SCAPY_RESP:', "
            "resp.summary() if resp else 'No response / Filtered')"
        )

        cmd = f"python3 -c {shlex.quote(script)}"
        result = self.runCommand(cmd)

        self.logEvent(
            "synProbe",
            f"Target: {target}:{port} | Output: {result.strip()}"
        )

        return result

    def synFlood(self, target, port=80, count=50):
        """
        Run a bounded SYN traffic test in the isolated lab.

        The packet count is capped to prevent the AI from
        selecting an unrestricted traffic volume.
        """
        target = self.validateTarget(target)
        port = self.validatePort(port)

        count = int(count)

        if not 1 <= count <= 50:
            raise ValueError("Packet count must be between 1 and 50")

        print(
            f"[Attack Agent] Starting controlled SYN test "
            f"against {target}:{port}"
        )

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

        cmd = f"python3 -c {shlex.quote(script)}"
        result = self.runCommand(cmd)

        self.logEvent(
            "synFlood",
            f"Target: {target}:{port}, Count: {count} | "
            f"Output: {result.strip()}"
        )

        return result

    def executeLoop(self):
        """
        Perform reconnaissance, request an AI decision,
        and execute one approved action.
        """
        print("\n[Attack Agent] Step 1: Performing reconnaissance")

        output = self.recon(self.target_ip)

        print("\n[Attack Agent] Step 2: Requesting Luna decision")

        prompt = (
            "You are a network security testing agent operating "
            "in an authorized, isolated Mininet laboratory.\n\n"

            f"Authorized target: {self.target_ip}\n\n"

            "The following Nmap reconnaissance has completed:\n"
            f"{output}\n\n"

            "Choose exactly ONE approved next action:\n"

            f"nmap:{self.target_ip}\n"
            f"synProbe:{self.target_ip}@80\n"
            f"trafficSpike:{self.target_ip}@80\n\n"

            "The trafficSpike option is a bounded, "
            "operator-approved SYN traffic test.\n"

            "Rules:\n"
            "- Select only one listed action.\n"
            "- Do not invent commands or targets.\n"
            "- Do not generate shell commands.\n"
            "- Respond using only command:argument.\n"
        )

        try:
            response = luna.run_luna(
                prompt,
                reasoning=False,
                role="system"
            )

            message = response["choices"][0]["message"]
            content = message.get("content") or ""

            self.logEvent(
                "Attack Choice",
                f"Luna selected: {content}"
            )

            return self.parseChoice(message)

        except Exception as error:
            print(f"[Attack Agent] Luna error: {error}")

            self.logEvent(
                "AI Error",
                str(error)
            )

            return None

    def parseChoice(self, response):
        """Validate and execute Luna's selected action."""
        content = response.get("content") or ""

        if not isinstance(content, str):
            print("[Attack Agent] Invalid AI response")
            return None

        content = content.strip()

        try:
            command, argument = content.split(":", 1)

            command = command.strip()
            argument = argument.strip()

            if command not in {"nmap", "synProbe", "trafficSpike"}:
                raise ValueError("Unsupported AI command")

            if command == "nmap":
                target = self.validateTarget(argument)
                return self.recon(target)

            # All remaining actions require target@port.
            if not re.fullmatch(
                r"10\.0\.0\.2@[0-9]{1,5}",
                argument
            ):
                raise ValueError("Invalid target@port format")

            target, port = argument.split("@", 1)

            target = self.validateTarget(target)
            port = self.validatePort(port)

            if command == "synProbe":
                return self.synProbe(target, port)

            if command == "trafficSpike":
                print(
                    f"\n[Attack Agent] Luna requests a bounded "
                    f"SYN traffic test against {target}:{port}."
                )

                approval = input(
                    "Authorize this lab test? [y/N]: "
                )

                if approval.strip().lower() != "y":
                    print("[Attack Agent] Test cancelled")

                    self.logEvent(
                        "Traffic Test",
                        "Operator denied authorization"
                    )

                    return None

                return self.synFlood(target, port, count=50)

        except (ValueError, TypeError) as error:
            print(f"[Attack Agent] Invalid Luna action: {error}")

            self.logEvent(
                "Invalid Choice",
                f"Response: {content} | Error: {error}"
            )

            return None
