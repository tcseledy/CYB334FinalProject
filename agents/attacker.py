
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
        self.action_history = []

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


    def icmpProbe(self, target):
        """Test ICMP detection."""
        target = self.validateTarget(target)
        return self.runCommand(
            f"ping -c 10 -W 1 {target}"
        )

    def udpProbe(self, target, port=8080):
        """Send 100 rate-limited UDP diagnostic packets."""
        target = self.validateTarget(target)
        port = self.validatePort(port)

        script = (
            "import socket, time; "
            "s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM); "
            f"[(s.sendto(b'CYB334 diagnostic', ('{target}', {port})), "
            "time.sleep(0.2)) for _ in range(50)]; "
            "s.close(); "
            "print('50 UDP diagnostic packets sent.')"
        )

        return self.runCommand(
            f"python3 -c {shlex.quote(script)}"
        )

    def httpProbe(self, target, port=80):
        """Test HTTP signature detection."""
        target = self.validateTarget(target)
        port = self.validatePort(port)

        return self.runCommand(
            f"curl -s --max-time 3 "
            f"http://{target}:{port}/cyb334-test"
        )



    def dnsProbe(self, target, port=53):
        """Perform a bounded DNS diagnostic test."""
        target = self.validateTarget(target)
        port = self.validatePort(port)

        if target != "10.0.0.2" or port != 53:
            raise ValueError("Unauthorized DNS target")

        approval = input("Authorize DNS lab test? [y/N]: ")

        if approval.strip().lower() != "y":
            self.logEvent("DNS Test", "Authorization denied")
            return None

        self.logEvent("DNS Test", "Authorization granted")

        script = (
            "from scapy.all import IP, UDP, DNS, DNSQR, send; "
            f"packet = IP(dst='{target}')/UDP(dport=53)/"
            "DNS(rd=1, qd=DNSQR(qname='cyb334.test')); "
            "send(packet, count=30, inter=0.5, verbose=False); "
            "print('DNS diagnostic test completed.')"
        )

        return self.runCommand(
            f"python3 -c {shlex.quote(script)}"
        )

    def executeLoop(self):
        """Perform initial reconnaissance and diverse AI-selected tests."""

        if not hasattr(self, "recon_output"):
            print("\n[Attack Agent] Performing initial reconnaissance")
            self.recon_output = self.recon(self.target_ip)
        else:
            print("\n[Attack Agent] Reusing initial reconnaissance")

        actions = [
    		f"icmpProbe:{self.target_ip}",
    		f"udpProbe:{self.target_ip}@8080",
    		f"httpProbe:{self.target_ip}@80",
    		f"trafficSpike:{self.target_ip}@80",
            f"dnsProbe:{self.target_ip}@53"
	 ]

        if not hasattr(self, "tested_actions"):
            self.tested_actions = set()

        remaining = [
            action for action in actions
            if action not in self.tested_actions
        ]

        if not remaining:
            print("[Attack Agent] Coverage round completed")
            self.tested_actions.clear()
            remaining = actions.copy()

        print(
            f"[Attack Agent] Coverage: "
            f"{len(self.tested_actions)}/{len(actions)}"
        )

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
            response = luna.run_luna(
                prompt,
                reasoning=False,
                role="system"
            )

            message = response["choices"][0]["message"]
            content = (message.get("content") or "").strip()

            if content not in remaining:
                print("[Attack Agent] Invalid or repeated selection")
                return None

            self.logEvent(
                "Attack Choice",
                f"Luna selected: {content}"
            )

            self.action_history.append(content)
            result = self.parseChoice(message)
            self.tested_actions.add(content)

            return result

        except Exception as error:
            print(f"[Attack Agent] Luna error: {error}")
            self.logEvent("AI Error", str(error))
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

            if command not in {
                "nmap", "synProbe", "trafficSpike",
                "icmpProbe", "udpProbe", "httpProbe", "dnsProbe"
            }:
                raise ValueError("Unsupported AI command")

            if command == "icmpProbe":
                return self.icmpProbe(argument)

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

            if command == "dnsProbe":
                return self.dnsProbe(target, port)

            if command == "udpProbe":
                return self.udpProbe(target, port)

            if command == "httpProbe":
                return self.httpProbe(target, port)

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
