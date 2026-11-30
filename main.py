"""
CYB 334 - Agentic AI Network Pen-Testing
File: main.py

Purpose:
    Initialize an isolated Mininet network and coordinate
    the sequential execution of the attacker and defender AI agents.

    The attacker completes its execution before the defender
    begins its execution.

    The program also handles:
        - Network topology creation
        - Target HTTP server initialization
        - Agent execution intervals
        - Simulation time limits
        - Error handling and network cleanup
"""

# Standard Python libraries.
import logging
import os
import sys
import time

# Load project configuration.
from dotenv import load_dotenv

# Mininet imports.
from mininet.net import Mininet
from mininet.node import OVSSwitch
from mininet.topo import Topo

# Import the offensive and defensive AI agents.
from agents.attacker import AttackAgent
from agents.monitor import MonitorAgent
from agents.response import ResponseAgent

from agentLogging import AuditLogger

agentLog = AuditLogger("agentActions.log")

# Load environment variables.
load_dotenv(".env")

# Create a logger for this module.
LOGGER = logging.getLogger(__name__)

# Maximum duration of the demonstration.
RUN_SECONDS = int(os.getenv("LAB_RUN_SECONDS", "90"))

# Delay between completed agent execution cycles.
AGENT_INTERVAL = float(os.getenv("AGENT_INTERVAL_SECONDS", "5"))


class Network(Topo):
    """
    Define the isolated Mininet network topology.

    Network layout:

        h1 ----\
        h2 ----- s1 ----- s2 ----- h4
        h3 ----/

    Host responsibilities:
        h1: Primary attacker
        h2: Target system
        h3: Observer / additional test host
        h4: Secondary test host

    All hosts use the 10.0.0.0/24 subnet.
    """

    def build(self):
        """Create switches, hosts, and network links."""

        # Create the Open vSwitch switches.
        s1 = self.addSwitch("s1")
        s2 = self.addSwitch("s2")

        # Create the virtual hosts.
        self.addHost("h1", ip="10.0.0.1/24")
        self.addHost("h2", ip="10.0.0.2/24")
        self.addHost("h3", ip="10.0.0.3/24")
        self.addHost("h4", ip="10.0.0.4/24")

        # Connect the primary hosts to switch s1.
        for host in ("h1", "h2", "h3"):
            self.addLink(host, s1)

        # Connect the two switches.
        self.addLink(s1, s2)

        # Connect the secondary host to switch s2.
        self.addLink("h4", s2)


def run_agent(name, agent):
    """
    Execute a single AI agent cycle.

    The function does not return until the agent
    completes its execution.
    """

    LOGGER.info("Starting %s agent execution", name)

    agent.executeLoop()

    LOGGER.info("%s agent cycle completed", name)


def main():
    """
    Initialize and run the Mininet demonstration.

    Execution sequence:
        1. Validate privileges and configuration.
        2. Create and start the Mininet network.
        3. Configure switch forwarding.
        4. Start HTTP servers on the target.
        5. Initialize attacker and defender agents.
        6. Execute the attacker agent.
        7. Execute the defender agent.
        8. Wait before beginning the next cycle.
        9. Clean up the network when finished.
    """

    # Mininet requires elevated privileges.
    if os.geteuid() != 0:
        sys.exit(
            "Mininet requires root privileges. "
            "Run using sudo -E."
        )

    # Reject invalid execution settings.
    if RUN_SECONDS <= 0 or AGENT_INTERVAL <= 0:
        sys.exit("Execution intervals must be positive.")

    # Configure application logging.
    logging.basicConfig(
        level=logging.INFO,
        format="%(asctime)s %(levelname)s %(message)s",
        handlers=[
            logging.FileHandler("labExecution.log"),
            logging.StreamHandler(sys.stdout)
        ]
    )

    # Construct the Mininet network.
    net = Mininet(
        topo=Network(),
        switch=OVSSwitch,
        controller=None,
        xterms=False
    )

    # Track HTTP server PIDs for cleanup.
    servers = []
    monitor = None

    try:
        LOGGER.info("Starting isolated Mininet network")

        # Start switches, links, and virtual hosts.
        net.start()

        # Configure Open vSwitch standalone forwarding.
        for switch in net.switches:
            switch.cmd(
                f"ovs-vsctl set-fail-mode "
                f"{switch.name} standalone"
            )

        # Retrieve the attacker and target hosts.
        attacker_host, target_host = net.get("h1", "h2")

        # Start three HTTP servers on the target host.
        for port in (80, 5000, 8080):

            pid_text = target_host.cmd(
                f"python3 -m http.server {port} "
                f"--bind 10.0.0.2 "
                f">/tmp/cyb334-http-{port}.log "
                f"2>&1 & echo $!"
            ).strip()

            try:
                pid = int(pid_text.splitlines()[-1])

                servers.append((target_host, pid))

                LOGGER.info(
                    "Started HTTP server on port %s", port
                )

            except (ValueError, IndexError):
                LOGGER.warning(
                    "Could not capture PID for port %s", port
                )

        # Allow HTTP servers time to initialize.
        time.sleep(2)

        LOGGER.info("Initializing attacker, monitor, and response agents")

        # Initialize the attacker agent.
        attacker = AttackAgent(
            attacker_host,
            target_ip="10.0.0.2",
            logger=agentLog
        )

        # Initialize the monitor agent.
        monitor = MonitorAgent(
            target_host,
            logger=agentLog
        )

        # Initialize the response agent.
        response = ResponseAgent(
            target_host,
            logger=agentLog,
            auto_approve=False
        )

        # Start Snort before executing the attacker.
        monitor.startSnort()

        # Record the simulation start time.
        start_time = time.monotonic()
        deadline = start_time + RUN_SECONDS

        # Track completed execution cycles.
        cycle = 0

        LOGGER.info("Starting sequential agent execution")

        # Execute agents sequentially until the time limit.
        while time.monotonic() < deadline:

            cycle += 1

            LOGGER.info(
                "Beginning execution cycle %s", cycle
            )

            # Step 1: Execute the attacker agent.
            run_agent("attacker", attacker)

            # Step 2: Retrieve Snort alerts.
            report = monitor.executeLoop()

            # Step 3: Evaluate the monitor report.
            if report is not None:
                response.respond(report)
            else:
                LOGGER.info("No new alerts to evaluate")

            LOGGER.info(
                "Execution cycle %s completed", cycle
            )
            if len(attacker.tested_actions) >= 5:
                print("\n" + "=" * 60)
                print("[TEST SUMMARY]")
                print("Test Coverage: 5/5 (100%)")
                print("All five testing scenarios have been completed.")
                print("=" * 60 + "\n")

                LOGGER.info("All five testing scenarios completed")
                break
            # Calculate the remaining simulation time.
            remaining = deadline - time.monotonic()

            if remaining <= 0:
                break

            # Wait before starting the next cycle.
            time.sleep(min(AGENT_INTERVAL, remaining))

        LOGGER.info(
            "Simulation completed after %s cycles", cycle
        )

    except KeyboardInterrupt:
        LOGGER.info("Keyboard interrupt received")

    except Exception:
        LOGGER.exception("An error occurred during execution")

    finally:
        LOGGER.info("Beginning lab shutdown")

        # Stop Snort before shutting down Mininet.
        if monitor is not None:
            try:
                monitor.stopSnort()
            except Exception:
                LOGGER.exception("Failed to stop Snort")

        # Stop the HTTP servers.
        for host, pid in servers:
            host.cmd(f"kill {pid} 2>/dev/null || true")

        # Tear down the virtual network.
        net.stop()

        LOGGER.info("Mininet lab stopped successfully")


# Only start the lab when executed directly.
if __name__ == "__main__":
    main()
