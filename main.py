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

        h1 -------- s1 -------- h2

    Host responsibilities:
        h1: Attacker system (10.0.0.1)
        h2: Target system (10.0.0.2)

    Both hosts use the 10.0.0.0/24 subnet.
    """

    def build(self):
        """Create the switch, hosts, and network links."""

        # Create the Open vSwitch switch.
        s1 = self.addSwitch("s1")

        # Create the virtual hosts.
        h1 = self.addHost("h1", ip="10.0.0.1/24")
        h2 = self.addHost("h2", ip="10.0.0.2/24")

        # Connect both hosts to switch s1.
        self.addLink(h1, s1)
        self.addLink(h2, s1)

def run_agent(name, agent):
    """
    Execute a single AI agent cycle.

    The function does not return until the agent
    completes its execution.
    """
    
    # Log the beginning of the agent's execution.
    LOGGER.info("Starting %s agent execution", name)

    # Execute the agent and wait for its cycle to complete.
    agent.executeLoop()

    # Log the successful completion of the agent's execution cycle.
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

            # Start an HTTP server on the target host and capture its process ID.
            pid_text = target_host.cmd(
                # Launch a Python HTTP server on the specified port.
                f"python3 -m http.server {port} "

                # Bind the server to the target host's IP address.
                f"--bind 10.0.0.2 "

                # Redirect standard output to a port-specific log file.
                f">/tmp/cyb334-http-{port}.log "

                # Redirect errors to the same log file, run the server
                # in the background, and return its process ID (PID).
                f"2>&1 & echo $!"

            ).strip()  # Remove leading and trailing whitespace.

            try:
                # Extract the process ID from the last line of the command output.
                pid = int(pid_text.splitlines()[-1])

                # Store the target host and PID for cleanup during shutdown.
                servers.append((target_host, pid))

                # Log the HTTP server startup and its assigned port.
                LOGGER.info(
                    "Started HTTP server on port %s", port
                )

            except (ValueError, IndexError):
                # Handle missing or invalid process IDs without stopping the simulation.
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

            # Increment the execution cycle counter.
            cycle += 1

            # Log the beginning of the current execution cycle.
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

                        # Log the completion of the current execution cycle.
            LOGGER.info(
                "Execution cycle %s completed", cycle
            )

            # Check whether all five testing scenarios have been executed.
            if len(attacker.tested_actions) >= 5:

                # Display the final test coverage summary.
                print("\n" + "=" * 60)
                print("[TEST SUMMARY]")
                print("Test Coverage: 5/5 (100%)")
                print("All five testing scenarios have been completed.")
                print("=" * 60 + "\n")

                # Log the completion of all testing scenarios.
                LOGGER.info("All five testing scenarios completed")

                # Exit the execution loop once full test coverage is reached.
                break
            
            # Calculate the remaining simulation time.
            remaining = deadline - time.monotonic()

            if remaining <= 0:
                break

            # Wait before starting the next cycle.
            time.sleep(min(AGENT_INTERVAL, remaining))

        # Log the total number of completed simulation cycles.
        LOGGER.info(
            "Simulation completed after %s cycles", cycle
        )

    except KeyboardInterrupt:
        # Handle manual termination of the simulation using Ctrl+C.
        LOGGER.info("Keyboard interrupt received")

    except Exception:
        # Log unexpected errors and their associated stack traces.
        LOGGER.exception("An error occurred during execution")

    finally:
        # Begin the cleanup process regardless of how the simulation ended.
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
