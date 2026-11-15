"""
CYB 334 - Agentic AI Network Pen-Testing
File: main.py

Purpose:
    Initialize an isolated Mininet network and coordinate
    the execution of the attacker and defender AI agents.

    The attacker and defender run in separate Python threads,
    allowing them to operate concurrently.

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
import threading
import time

# Load project configuration from the .env file.
from dotenv import load_dotenv

# Mininet imports used to construct the virtual network.
from mininet.net import Mininet
from mininet.node import OVSSwitch
from mininet.topo import Topo

# Import the offensive and defensive AI agents.
from agents.attacker import AttackAgent
from agents.defender import DefenseAgent

# Load environment variables before reading configuration.
load_dotenv(".env")

# Create a logger for events occurring in this module.
LOGGER = logging.getLogger(__name__)

# Maximum duration of the demonstration in seconds.
# Defaults to 60 seconds if not specified in .env.
RUN_SECONDS = int(
    os.getenv("LAB_RUN_SECONDS", "60")
)

# Delay between completed agent execution cycles.
# This helps reduce repeated OpenRouter API requests.
AGENT_INTERVAL = float(
    os.getenv("AGENT_INTERVAL_SECONDS", "5")
)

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

    The topology is intended for authorized testing
    inside a controlled laboratory environment.
    """

    def build(self):
        """Create switches, hosts, and network links."""

        # Create the main Open vSwitch switch.
        # This connects the primary lab hosts.
        s1 = self.addSwitch("s1")

        # Create a secondary switch.
        # This allows testing across multiple switches.
        s2 = self.addSwitch("s2")

        # Create the primary attacker host.
        self.addHost(
            "h1",
            ip="10.0.0.1/24"
        )

        # Create the target host.
        # HTTP services will run on this machine.
        self.addHost(
            "h2",
            ip="10.0.0.2/24"
        )

        # Create an observer or additional test host.
        self.addHost(
            "h3",
            ip="10.0.0.3/24"
        )

        # Create a secondary host on the other switch.
        self.addHost(
            "h4",
            ip="10.0.0.4/24"
        )

        # Connect the primary hosts to switch s1.
        for host in ("h1", "h2", "h3"):
            self.addLink(host, s1)

        # Connect the two switches together.
        self.addLink(s1, s2)

        # Connect the secondary host to switch s2.
        self.addLink("h4", s2)

def run_agent(name, agent, stop_event):
    """
    Execute an AI agent repeatedly until shutdown.

    Parameters:
        name:
            Name of the agent for logging purposes.

        agent:
            AttackAgent or DefenseAgent instance.

        stop_event:
            Shared threading.Event used to request shutdown.

    Each agent executes its own decision-making loop.
    After the loop returns, the worker waits before
    beginning another cycle.

    The wait can be interrupted when shutdown is requested.
    """

    # Continue until the main thread requests shutdown.
    while not stop_event.is_set():
        try:
            # Record which agent is beginning its cycle.
            LOGGER.info(
                "Starting %s agent execution",
                name
            )

            # Execute the agent's existing logic.
            # This may include LLM requests, reconnaissance,
            # traffic monitoring, or defensive actions.
            agent.executeLoop()

            # Record successful completion of the cycle.
            LOGGER.info(
                "%s agent cycle completed",
                name
            )

        except Exception:
            # Record the exception and its traceback.
            # Signal the other worker to stop as well.
            LOGGER.exception(
                "%s agent encountered an error",
                name
            )

            stop_event.set()
            return

        # Wait before starting another execution cycle.
        # Unlike time.sleep(), Event.wait() can return
        # early when the program requests shutdown.
        stop_event.wait(AGENT_INTERVAL)

def main():
    """
    Initialize and run the Mininet demonstration.

    Execution sequence:
        1. Validate privileges and configuration.
        2. Create and start the Mininet network.
        3. Configure switch forwarding.
        4. Start HTTP servers on the target.
        5. Initialize attacker and defender agents.
        6. Start concurrent agent threads.
        7. Wait for the demonstration to finish.
        8. Stop agents and clean up the network.
    """

    # Mininet requires elevated privileges to create
    # network namespaces, interfaces, and switches.
    if os.geteuid() != 0:
        sys.exit(
            "Mininet requires root privileges. "
            "Run using sudo -E."
        )

    # Reject invalid execution settings.
    if RUN_SECONDS <= 0 or AGENT_INTERVAL <= 0:
        sys.exit(
            "Execution intervals must be positive."
        )

    # Configure logging for the entire application.
    # Events include timestamps and severity levels.
    logging.basicConfig(
        level=logging.INFO,
        format=(
            "%(asctime)s %(levelname)s "
            "%(threadName)s %(message)s"
        )
    )

    # Construct the Mininet network.
    # controller=None means no external SDN controller
    # will be created automatically.
    net = Mininet(
        topo=Network(),
        switch=OVSSwitch,
        controller=None,
        xterms=False
    )

    # Shared event used to request worker shutdown.
    stop_event = threading.Event()

    # Store references to worker threads.
    threads = []

    # Track server PIDs so they can be stopped later.
    servers = []

    try:
        LOGGER.info(
            "Starting isolated Mininet network"
        )

        # Start switches, links, and virtual hosts.
        net.start()

        # Configure Open vSwitch standalone forwarding.
        # This allows normal Ethernet switching without
        # requiring an external OpenFlow controller.
        for switch in net.switches:
            switch.cmd(
                f"ovs-vsctl set-fail-mode "
                f"{switch.name} standalone"
            )

        # Retrieve the attacker and target hosts.
        attacker_host, target_host = net.get(
            "h1", "h2"
        )

        # Start three HTTP servers on the target host.
        # Open ports provide services for reconnaissance.
        for port in (80, 5000, 8080):

            # Run each server in the background.
            # Redirect output to a temporary log file.
            # Capture the PID for cleanup.
            pid_text = target_host.cmd(
                f"python3 -m http.server {port} "
                f"--bind 10.0.0.2 "
                f">/tmp/cyb334-http-{port}.log "
                f"2>&1 & echo $!"
            ).strip()

            try:
                # The last output line should contain
                # the background server's process ID.
                pid = int(
                    pid_text.splitlines()[-1]
                )

                servers.append(
                    (target_host, pid)
                )

                LOGGER.info(
                    "Started HTTP server on port %s",
                    port
                )

            except (ValueError, IndexError):
                # Log unexpected process output.
                LOGGER.warning(
                    "Could not capture PID for port %s",
                    port
                )

        # Allow the HTTP servers time to initialize.
        # This reduces the chance of scanning ports
        # before their services are ready.
        time.sleep(2)

        LOGGER.info(
            "Initializing attacker and defender agents"
        )

        # Create the attacker agent on h1.
        # Its initial target is the HTTP server on h2.
        attacker = AttackAgent(
            attacker_host,
            target_ip="10.0.0.2"
        )

        # Create the defender agent.
        # IMPORTANT: Confirm this constructor matches
        # the actual agents/defender.py implementation.
        defender = DefenseAgent(target_host)

        # Start each agent in its own thread.
        # Both agents can perform work concurrently.
        for name, agent in (
            ("attacker", attacker),
            ("defender", defender)
        ):

            thread = threading.Thread(
                target=run_agent,
                args=(
                    name,
                    agent,
                    stop_event
                ),
                name=name,
                daemon=True
            )

            # Begin executing the agent.
            thread.start()

            # Save the thread for shutdown handling.
            threads.append(thread)

        LOGGER.info(
            "Both agents started successfully"
        )

        # Allow the demonstration to run for the
        # configured duration, unless a worker fails.
        stop_event.wait(RUN_SECONDS)

    except KeyboardInterrupt:
        # Handle Ctrl+C from the terminal.
        LOGGER.info(
            "Keyboard interrupt received"
        )

    finally:
        # Always attempt cleanup, including after errors.
        LOGGER.info(
            "Beginning lab shutdown"
        )

        # Tell both worker threads to stop.
        stop_event.set()

        # Wait up to 10 seconds for each worker.
        # This does not forcibly terminate an agent.
        for thread in threads:
            thread.join(timeout=10)

        # Warn if an agent has not finished.
        if any(
            thread.is_alive()
            for thread in threads
        ):
            LOGGER.warning(
                "One or more agents are still running"
            )

        # Stop only the HTTP processes tracked earlier.
        for host, pid in servers:
            host.cmd(
                f"kill {pid} 2>/dev/null || true"
            )

        # Tear down the virtual network.
        # This removes Mininet hosts, links, and switches.
        net.stop()

        LOGGER.info(
            "Mininet lab stopped successfully"
        )

# Only start the lab when this file is executed directly.
# Importing main.py from another module will not run it.
if __name__ == "__main__":
    main()
