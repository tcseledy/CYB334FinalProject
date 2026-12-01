# logger.py

# Import the datetime module for generating event timestamps.
import datetime


class AuditLogger:
    """
    Record and maintain an audit history of agent actions.

    The logger handles:
        - Timestamped event logging
        - Console output
        - Persistent log file storage
        - In-memory agent action history
    """

    def __init__(self, filename="agentActions.log"):
        """Initialize the audit logger."""

        # Store the filename used for persistent audit logging.
        self.filename = filename

        # Initialize an empty list to store agent action history.
        self.history = []

        # Create or overwrite the audit log file at the start of each simulation.
        with open(self.filename, "w") as f:
            f.write(f"--- CYB 334 Lab Audit Log Started at {datetime.datetime.now()} ---")

    def logEvent(self, agent_name, action, details):
        """Record an agent action with its timestamp and associated details."""

        # Generate a timestamp using the year-month-day hour:minute:second format.
        timestamp = datetime.datetime.now().strftime("%Y-%m-%d %H:%M:%S")

        # Format the audit entry with the timestamp, agent name,
        # performed action, and associated details.
        entry = f"[{timestamp}] [{agent_name}] ACTION: {action} | DETAILS: {details}"

        # Display the audit entry in the console for real-time monitoring.
        print(entry)

        # Append the audit entry to the persistent log file.
        with open(self.filename, "a") as f:
            f.write(entry + "\n")

        # Store the event in memory so agents can access previous actions.
        self.history.append({
            "time": timestamp,
            "agent": agent_name,
            "action": action,
            "details": details
        })

    def get_history(self):
        """Return the recorded history of agent actions."""

        # Provide access to all events recorded during the simulation.
        return self.history
