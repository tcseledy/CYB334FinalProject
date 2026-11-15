# logger.py
import datetime

class AuditLogger:
    def __init__(self, filename="agentActions.log"):
        self.filename = filename
        self.history = []
        
        # write to a file
        with open(self.filename, "w") as f:
            f.write(f"--- CYB 334 Lab Audit Log Started at {datetime.datetime.now()} ---")

    def logEvent(self, agent_name, action, details):
        # store agent actions in this format (Year-month-day hour:minute:second)
        # log would look like this [date] [Attacker] Action: SynFlood | Details: 
        timestamp = datetime.datetime.now().strftime("%Y-%m-%d %H:%M:%S")
        entry = f"[{timestamp}] [{agent_name}] ACTION: {action} | DETAILS: {details}"
        
        # Print to console, comment out if you dont want it
        print(entry)
        
        # Save to a log file
        with open(self.filename, "a") as f:
            f.write(entry + "\n")
            
        # lets agent see past actions
        self.history.append({"time": timestamp, "agent": agent_name, "action": action, "details": details})

    def get_history(self):
        return self.history