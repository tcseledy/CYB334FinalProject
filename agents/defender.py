import luna, threading

# Our defense/monitoring agent. Ain't he a charmer?
class DefenseAgent:
    # Set defensive commands to run from the passed host and watches the passed ip.
    def __init__(self, host, target_ip="10.0.0.2", logger=None):
            self.host = host
            self.target_ip = target_ip
            self.logger = logger
    
    # Allows the ai to actually run commands.
    def runCommand(self, cmd):
        print(f"[Defense Agent] is executing: {cmd}")
        result = self.host.cmd(cmd)
        print(f"[Defense Agent] tool output:\n{result}")
        return result

    # Allows the ai to live capture packets via tcpdump.
    def capture(self, count=50):
        print("\n[Defense Agent] Starting packet capture")

        # what this command does
        # tcpdump will capture the packets to/from the designated IP.
        # -c {count} tells it how much to capture so it's not just running forever.
        # -n skips DNS resolution cause mininet doesn't play well with that.
        # -tttt gives us proper timestamps.
        # host designates the IP itself.

        cmd = f"tcpdump -c {count} -n -tttt host {self.target_ip}"
        print(f"[Defense Agent] Tool Call -> Executing: {cmd}")

        result = self.host.cmd(cmd)

        self.logger.logEvent("DefenseAgent", "capture", f"Captured {count} packets. Output snippet: {result[:100]}")

        print(f"[Defense Agent] Tool Output:\n{result}")

        return result

    def blockIP(self, ip):
        print(f"\n[Defense Agent] Blocking {ip}")

        # What this command does
        # iptables configures our firewall rules.
        # -A INPUT targets what input is allowed.
        # -s designates a source IP to block.
        # -j DROP just drops the packets without sending anything back.

        cmd = f"iptables -A INPUT -s {ip} -j DROP"
        result = self.runCommand(cmd)
        self.logger.logEvent("DefenseAgent", "blockIP", f"Blocked malicious IP: {ip} | Result: {result.strip()}")
        return result

    def blockPort(self, port):
        print(f"\n[Defense Agent] Blocking port {port}")

        # what these commands do
        # iptables configures our firewall rules.
        # -A INPUT targets what input is allowed.
        # -p tcp / -p udp blocks both each respective protocol.
        # --dport {port} tells it which port we're blocking on.
        # -j DROP just drops the packet without sending anything back.

        cmd = f"iptables -A INPUT -p udp --dport {port} -j DROP"
        self.runCommand(cmd)
        cmd = f"iptables -A INPUT -p tcp --dport {port} -j DROP"
        result =  self.runCommand(cmd)
        self.logger.logEvent("DefenseAgent", "blockPort", f"Blocked port: {port} | Result: {result.strip()}")
        return result

    def executeLoop(self):

        # Agentic loop:
        # 1. Capture traffic window.
        # 2. Feed capture into Luna.
        # 3. Luna decides what command to use next.

        # first run a tcpdump capture.
        print("\n[Defense Agent] Step 1: Scan traffic")
        output = self.capture()

        # now make the prompt 
        print("\n[Defense Agent] Step 2: Pass results to Luna")

        # defining how the agent should act, using a tighter menu-style rather than open ended responses.
        prompt = (
            "You are an autonomous defensive network security agent operating in an isolated lab network.\n"
            f"Here is a recent tcpdump capture of traffic going to/from your host, {self.target_ip}:\n"
            f"{output}\n"
            "Analyze these scan results and use only one of these commands as appropriate (explanations in brackets).\n"
            "pass [Do nothing, the traffic is benign or more data is required]\n"
            "blockIP:target [Replace target with the target ip to block traffic from that source.]\n"
            "blockPort:target [replace target with the target port to block it from recieving traffic.]\n"
            "\nRULES:\n"
            "- Only reference IPs and Ports seen in the capture above.\n"
            "- Command calls are highly case sensitive, match it exactly.\n"
            "- Only output in the form command:argument. Nothing before or after."
        )

        # see how the defender wants to act
        response = luna.run_luna(prompt, False, "System")["choices"][0]["message"]

        # execute their chosen attack
        return self.parseChoice(response)

    # this will execute Luna's commad with the right tool
    def parseChoice(self, response):
        # Try to split its response into its parts.
        try:
            # Preliminary pass check to save time.
            if response["content"][0:4] == "pass":
                self.logger.logEvent("DefenseAgent", "Pass", "Luna decided to pass.")
                print("[Defense Agent] Agent chose to pass.")
                return None
            parsed = response["content"].split(":")
            command = parsed[0].strip()
            argument = parsed[1].strip()
            self.logger.logEvent("DefenseAgent", "Decision", f"Luna selected command: {command} with argument: {argument}")
        # If something goes sideways, just return None and spit out the error
        except Exception as e:
            print(f"[Defense Agent] Error splitting argument/command. Error was {e}. Passed response was: {response["content"]}.")
            return None    

        # Try to run the selected command as per the ai's arguments.
        try:
            match command:
                case "blockIP":
                    return self.blockIP(argument)
                case "blockPort":
                    return self.blockPort(argument)
                # Backup if it just hallucinated a command.
                case _:
                    print(f"[Defense Agent] Invalid command used. Passed response was:{response["content"]}.")
                    return None
        # If something goes wrong running the command.
        except Exception as e:
            print(f"[Defense Agent] Error running command. Error was {e}. Passed response was: {response["content"]}.")
            return None
