"""
TO DO
1. incorporate ollama

2. attack agent (may not need ollama for this since only one agent has
to make a descions, per "At least one agent must demonstrably make 
a decision based on prior output (not a hardcoded sequence) — 
this is what makes it “agentic.”" on the rubric)

3. monitor agent (pass alerts into here from recon results?)

4. response agent.

5. logging.
"""


# Group ?: Keaton, Alex, Collin, Theo 

"""
# Please have a VM with at least 30ish GB storage to run this
# Install Ollama and pull a small version to ran in the VM

# curl -fsSL https://ollama.com/install.sh | sh
# ollama pull llama3.2 or llama3.2:1b if you want a lighter faster model

# Verify ollama is installed on the machine
# ollama --version
"""


"""
add these lines to ollama so that it can be used in mininet. 
# OLLAMA WILL NOT WORK IN MININET UNLESS THESE ARE RAN
    # sudo systemctl edit ollama
    # [Service]
    # Environment="OLLAMA_HOST=0.0.0.0:11434"
 sudo systemctl restart ollama
"""

# imports for the logging and alerts (to be done)
import json
import logging

# imports to help with alerts (to be done)
import os
import sys
import time
import requests

# Ollama configs to be implemented
# localhost points to loopback
OLLAMA_URL = "http://localhost:11434/api/generate"
MODEL_NAME = "llama3.2"  # Change this to 3.2:1b if you want faster testing

# imports for building the mininet in the script, help with future logs
from mininet.net import Mininet
from mininet.node import Host
from mininet.topo import Topo
from mininet.log import setLogLevel, info
from mininet.node import OVSSwitch, Host

class SimpleLabTopo(Topo):
    # this is a simple isolated enviroment to run the agents in.
    def build(self):
        s1 = self.addSwitch('s1')
        h1 = self.addHost('h1', ip='10.0.0.1/24')
        h2 = self.addHost('h2', ip='10.0.0.2/24')
        self.addLink(h1, s1)
        self.addLink(h2, s1)


class AttackAgent:
    # set recon commands to run form h1
    def __init__(self, host_h1):
        self.host = host_h1

    def recon(self):
        print("\n[Attack Agent] Starting recon scans")

        # what this command does
        # nmap will scan the ports from 1-1024
        # -Pn skips the pinging and will go striaght to sending packets
        # -sT sends TCP packets to all the ports using the systems -
        # built in connect
        # -n will skips any dns resolution. THIS IS NEEDED or else the program will
        # hang indefinetly waiting for dns resolutions that never come.
        # -p 1-1024 only scans these ports
        # -T4, standard for fast reliable scans (according to google at least)
        # 10.0.0.2 is the ip of h2 to attack
        cmd = "nmap -Pn -sT -n -p 1-1024 -T4 10.0.0.2"
        print(f"[Attack Agent] Tool Call -> Executing: {cmd}")
        
        result = self.host.cmd(cmd)
        print(f"[Attack Agent] Tool Output:\n{result}")

        # this return assumes sending the output to the monitor agent
        return result

def main():
    # this has to be done in sudo or mininet wont run
    if os.geteuid() != 0:
        print("THIS MUST BE RAN IN SUDO!!!!!!!!!!!")
        sys.exit(1)

    # build the lab
    topo = SimpleLabTopo()

    # run the lab as a normal swicth 
    net = Mininet(topo=topo, switch=OVSSwitch, controller=None, xterms=False)

    # start the net
    print("Building the isolated Mininet topology.\n")
    net.start()

    # let s1 forward traffic automatically
    for switch in net.switches:
        switch.cmd('ovs-vsctl set-fail-mode ' + switch.name + ' standalone')

    try:
        h1 = net.get('h1')
        h2 = net.get('h2')
        
        # start a server so that a port will be open.
        h2.cmd('python3 -m http.server 80 &')

        # sleep so that it has time to start the server before scan
        time.sleep(2)

        print("====Starting the agent pipeline====\n")
        attacker = AttackAgent(h1)

        # Step 1, do recon with the attack agent
        print("[Step 1] Starting the attacker agent.\n")
        scan_results = attacker.recon()
        time.sleep(1)

        info('*** Demo complete. Check agent_execution.log for full decision audit trail.\n')

    finally:
        # shut down the server
        h2.cmd('pkill -f "python3 -m http.server"')
        # end mininet
        print("Ending lab, tearing down web server and mininet.")
        net.stop()

if __name__ == "__main__":
    main()