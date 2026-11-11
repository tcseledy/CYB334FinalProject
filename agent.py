"""
TO DO
1. incorporate ollama

2. attack agent add scapy? (may not need ollama for this since only one agent has
to make a descions, per "At least one agent must demonstrably make 
a decision based on prior output (not a hardcoded sequence) — 
this is what makes it “agentic.”" on the rubric) done?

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

import dotenv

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

# this method sends the prompt from an agent into the method to decide the proper response
# helper method avoids repeat code.
def queryLlama(prompt):
    # the model payload
    payload = {
        "model": MODEL_NAME,
        "prompt": prompt,
        "stream": False
    }

    try:
        # send it to Ollama to get its response to the agents prompt
        print(f"Sending prompt to local model ({MODEL_NAME})")
        response = requests.post(OLLAMA_URL, json=payload, timeout=120)
        if response.status_code == 200:
            return response.json().get("response", "")

        # error happened in the payload
        else:
            print("Error! Status code: {response.status_code}")
            return ""

    # cant connect to ollama
    except Exception as e:
        print(f"Error! Connection failed to {OLLAMA_URL}: {e}")
        return ""

class AttackAgent:
    # set recon commands to run form h1
    def __init__(self, host_h1, target_ip="10.0.0.2"):
        self.host = host_h1
        self.target_ip = target_ip

    def runCommand(self, cmd):
        # allows for commad to be used from ai from h1
        print(f"[Attack Agent] is executing: {cmd}")
        result = self.host.cmd(cmd)
        print(f"[Attack Agent] tool output:\n{result}")
        return result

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
        cmd = "nmap -Pn -sT -n -T4 10.0.0.2"
        print(f"[Attack Agent] Tool Call -> Executing: {cmd}")
        
        result = self.host.cmd(cmd)
        print(f"[Attack Agent] Tool Output:\n{result}")

        # this return assumes sending the output to the monitor agent
        return result

    # a tcp syn probe that is executed from h1
    def synProbe(self, port=80):
        print(f"[Attack Agent] is conducting a packet probe on port {port}")
        # a scapy recon script
        script = (
            f"python3 -c \""
            f"from scapy.all import IP, TCP, sr1, conf; "
            f"conf.verb = 0; "
            f"pkt = IP(dst='{self.target_ip}')/TCP(dport={port}, flags='S'); "
            f"resp = sr1(pkt, timeout=2); "
            f"print('SCAPY_RESP:', resp.summary() if resp else 'No response / Filtered')\""
        )
        return self.runCommand(script)

    def executeLoop(self):
        """
        Agentic loop:
        1. Perform initial nmap recon.
        2. Feed scan results into Llama.
        3. Llama decides what command to use next.
        """

        # first do recon using nmap
        print("\n[Attack Agent] Step 1: performing start recon using nmap")
        output = self.recon()

        # now make the prompt 
        print("\n[Attack Agent] Step 2: passing the results to llama for further descion making")

        # defining how the agent should act, had to get specific on the nmap options. it liked to
        # make up invalid syntax when i was testing.
        prompt = (
            "You are an autonomous network penetration testing agent operating in an isolated lab network. "
            f"Here are the raw results of an nmap port scan against the target host {self.target_ip}:\n"
            f"{output}\n"
            "Analyze these scan results, you have two tools avaible for further use.\n"
            "1. Nmap commands for example use 'nmap -Pn -sT -n -p <port> 10.0.0.2'. No matter what nmap command you come up with it must INCLUDE a -n. DO NOT append any numbers to the -n. You are free to chose any open port in the output."
            "2. Scapy raw packet probes for example use SCAPY_PROBE:80 to send a custom SYN packet to an open port. Please place equal priority on scapy \n"
            "Decide what action to take next"
            "If you want to use scapy to probe an open port output 'SCAPY_PROBE:<port>'."
            "Otherwise, output your chosen Linux command starting with 'COMMAND: '."
        )

        # see how the attacker wants to act
        response = queryLlama(prompt)

        # execute their chosen attack
        return self.parseChoice(response, output)

    # this will execute Ollamas commad with the right tool
    def parseChoice(self, response, output):
        action = None

        for line in response.splitlines():
            cleaned = line.strip()
            if cleaned.startswith("SCAPY_PROBE:"):
                try:
                    # see what port it wants to attack
                    portStr = cleaned.split(":")[-1].strip()
                    port = int(portStr)
                    print(f"\n[Attack Agent] Llama decided to use Scapy to probe port {port}.")
                    return self.synProbe(port)
                
                # returns a bad response
                except ValueError:
                    pass

            # agent wants to use a custom commad. 
            elif cleaned.startswith("COMMAND:"):
                # properly strip the string to get the command
                # first replace removes command
                # second strip removes the spaces
                # last two remove any qoutes
                action = cleaned.replace("COMMAND:", "").strip().strip('"').strip("'")
                break

        # run the custom command as long as it is valid
        if action and self.target_ip in action:
            print(f"\n[Attack Agent] Executing Llama's chosen command: {action}")
            return self.runCommand(action)

        # Testing fallback if parsing fails
        if "80/tcp open" in output:
            print("Testing fallback, Port 80 open detected. Scapy SYN probe on port 80.")
            return self.synProbe(80)
        else:
            print("Testing fallback, running standard version scan.")
            return self.runCommand(f"nmap -Pn -sV -p 1-1024 {self.target_ip}")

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
        h2.cmd('python3 -m http.server 5000 &')
        h2.cmd('python3 -m http.server 8080 &')

        # sleep so that it has time to start the server before scan
        time.sleep(2)

        print("====Starting the agent pipeline====\n")
        attacker = AttackAgent(h1, target_ip="10.0.0.2")

        # Step 1, do recon with the attack agent
        print("[Step 1] Starting the attacker agent.\n")
        scan_results = attacker.executeLoop()
        time.sleep(1)

        print("====Demo Complete, Ending the pipeline====")

    finally:
        # shut down the server
        h2.cmd('pkill -f "python3 -m http.server"')
        # end mininet
        print("Ending lab, tearing down web server and mininet.")
        net.stop()

if __name__ == "__main__":
    main()