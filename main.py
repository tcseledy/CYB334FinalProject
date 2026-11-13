# General imports.
import time, sys, os

# Import agents.
from agents.attacker import AttackAgent
from agents.defender import DefenseAgent

# Mininet related imports.
from mininet.net import Mininet
from mininet.node import Host, OVSSwitch
from mininet.topo import Topo
from mininet.log import setLogLevel, info

# Mininet Topography Class adapted from SimpleLabTopo but with some additions.
class network(Topo):
    # Actually build the network.
    def build(self):
        # Home switch
        s1 = self.addSwitch('s1')
        # Outside switch
        s2 = self.addSwitch('s2')
        # Main victim host
        h1 = self.addHost('h1', ip='10.0.0.1/24')
        # Main attacker host
        h2 = self.addHost('h2', ip='10.0.0.2/24')
        # Third host for spoofing purposes.
        h3 = self.addHost('h3', ip='10.0.0.3/24')
        # Outside attacker
        h4 = self.addHost('h4', ip='10.0.0.4/24')

        self.addLink(h1, s1)
        self.addLink(h2, s1)
        self.addLink(h3, s1)
        self.addLink(s1, s2)
        self.addLink(h4, s2)

def main():
    # this has to be done in sudo or mininet wont run
    if os.geteuid() != 0:
        print("THIS MUST BE RAN IN SUDO!!!!!!!!!!!")
        sys.exit(1)

    # build the lab
    topo = network()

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