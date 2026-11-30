# Agentic AI-Driven Network Penetration Testing

**Miami University | CYB 334 – Network Security | Fall 2026**

## Project Overview

This project focuses on the design and implementation of an AI-driven network penetration testing and defense system operating within an isolated Mininet environment.

Developed as part of **Track A — Agentic Network Pen-Testing**, the system uses autonomous attacker and defender agents powered by a Large Language Model (LLM) to simulate network reconnaissance, security testing, intrusion detection, and defensive responses.

The goal is to demonstrate how agentic AI can support automated network security assessments, identify suspicious activity, and assist in responding to potential threats.

The project combines traditional network security tools with AI-driven decision-making to create an environment where attacker and defender agents can independently evaluate network conditions and select appropriate actions.

## Technologies Used

| Technology | Purpose |
|---|---|
| Python 3 | Core application logic and agent orchestration |
| Scapy | Packet generation, manipulation, and network analysis |
| Mininet | Creation of an isolated virtual network |
| tcpdump | Network traffic capture and inspection |
| iptables | Linux firewall configuration and defensive filtering |
| Snort 3 | Network intrusion detection and alert generation |
| OpenRouter | API access to LLMs for agent decision-making |
| Luna | Our LLM model used for this project |
| Linux | Execution environment for networking and security tools |

## Prerequisites/Setup

Before running the project, ensure that the required software and dependencies are installed.

### 1. Operating System

The project is designed to run on a Linux environment, preferably **Ubuntu 22.04 LTS or Ubuntu 24.04 LTS**.

Linux is required because Mininet uses Linux network namespaces and virtual networking functionality.

If using macOS or Windows, run the project inside a compatible Linux virtual machine.

**Note:** Mininet should be installed and executed inside the Linux environment rather than directly on macOS or Windows.

MUST BE RAN IN A LINUX ENVIROMENT (mininet and iptables are linux native, requiring a linux kernel, and do not work on Windows)

### 2. Update System Packages

Open a Linux terminal and update the package repositories:

```bash
sudo apt update
sudo apt upgrade -y
```

### 3. Install Required Networking Tools

Install Mininet, tcpdump, iptables, Python, and pip:

```bash
sudo apt install -y \
    mininet \
    tcpdump \
    iptables \
    iproute2 \
    iputils-ping \
    liblzma-dev \
    python3 \
    nmap \
    python3-scapy \
    python3-pip \
    python3-venv \
    curl \
    git \ 
    gh
```

These tools provide the networking functionality required for the virtual laboratory.

**Mininet:** Creates virtual hosts, switches, and network connections.

**tcpdump:** Captures and inspects packets transmitted between virtual hosts.

**iptables:** Provides firewall rules for blocking or allowing network traffic.

**iproute2:** Provides Linux networking utilities for inspecting interfaces, addresses, and routes.

**Python:** Executes the AI agents and coordinates the application.


### 4. Verify Networking Tool Installation

Verify that Mininet is installed:

```bash
mn --version
```

Verify tcpdump:

```bash
tcpdump --version
```

Verify iptables:

```bash
iptables --version
```

Verify Python:

```bash
python3 --version
```

If these commands display version information, the corresponding tools are installed.

### 5. Install Snort 3

Snort 3 is intended to provide network intrusion detection capabilities.

Its integration is part of the project's planned defensive functionality.

Since Snort is a long installation check if installed first
```bash
snort -V
```
if not installed follow the steps below.

Installation procedures depend on the Ubuntu version and available packages. Follow the official Snort documentation:

https://www.snort.org/

Some suggested steps to install snort3
```bash
sudo apt install -y build-essential cmake git autoconf automake libtool pkg-config   flex bison libpcap-dev libdumbnet-dev libhwloc-dev libluajit-5.1-dev   libssl-dev libpcre2-dev zlib1g-dev
mkdir -p "$HOME/snort-build"
cd "$HOME/snort-build"
git clone https://github.com/snort3/libdaq.git
cd libdaq
./bootstrap
./configure --prefix=/usr/local
make -j2
sudo make install
sudo ldconfig
git rev-parse HEAD
```

```bash
cd "$HOME/snort-build"
git clone https://github.com/snort3/snort3.git
cd snort3
./configure_cmake.sh --prefix=/usr/local
cmake --build build -j2
sudo cmake --install build
sudo ldconfig
git rev-parse HEAD
/usr/local/bin/snort -V
/usr/local/bin/snort --daq-list
```


Once installed, verify it using:

```bash
snort -V
```

Snort is not required to understand or test the initial agent architecture, but it will be necessary for the planned intrusion detection features.

### 6. Clone the Repo
```bash
cd ~
git clone https://github.com/tcseledy/CYB334FinalProject
cd ./CYB334FinalProject
```

### 7. Install Python Dependencies

Create a Python virtual environment:

```bash
python3 -m venv --system-site-packages .venv
```

Activate the virtual environment:

```bash
source .venv/bin/activate
```

Install the Python dependencies:

```bash
python3 -m pip install -r requirements.txt
```

The Python libraries serve the following purposes:

- **Scapy:** Creates, sends, and analyzes network packets.
- **Requests:** Handles HTTP communication with the OpenRouter API.
- **python-dotenv:** Loads environment variables containing API configuration.

Verify Scapy installation:

```bash
python3 -c "import scapy.all; print('Scapy installed successfully')"
```

**Important:** Some Mininet installations use the system Python interpreter. Ensure that the Python environment executing the agents has access to the required libraries.

### 8. Configure OpenRouter API Access

The project uses OpenRouter to communicate with a Large Language Model.

Create an API key through:

https://openrouter.ai/

In the project directory, create a `.env` file:

```bash
touch .env
```

Add your API key:

```env
#OPENROUTER_API_KEY=your_api_key_here
#OPENROUTER_MODEL=your_ai_model_here
```

The `luna.py` module is responsible for loading the API configuration and communicating with OpenRouter.

The `.env` file should never be committed to GitHub.

Add the following entries to `.gitignore`:

```gitignore
.env
.venv/
__pycache__/
*.pyc
```

The exact environment variable names and model configuration must match the implementation in `luna.py`.


### 9. Run Commands

This is the preferred command to use (since sudo is needed for mininet and logging). Sudo will run the system python instead of the venv python unless specficed so use the command below to ensure the correct python is used.

USE THIS ONE!!!!
```bash
sudo .venv/bin/python3 main.py
```

## System Architecture

The application is organized into five primary Python modules:

### `main.py` — Main Controller

The main controller coordinates the overall system.

Its responsibilities include:

- Initializing or connecting to the Mininet environment.
- Managing attacker and defender agent execution.
- Coordinating interactions between agents.
- Managing the overall testing workflow.

The main controller serves as the entry point for the application.

### `luna.py` — LLM Communication

This module provides a centralized interface for communication with OpenRouter.

Rather than requiring each agent to implement its own API communication logic, both agents use `luna.py` to request decisions.

Its responsibilities include:

- Preparing requests for the selected LLM.
- Sending requests to OpenRouter.
- Receiving model-generated responses.
- Returning responses to the requesting agent.

This approach separates AI communication from the network security functionality.

### `attacker.py` — Attacker Agent

The attacker agent performs authorized network security testing.

Its primary purpose is to identify available network resources and evaluate potential security weaknesses.

Current and planned capabilities include:

- Network reconnaissance.
- Identification of reachable hosts.
- Inspection of available network services.
- Controlled packet generation.
- Authorized attack simulations within Mininet.

The attacker receives decisions from the LLM and translates supported responses into predefined commands.

The LLM does not receive unrestricted permission to execute arbitrary shell commands.

## `monitor.py` - Monitor Agnet
The monitor agent is responible for starting snort logs and passing the reports to response.

Its intended responsibilities include:

- Monitoring traffic between virtual hosts.
- Analyzing packet captures.
- Identifying unusual network behavior.
- Processing intrusion detection alerts.


### `response.py` — Resppnse Agent

The response agent is responsible for responding to suspicious behavior.

Its intended responsibilities include:

- interpreting intrusion detection alerts.
- Assigning a severting
- Selecting defensive actions.
- Proposing firewall rules using iptables.

The responder uses the same centralized LLM communication module as the attacker.

### `agentLogging.py` - Agent Logging
This contains the instructions for how agents will log their actions. It will log to a file name agentActions.log, this can be changed in the python file if you desire another name.

## How the System Works

The system is designed around an attacker-versus-defender workflow within a controlled virtual network.

### Step 1: Network Initialization

Mininet creates an isolated virtual network containing hosts connected through a virtual switch.

A basic example topology contains:

| Host | Role | Example IP |
|---|---|---|
| h1 | Attacker | 10.0.0.1 |
| h2 | Target | 10.0.0.2 |
| h3 | Defender / Observer | 10.0.0.3 |

These addresses represent an example Mininet topology. The actual configuration depends on the implementation.

### Step 2: Attacker Reconnaissance

The attacker agent examines the available network environment.

It can gather information about reachable hosts and available services using its permitted tools.

Reconnaissance findings can then be provided to the LLM for analysis.

### Step 3: AI Decision-Making

The attacker sends relevant observations to the LLM through `luna.py`.

The LLM evaluates the information and selects an action from the available command menu.

The attacker parses the response and validates the requested action before execution.

This allows AI-assisted decision-making while restricting execution to predefined functionality.

### Step 4: Network Security Testing

The attacker executes authorized security tests within the isolated environment.

Planned testing capabilities include controlled SYN-flood simulations and packet spoofing experiments.

These experiments are intended to demonstrate how different network behaviors affect a target system and how those behaviors can be detected.

### Step 5: Defender Monitoring

The defender monitors traffic and examines available network observations.

As development progresses, the defender will use tcpdump, Snort alerts, and traffic statistics to identify potentially malicious behavior.

### Step 6: Defensive Response

When suspicious activity is detected, the defender will evaluate available response options.

Potential responses include:

- Recording suspicious source addresses.
- Generating security alerts.
- Applying temporary firewall rules.
- Blocking traffic associated with detected threats.
- Recording the results of defensive actions.

All defensive actions are intended to remain within the authorized Mininet environment.

### Step 7: Results and Analysis

The final system is intended to record attacker actions, defender decisions, network events, and outcomes.

This information will support analysis of how effectively the agents detect and respond to simulated threats.

## Running the Project

### 1. Obtain the Project Files

Clone the project repository:

```bash
cd ~
git clone <repository-url>
cd <repository-directory>
```

Replace the placeholders with the actual GitHub repository URL and directory.

### 2. Activate the Python Environment

```bash
source .venv/bin/activate
```

Ensure that the required Python libraries have been installed.

### 3. Test Mininet

Before running the AI application, verify that Mininet can create a functional virtual network.

```bash
sudo mn --test pingall
```

A successful test should show that the virtual hosts can communicate.

For a manually created three-host network, use:

```bash
sudo mn --topo single,3
```

Inside the Mininet CLI, test connectivity:

```bash
mininet> pingall
```

To exit:

```bash
mininet> exit
```

### 4. Start the Application

The intended main application entry point is:

```bash
python3 main.py
```

Use this command to run it in the virtual enviroment

```bash
sudo .venv/bin/python3 main.py
```

Depending on the implementation, Mininet operations and packet capture may require elevated Linux privileges.

If root privileges are required, ensure that the correct Python environment and dependencies are available to the process.

**Development note:** The startup procedure may change as the main controller and concurrent agent execution are completed. Running `main.py` assumes that the current implementation supports direct startup.

### 5. Observe Network Traffic

For manual packet inspection, tcpdump can be executed within a Mininet host.

For example, inside the Mininet CLI:

```bash
mininet> h2 tcpdump -i h2-eth0 -n
```

This displays packets observed on the target host's network interface.

Stop the capture using `Ctrl+C`.

### 6. Clean Up Mininet

After completing testing, remove any remaining Mininet network configurations:

```bash
sudo mn -c
```

This helps prevent stale virtual interfaces and processes from interfering with subsequent experiments.

## Project Features

### Current Development

- Modular attacker and defender architecture.
- Centralized LLM communication through OpenRouter.
- Predefined command menus for controlled agent actions.
- Command parsing and validation.
- Initial network reconnaissance functionality.
- Isolated virtual networking through Mininet.

### Planned Enhancements

- Concurrent attacker and defender execution.
- Persistent storage of reconnaissance findings.
- Expanded controlled attack simulations.
- Optional IP spoofing experiments.
- Snort 3 intrusion detection integration.
- Automated firewall responses using iptables.
- Comprehensive action and error logging.
- API token usage tracking.
- Security analysis and reporting.

## Troubleshooting

### Mininet Fails to Start

Clean up any previously created virtual networks:

```bash
sudo mn -c
```

Then retry the Mininet connectivity test.

### Python Cannot Find Scapy

Ensure that the correct Python environment is active:

```bash
source .venv/bin/activate
```

Then reinstall Scapy:

```bash
python3 -m pip install scapy
```

### Permission Denied During Packet Capture

Packet capture and certain networking operations require elevated privileges.

Verify that the process has the necessary permissions and that the correct interface is being monitored.

### OpenRouter Authentication Errors

Verify that:

- The `.env` file exists.
- The API key is valid.
- The application is loading the correct environment variable.
- The selected model is available through OpenRouter.
- The virtual machine has internet access for API requests.

The Mininet testing network should remain isolated from unauthorized external targets, even when the controller requires internet access for LLM communication.

### Network Hosts Cannot Communicate

Run:

```bash
sudo mn --test pingall
```

If connectivity fails, check the Mininet topology, interface configuration, and any firewall rules that may interfere with traffic.

## Testing Environment

All network testing and attack simulations are intended to take place within an isolated, authorized Mininet laboratory.

The environment supports controlled interaction between virtual attacker, target, and defender hosts.

Mininet provides virtual network isolation, but additional configuration may be required to prevent traffic from reaching external networks. The project should be tested only in an appropriately restricted laboratory environment.

## Project Objectives

1. Develop autonomous AI-powered attacker and defender agents.
2. Automate network reconnaissance and controlled security testing.
3. Detect suspicious network activity using packet analysis and intrusion detection tools.
4. Implement automated responses to identified threats.
5. Record and analyze agent decisions, network events, and security outcomes.
6. Evaluate the effectiveness of AI-driven network penetration testing and defense.

## Contributors

- **Theo Cseledy**
- **Keaton Travis**
- **Alex Lacheta**
- **Colin O'Rourke**

## Academic Information

**Course:** CYB 334 – Network Security  
**Institution:** Miami University  
**Semester:** Fall 2026  
**Project Track:** Track A – Agentic Network Pen-Testing (AI-Driven)

## Disclaimer

This project is intended strictly for educational and authorized cybersecurity research.

All penetration testing activities and attack simulations must be performed in isolated laboratory environments or against systems for which explicit authorization has been obtained.

Unauthorized testing of external networks or systems is prohibited.
