# Agentic AI-Driven Network Penetration Testing

**Miami University | CYB 334 – Network Security | Fall 2026**

## Project Overview

This project focuses on the design and implementation of an AI-driven network penetration testing and defense system operating within an isolated Mininet environment.

Developed as part of **Track A — Agentic Network Pen-Testing**, the system uses autonomous attacker and defender agents powered by a Large Language Model (LLM) to simulate network reconnaissance, security testing, intrusion detection, and defensive responses.

The goal is to demonstrate how agentic AI can support automated network security assessments, identify suspicious activity, and assist in responding to potential threats.

## Technologies Used

- **Python:** Core application logic, agent orchestration, and automation
- **Scapy:** Network packet generation and traffic analysis
- **Snort 3:** Network intrusion detection and alert generation
- **Mininet:** Isolated virtual network environment
- **OpenRouter:** API access to LLMs for autonomous agent decision-making
- **Linux:** Execution environment for network security tools
- **Threading:** Concurrent execution of attacker and defender agents

## System Architecture

The application is organized into four primary Python modules:

### `main.py`

Responsible for coordinating the overall system, including Mininet network initialization, agent execution, and management of the attacker and defender processes.

### `luna.py`

Provides a centralized interface for LLM communication through OpenRouter. Both agents use this module to request decisions without directly interacting with the API.

### `attacker.py`

Contains the offensive security agent and its available tools. The attacker performs network reconnaissance and is being expanded to support controlled attack simulations.

### `defender.py`

Contains the defensive security agent and its available tools. The defender is intended to monitor network traffic, identify suspicious behavior, and execute appropriate defensive responses.

Both agents use predefined command menus and command-parsing functions to translate LLM responses into permitted actions.

## Project Features

### Current Development

- Modular attacker and defender agent architecture
- Centralized LLM integration through OpenRouter
- Predefined tool menus for controlled agent execution
- Command parsing and validation
- Initial network reconnaissance functionality

### Planned Enhancements

- Concurrent attacker and defender execution
- Persistent storage of reconnaissance findings and traffic statistics
- Expanded attacker capabilities, including controlled SYN-flood and denial-of-service simulations
- Optional IP spoofing within the isolated network
- Integration with Snort 3 for intrusion detection
- Automated defensive responses
- Comprehensive logging of actions, errors, and token usage
- Security analysis and reporting

## Testing Environment

All network testing and attack simulations are conducted within an isolated, authorized virtual laboratory using Mininet.

The environment is designed to support controlled interactions between attacker, target, and defender hosts without affecting external networks or unauthorized systems.

## Project Objectives

1. Develop autonomous AI-powered attacker and defender agents.
2. Automate network reconnaissance and controlled security testing.
3. Detect suspicious network activity using traffic analysis and intrusion detection tools.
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

This project is intended strictly for educational and authorized cybersecurity research. All penetration testing activities and attack simulations must be performed in isolated laboratory environments or against systems for which explicit authorization has been obtained. Unauthorized testing of external networks or systems is prohibited.
