# Multi-Source SOC Investigation Using Splunk

## Project Overview

This project demonstrates a practical, lab-based Security Operations Center (SOC) investigation using Splunk Enterprise.

The investigation analyzes and correlates four security log sources to identify suspicious authentication patterns, endpoint activity, network traffic and remote-access behavior.

The objective is to demonstrate how a SOC analyst can use SIEM searches, event correlation and evidence-based investigation to identify potential security incidents.

## Investigation Objectives

- Analyze Windows Security Events.
- Investigate suspicious process creation.
- Examine firewall traffic and allowed connections.
- Identify unusual DNS queries and responses.
- Analyze VPN authentication failures and connection activity.
- Correlate events across multiple log sources.
- Develop an investigation timeline.
- Document findings and defensive recommendations.

## Lab Environment

| Component | Details |
|---|---|
| SIEM | Splunk Enterprise 10.6.2.5 |
| Operating System | Kali Linux |
| Query Language | Splunk SPL |
| Data Sources | Windows, Firewall, DNS and VPN logs |

## Log Sources Investigated

| Log Source | Investigation Focus |
|---|---|
| Windows Security Logs | Authentication, process creation and account changes |
| Firewall Logs | Source IP, destination IP, ports and traffic actions |
| DNS Logs | Domain frequency, unusual resolutions and NXDOMAIN activity |
| VPN Logs | Authentication failures, connection activity and assigned IPs |

## Key Investigation Findings

- Identified repeated Windows authentication failures involving a common test IP.
- Investigated suspicious process command-line references involving credential access and account management.
- Identified repeated allowed firewall traffic involving TCP port 445.
- Investigated unusual DNS domains and repeated NXDOMAIN activity.
- Analyzed VPN authentication failures followed by a recorded VPN connection.
- Correlated events across four log sources to develop an investigation timeline.

All findings are documented with appropriate evidence limitations in the investigation report.

## Project Structure

```text
Project-1-Multi-Source-SOC-Investigation/
│
├── README.md
├── Investigation-Report.md
│
└── screenshots/
    ├── windows/
    ├── firewall/
    ├── dns/
    ├── vpn/
    └── correlation/
```

## Investigation Report

Read the complete investigation, including methodology, findings, timeline, potential MITRE ATT&CK mappings, limitations and recommendations:

[View Investigation Report](Investigation-Report.md)

## Skills Demonstrated

- Splunk Enterprise
- Search Processing Language (SPL)
- Windows Event Log Analysis
- Firewall Log Analysis
- DNS Investigation
- VPN Log Analysis
- Multi-Source Event Correlation
- Incident Timeline Development
- Security Event Triage
- Technical Investigation Documentation

## Project Classification

**Type:** Cybersecurity Training / Lab-Based Investigation

**Environment:** Controlled training datasets

This project demonstrates practical SOC investigation skills and does not represent production incident response experience.

## Author

Chandra Sekhar Pokuri

[GitHub Profile](https://github.com/Chandrasekhar-Pokuri)
