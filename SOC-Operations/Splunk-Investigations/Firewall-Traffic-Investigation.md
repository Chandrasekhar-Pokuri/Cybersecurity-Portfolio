# Firewall Traffic Investigation Using Splunk

## 1. Project Overview

This project demonstrates a practical Security Operations Center (SOC) investigation using Splunk Enterprise and firewall log data.

The objective was to analyze firewall traffic, identify high-volume source and destination IP addresses, examine destination ports, and correlate firewall actions with traffic patterns.

## 2. Lab Environment

| Component | Details |
|---|---|
| SIEM | Splunk Enterprise |
| Operating System | Kali Linux |
| Dataset | firewall_logs.csv |
| Index | main |
| Sourcetype | csv |
| Analysis Language | SPL |

## 3. Investigation Objectives

- Identify frequently accessed destination IP addresses.
- Analyze firewall ALLOW and DENY events.
- Identify the most frequently targeted destination ports.
- Identify high-volume source IP addresses.
- Investigate repeated SMB traffic.
- Examine firewall actions associated with the source IP.
- Analyze source-to-destination communication.
- Review traffic distribution over time.

## 4. Investigation and SPL Queries

### Investigation 1: Top Destination IP Addresses

**Objective:** Identify the five destination IP addresses receiving the highest number of firewall events.

```spl
source="firewall_logs.csv" host="kali" index="main" sourcetype="csv"
| stats count by dst_ip
| sort - count
| head 5
```

**Observation:** Identified the five most frequently appearing destination IP addresses.

### Investigation 2: Firewall Action Analysis

**Objective:** Determine the distribution of permitted and denied firewall traffic.

```spl
source="firewall_logs.csv" host="kali" index="main" sourcetype="csv"
| stats count by action
| sort - count
```

**Observation:** Counted firewall events by action to understand the ALLOW and DENY distribution.

### Investigation 3: Top Destination Ports

**Objective:** Identify the five most frequently accessed destination ports.

```spl
source="firewall_logs.csv" host="kali" index="main" sourcetype="csv"
| stats count by dst_port
| sort - count
| head 5
```

**Findings:**

| Port | Events | Common Service |
|---|---:|---|
| 443 | 12,016 | HTTPS |
| 8080 | 4,904 | Alternative HTTP |
| 80 | 4,016 | HTTP |
| 3389 | 1,152 | RDP |
| 23 | 1,004 | Telnet |

### Investigation 4: Top Source IP Addresses

**Objective:** Identify the source IP addresses generating the highest firewall event volume.

```spl
source="firewall_logs.csv" host="kali" index="main" sourcetype="csv"
| stats count by source_ip
| sort - count
| head 5
```

**Findings:**

| Source IP | Events |
|---|---:|
| 203.0.113.50 | 628 |
| 10.10.2.101 | 532 |
| 10.10.5.102 | 496 |
| 10.10.3.103 | 480 |
| 10.10.3.104 | 460 |

### Investigation 5: Source IP and Destination Port Analysis

**Objective:** Investigate the destination ports associated with the highest-volume source IP.

```spl
source="firewall_logs.csv" host="kali" index="main" sourcetype="csv" src_ip="203.0.113.50"
| stats count by dst_port
| sort - count
```

**Finding:** Source IP `203.0.113.50` generated 628 events associated with destination port 445 (SMB).

### Investigation 6: Firewall Action Correlation

**Objective:** Determine whether traffic from the identified source IP was allowed or denied.

```spl
source="firewall_logs.csv" host="kali" index="main" sourcetype="csv" src_ip="203.0.113.50"
| stats count by action
| sort - count
```

**Finding:** All 628 matching events were recorded as ALLOW. No DENY events appeared in the returned results.

### Investigation 7: Source-to-Destination Analysis

**Objective:** Identify the destination IP communicating with the source IP.

```spl
source="firewall_logs.csv" host="kali" index="main" sourcetype="csv" src_ip="203.0.113.50"
| stats count by dst_ip
| sort - count
```

**Finding:** The source IP communicated with destination IP `10.10.50.1`, generating 628 events.

### Investigation 8: Traffic Timeline Analysis

**Objective:** Examine the hourly distribution of traffic from the identified source IP.

```spl
source="firewall_logs.csv" host="kali" index="main" sourcetype="csv" src_ip="203.0.113.50"
| timechart span=1h count
```

**Finding:** All 628 matching events appeared in the time bucket beginning `2024-03-15 02:00`.

## 5. Key Observations

1. Port 443 generated the highest overall firewall event volume.
2. Source IP `203.0.113.50` generated 628 events.
3. The source communicated with destination IP `10.10.50.1`.
4. All matching events were permitted by the firewall.
5. The observed traffic was associated with SMB port 445.
6. All 628 events appeared in the same hourly time bucket.

## 6. Security Assessment

Repeated SMB traffic on port 445 warrants additional investigation because SMB is used for Windows file sharing and can also be involved in unauthorized network activity.

However, the available firewall logs do not establish malicious activity, successful access, or lateral movement.

Additional endpoint logs, authentication events, SMB server logs, and detailed timestamps would be required to determine the nature of the communication.

## 7. Recommendations

- Review SMB access and authentication logs on the destination system.
- Verify whether the source IP is authorized to access the destination.
- Review firewall policies for SMB traffic.
- Correlate network activity with Windows authentication events.
- Investigate unusual connection patterns and unexpected access attempts.
- Monitor repeated connections to sensitive internal services.

## 8. Conclusion

This practical investigation demonstrated how Splunk can be used to analyze firewall traffic, identify high-volume IP addresses, examine destination ports, correlate firewall actions, and investigate network communication patterns.

The investigation identified repeated allowed SMB traffic between the observed source and destination IP addresses. Further endpoint and authentication evidence is necessary before classifying the activity as malicious.

## Investigation Evidence

The following screenshots provide visual evidence of the Splunk firewall traffic investigation.

### 1. Destination IP Analysis
![Destination IP Analysis](screenshots/dst_ip.png)
### 2. Destination Port Analysis
![Destination Port Analysis](screenshots/dst_port.png)
### 3. Source IP Analysis
![Source IP Analysis](screenshots/src_ip.png)
### 4. Firewall ALLOW Analysis
![Firewall ALLOW Analysis](screenshots/Firewall_allow.png)
### 5. Traffic Timeline Analysis
![Traffic Timeline Analysis](screenshots/timechart.png)

## 9. Tools and Technologies

- Splunk Enterprise
- Search Processing Language (SPL)
- Kali Linux
- Firewall CSV logs

## 10. Project Classification

**Type:** SOC Training and Practical Investigation

**Environment:** Authorized training dataset

**Focus:** Firewall Monitoring, Network Traffic Analysis, and Security Investigation
