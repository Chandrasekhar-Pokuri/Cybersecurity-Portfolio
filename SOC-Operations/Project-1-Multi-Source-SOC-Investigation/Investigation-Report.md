# Multi-Source SOC Investigation Using Splunk

## 1. Executive Summary

This project demonstrates a multi-source Security Operations Center (SOC) investigation using Splunk Enterprise. The investigation correlates Windows Security Events, Firewall Logs, DNS Logs and VPN Logs to examine suspicious authentication activity, process creation, network traffic and remote-access activity.

The investigation identified several suspicious indicators, including repeated failed authentication attempts, successful VPN authentication following failed attempts, suspicious Windows process command-line references, unusual DNS resolutions and repeated firewall traffic involving a common test IP address.

The evidence was analyzed across multiple log sources to develop a consolidated investigation timeline and identify potential security risks.

**Project classification:** Cybersecurity training and lab-based investigation. This is not a production incident response case.

## 2. Investigation Objectives

- Investigate suspicious Windows authentication activity.
- Identify unusual process creation and command-line activity.
- Examine firewall traffic involving the identified test IP.
- Analyze DNS requests and unusual domain resolutions.
- Investigate VPN authentication and connection activity.
- Correlate evidence across multiple log sources.
- Develop an evidence-based incident timeline.
- Document investigation findings, limitations and recommendations.

## 3. Lab Environment and Tools

| Component | Details |
|---|---|
| SIEM | Splunk Enterprise 10.6.2.5 |
| Operating environment | Kali Linux |
| Data analysis | Splunk Search Processing Language (SPL) |
| Windows logs | Windows Security Events |
| Network logs | Firewall Logs |
| DNS logs | DNS Logs |
| Remote access logs | VPN Logs |

All analyzed records belong to the supplied training datasets.

## 4. Windows Security Investigation

### 4.1 Authentication Activity

The Windows dataset contained the following event distribution:

| Event ID | Description | Count |
|---|---|---:|
| 4624 | Successful logon | 18,018 |
| 4625 | Failed logon | 5,850 |
| 4688 | Process creation | 24,048 |
| 4672 | Special privileges assigned | 3,006 |
| 4720 | User account created | 24 |
| 7045 | Service installation | 24 |
| 4728 | Member added to security-enabled global group | 18 |
| 4732 | Member added to security-enabled local group | 6 |

The investigation identified repeated failed logon activity associated with user `rthompson` and the test IP `203.0.113.50`.

Successful network logon records involving the same user and IP were also observed.

These observations warrant investigation of possible authentication compromise. They do not independently establish that an account was compromised.

### 4.2 Suspicious Process Creation

Event ID 4688 records were examined for unusual process activity and command-line references.

The investigation identified the following process names and associated observations:

| Process | Observed command-line context | Investigation significance |
|---|---|---|
| mimikatz.exe | Credential-access related reference | Potential credential-dumping activity |
| procdump.exe | LSASS-related dump reference | Potential credential-access activity |
| net.exe | Account creation reference | Potential unauthorized account creation |
| net.exe | Administrator group modification reference | Potential privilege escalation |
| schtasks.exe | Updater task referencing malware.exe | Potential persistence mechanism |
| powershell.exe | Remote script retrieval reference | Suspicious script activity |
| certutil.exe | Remote executable retrieval reference | Suspicious download-related activity |
| psexec.exe | Target reference to 10.10.2.103 | Potential remote execution activity |

Repeated records were observed for some process groups. They should not be interpreted as separate executions without unique process identifiers or additional corroborating evidence.

### 4.3 Account and Privilege Activity

The dataset contained command-line references to:

- Creation of an account named `hacker`.
- Addition of the account to the local Administrators group.

These records indicate potentially suspicious account and privilege-management activity.

A search for failed logons associated with `hacker` returned no matching records in the inspected dataset.

### Supporting Evidence

- [Windows Event Distribution](screenshots/windows/windows_event_distribution.png)
- [Successful Logons](screenshots/windows/windows_event_4624_successful_logons.png)
- [Failed Logons](screenshots/windows/windows_event_4625_failed_logons.png)
- [Process Creation Events](screenshots/windows/windows_event_4688_process_creation.png)
- [Suspicious Mimikatz Process](screenshots/windows/windows_suspicious_process_mimikatz.png)
- [Suspicious Procdump Process](screenshots/windows/windows_suspicious_process_procdump.png)
- [Account Creation](screenshots/windows/windows_account_creation_hacker.png)
- [Administrator Group Modification](screenshots/windows/windows_admin_group_modification.png)
- [Scheduled Task Activity](screenshots/windows/windows_scheduled_task_updater.png)
- [PowerShell Activity](screenshots/windows/windows_powershell_payload_retrieval.png)
- [Certutil Activity](screenshots/windows/windows_certutil_download.png)
- [PsExec Activity](screenshots/windows/windows_psexec_activity.png)

## 5. Firewall Investigation

### 5.1 Source IP Analysis

The investigation focused on the test IP:

`203.0.113.50`

The firewall evidence identified:

| Field | Observed value |
|---|---|
| Source IP | 203.0.113.50 |
| Destination IP | 10.10.50.1 |
| Destination port | 445 |
| Protocol | TCP |
| Action | ALLOW |

### 5.2 Event Count Discrepancy

Two different results were observed during the investigation:

- Earlier screenshot evidence: 785 events.
- Later revalidation: 942 events.

The difference is 157 events. The cause of this discrepancy has not been established.

Both results are retained as separate observations. No unsupported explanation is assigned to the difference.

### 5.3 Security Interpretation

The repeated allowed TCP traffic to destination port 445 warrants investigation because SMB traffic can be relevant to internal resource access and lateral movement investigations.

However, an ALLOW firewall action does not independently prove that an SMB session was established, files were accessed, or data was transferred successfully.

### Supporting Evidence

- [Top Source IPs](screenshots/firewall/firewall_top_source_ips.png)
- [Source IP Investigation](screenshots/firewall/firewall_source_ip_203_0_113_50.png)
- [Destination IP Analysis](screenshots/firewall/firewall_destination_ip_10_10_50_1.png)
- [Destination Port 445](screenshots/firewall/firewall_destination_port_445.png)
- [Allowed Traffic](screenshots/firewall/firewall_allowed_traffic.png)
- [Historical 785 Event Result](screenshots/firewall/firewall_785_event_result.png)
- [Revalidated 942 Event Result](screenshots/firewall/firewall_942_event_result.png)
- [Firewall Traffic Timeline](screenshots/firewall/firewall_traffic_timeline.png)

## 6. DNS Investigation

The DNS dataset contained 10,107 events.

### 6.1 Domain Analysis

Frequently observed domains included common enterprise and internet services such as:

- github.com
- slack.com
- stackoverflow.com
- microsoft.com
- office.com
- teams-related services
- google.com

Domain frequency alone does not establish malicious activity.

### 6.2 Unusual Domain Resolutions

The investigation identified several low-frequency domains requiring further review:

- cobalt-c2-beacon.info
- dnscat2-beacon.xyz
- cdn-fast-delivery.ru
- a1b2c3d4.xyz
- aajzznameohn.xyz
- adlgzpbssrnx.xyz

Seven DNS events contained `203.0.113.50` in the response field.

Two notable observations were:

| Domain | Response IP | Observed time |
|---|---|---|
| dnscat2-beacon.xyz | 203.0.113.50 | 03:53 |
| cobalt-c2-beacon.info | 203.0.113.50 | 03:58 |

These domain names and resolutions are suspicious indicators in the training dataset, but their presence does not independently confirm command-and-control communication.

### 6.3 NXDOMAIN Analysis

The investigation identified 100 NXDOMAIN events associated with source `10.10.2.101`.

The events involved 100 distinct domains, with one event in each consecutive 30-second interval from approximately 04:00 to 04:49:30.

This regular pattern may indicate automated domain-generation or repeated lookup behavior.

Further endpoint and network evidence would be required to establish the cause.

### Supporting Evidence

- [Top DNS Domains](screenshots/dns/dns_top_domains.png)
- [Least Frequent Domains](screenshots/dns/dns_least_frequent_domains.png)
- [Suspicious Domains](screenshots/dns/dns_suspicious_domains.png)
- [DNS Responses to 203.0.113.50](screenshots/dns/dns_response_203_0_113_50.png)
- [Beacon Domain Resolution](screenshots/dns/dns_beacon_domain_resolution.png)
- [NXDOMAIN Analysis](screenshots/dns/dns_nxdomain_analysis.png)
- [NXDOMAIN Time Distribution](screenshots/dns/dns_nxdomain_time_distribution.png)

## 7. VPN Investigation

### 7.1 VPN Event Distribution

The VPN dataset contained 2,051 records.

| Category | Event | Count |
|---|---|---:|
| Malicious | VPN_AUTH_FAIL | 50 |
| Malicious | VPN_CONNECT | 1 |
| Normal | VPN_CONNECT | 2,000 |

The malicious category is a label supplied in the training dataset, not independent confirmation of malicious activity.

### 7.2 Authentication and Connection Activity

The investigation identified 50 failed VPN authentication records associated with:

- User: `rthompson`
- Source IP: `203.0.113.50`

The first failed authentication was recorded at approximately 01:00, and the last at approximately 01:49.

A VPN connection record was observed at approximately 02:10.

### 7.3 VPN Session Details

| Field | Observed value |
|---|---|
| User | rthompson |
| Source IP | 203.0.113.50 |
| Assigned IP | 172.16.0.99 |
| VPN server | VPN-CORP-001 |
| Session duration | 7,200 seconds |
| Bytes transferred | 52,428,800 bytes |
| Approximate data volume | 50 MiB |

The connection followed the failed authentication activity.

No matching firewall or DNS events for assigned IP `172.16.0.99` were identified in the inspected searches.

The absence of matching records is a visibility limitation and does not prove that the VPN user did not access internal resources.

The recorded data volume alone does not establish data exfiltration.

### Supporting Evidence

- [VPN Event Distribution](screenshots/vpn/vpn_event_distribution.png)
- [VPN Authentication Failures](screenshots/vpn/vpn_authentication_failures.png)
- [Successful VPN Connection](screenshots/vpn/vpn_successful_connection.png)
- [Assigned VPN IP](screenshots/vpn/vpn_assigned_ip.png)
- [VPN Session Duration](screenshots/vpn/vpn_session_duration.png)
- [VPN Data Transfer](screenshots/vpn/vpn_bytes_transferred.png)
- [VPN User and Source IP Correlation](screenshots/vpn/vpn_user_source_ip_correlation.png)

## 8. Cross-Source Correlation

The investigation used the common test IP `203.0.113.50` to compare evidence across four datasets.

| Log source | Observed event count | Earliest observed time | Latest observed time |
|---|---:|---|---|
| DNS | 7 | 03:28 | 03:58 |
| Firewall | 942 | 02:15 | 02:35:48 |
| VPN | 51 | 01:00 | 02:10 |
| Windows | 1,120 | 02:15 | 02:37:18 |

The counts reflect the respective correlation search conditions and should not be interpreted as unique incidents or unique user actions.

The DNS search matched the response field, while the firewall, VPN and Windows searches matched source IP fields.

The investigation used SPL commands including:

- `multisearch`
- `eval`
- `stats`
- `rename`
- `coalesce`
- `strptime`
- `strftime`
- `earliest`
- `latest`

These commands helped normalize timestamps, align common indicators and compare activity across the available datasets.

### Supporting Evidence

- [Multi-Source Correlation Query](screenshots/correlation/correlation_multisource_query.png)
- [Correlation Event Counts](screenshots/correlation/correlation_event_counts.png)
- [Source IP Activity Timeline](screenshots/correlation/correlation_source_ip_timeline.png)
- [Consolidated Incident Timeline](screenshots/correlation/correlation_consolidated_timeline.png)

## 9. Consolidated Investigation Timeline

The following timeline summarizes notable observations. Times are based on the training dataset records.

| Approximate time | Source | Observation |
|---|---|---|
| 01:00–01:49 | VPN | Repeated failed authentication records |
| 02:10 | VPN | VPN connection recorded |
| 02:15–02:35:48 | Firewall | Repeated allowed traffic involving the test IP |
| 02:15–02:37:18 | Windows | Authentication-related activity involving the test IP |
| 03:05 | Windows | Mimikatz process reference |
| 03:08 | Windows | ProcDump and LSASS-related command-line reference |
| 03:12–03:14 | Windows | Account and administrator-group command references |
| 03:20 | Windows | Scheduled task command-line reference |
| 03:25 | Windows | PowerShell remote script retrieval reference |
| 03:28–03:58 | DNS | Seven responses containing the test IP |
| 03:30 | Windows | Certutil remote executable retrieval reference |
| 03:45 | Windows | PsExec target reference |
| 04:00–04:49:30 | DNS | Repeated NXDOMAIN lookup pattern |

The timeline is a correlation of observed records, not proof that every activity was performed by the same actor or as part of one confirmed attack chain.

## 10. Potential MITRE ATT&CK Mapping

The following mappings are investigative hypotheses based on command-line and event evidence.

| Observed behavior | Potential ATT&CK technique |
|---|---|
| Repeated failed authentication | T1110 – Brute Force |
| Mimikatz and LSASS-related references | T1003 – OS Credential Dumping |
| Account creation | T1136 – Create Account |
| Administrator group modification | T1098 – Account Manipulation |
| Scheduled task reference | T1053.005 – Scheduled Task |
| PowerShell activity | T1059.001 – PowerShell |
| PsExec reference | T1569.002 – Service Execution |

These mappings are not confirmed technique executions. Additional evidence is required for validation.

## 11. Investigation Limitations

1. The investigation uses supplied training datasets rather than production telemetry.
2. The firewall count changed from 785 to 942 during later revalidation. The cause remains unknown.
3. Repeated Windows records may represent duplicated dataset entries.
4. No unique process identifiers were available in the inspected evidence to establish independent executions.
5. Firewall ALLOW events do not confirm successful application-level access.
6. DNS responses do not prove that a subsequent connection occurred.
7. The VPN assigned IP did not have matching firewall or DNS events in the inspected searches.
8. VPN data volume does not establish exfiltration.
9. The test IP `203.0.113.50` is not a real-world attacker attribution.
10. Dataset timestamps and event completeness have not been independently validated against an external source.

## 12. Recommendations

For a real SOC environment, the following defensive actions would be appropriate:

- Review authentication patterns and investigate unusual account access.
- Validate suspicious account creation and privileged group changes.
- Investigate endpoint process activity using EDR telemetry.
- Review LSASS access alerts and credential-protection controls.
- Examine scheduled-task creation and persistence-related alerts.
- Correlate DNS activity with endpoint and network telemetry.
- Review SMB access through firewall, endpoint and server-side logs.
- Validate VPN access against user identity and approved access patterns.
- Preserve relevant logs and evidence for further investigation.
- Escalate confirmed suspicious activity according to the organization's incident-response procedures.

## 13. Conclusion

This project demonstrates how a SOC analyst can investigate and correlate Windows, Firewall, DNS and VPN logs using Splunk Enterprise.

The investigation identified suspicious authentication patterns, process command-line references, account-management activity, unusual DNS resolutions and repeated allowed firewall traffic.

Cross-source correlation helped organize the available evidence into a consolidated timeline while highlighting important limitations and unresolved questions.

The project demonstrates practical skills in log analysis, SPL, alert investigation, evidence correlation, incident documentation and defensive security analysis.

**Project status:** Training/lab-based multi-source SOC investigation.

**Tools:** Splunk Enterprise, Kali Linux and SPL.

**Focus areas:** Security monitoring, authentication investigation, endpoint analysis, network investigation, DNS analysis and incident correlation.
