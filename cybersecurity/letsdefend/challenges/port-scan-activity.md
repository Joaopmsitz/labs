# Port Scan Activity

## 1. Challenge Summary

| Field | Value |
|---|---|
| Platform | LetsDefend |
| Challenge | Port Scan Activity |
| Challenge Type | Network Traffic Analysis / Port Scan Investigation |
| Artifact | \`/root/Desktop/ChallengeFile/port_scan.pcap\` |
| Primary Tool | Wireshark |
| Completion | Completed — 100% (4/4 questions) |
| Main Finding | TCP scanning activity originating from \`10.42.42.253\` |

### Completion Evidence

![LetsDefend Port Scan Activity completion screenshot](https://raw.githubusercontent.com/Joaopmsitz/cybersecurity-labs/main/letsdefend/challenges/evidence/port-scan-activity-completion.png)

## 2. Lab Objective and Scope

The objective was to analyze the supplied packet capture and identify the source of network scanning activity, a host discovered during the scan, an Apple system by its MAC address, and a Windows system by its IP address.

The investigation focused on TCP flags, source and destination addresses, responses to probes, Ethernet address information, and Windows-related network protocols.

The packet capture was opened in Wireshark and the four challenge questions were completed successfully.

## 3. Investigation Workflow and Findings

### 3.1 Identify the Scanning Host

The first step was to identify repeated connection probes and determine which source address generated them.

A useful Wireshark display filter for initial TCP SYN packets is:

\`\`\`wireshark
tcp.flags.syn == 1 && tcp.flags.ack == 0
\`\`\`

To focus on the source identified by the challenge:

\`\`\`wireshark
ip.src == 10.42.42.253 && tcp.flags.syn == 1 && tcp.flags.ack == 0
\`\`\`

Repeated probes from one source toward multiple destinations or ports are consistent with network scanning.

**Identified scanning host:** \`10.42.42.253\`.

### 3.2 Identify a Host Discovered by the Scan

The next step was to inspect responses to probes and identify a destination host that replied to the scanning activity.

A filter for SYN/ACK responses directed to the scanning host is:

\`\`\`wireshark
ip.dst == 10.42.42.253 && tcp.flags.syn == 1 && tcp.flags.ack == 1
\`\`\`

A SYN/ACK response generally indicates that the destination host has a listening service on the probed port. A TCP reset can also show that a destination host is reachable, even when a specific port is closed.

For example:

\`\`\`wireshark
ip.src == 10.42.42.50 && tcp.flags.reset == 1
\`\`\`

**Identified host found by the scan:** \`10.42.42.50\`.

The presence of a SYN/ACK and the presence of a reset have different meanings for the state of a port. They should not be interpreted as equivalent responses.

### 3.3 Identify the Apple System

The Apple endpoint was identified by correlating Ethernet MAC address information with the corresponding IP address.

A practical Wireshark workflow is:

1. Open **Statistics → Conversations**.
2. Select the **Ethernet** tab.
3. Enable MAC name resolution when the vendor database is available.
4. Identify the address associated with Apple.
5. Inspect the Ethernet II and IP headers to correlate the MAC address with its IP address.

A display filter for the reported MAC address is:

\`\`\`wireshark
eth.addr == 00:16:cb:92:6e:dc
\`\`\`

The Apple system identified by the challenge was:

| Field | Value |
|---|---|
| IP address | \`10.42.42.25\` |
| MAC address | \`00:16:cb:92:6e:dc\` |

MAC vendor resolution identifies the registered manufacturer associated with the address prefix (OUI). It is a useful device-identification clue, but it is not definitive proof of the operating system.

### 3.4 Identify the Windows System

The Windows endpoint was identified using network endpoint and protocol information.

Useful Wireshark views and filters include:

- **Statistics → Endpoints → IPv4** to review the IP endpoints in the capture.
- NetBIOS Name Service (NBNS), NetBIOS Session Service (NBSS), and SMB traffic to identify Windows-related network activity.
- The following display filter to narrow the packet list:

\`\`\`wireshark
nbns || nbss || smb
\`\`\`

The challenge identified \`10.42.42.50\` as the Windows system. NetBIOS/SMB activity provided supporting endpoint context.

TTL values can be used as an additional fingerprinting clue. An initial TTL of 128 is commonly associated with Windows, but TTL is not a definitive operating-system identifier because it can be changed by the network stack and reduced by routers.

## 4. Challenge Findings and Answers

| Challenge question | Identified answer | Supporting analysis |
|---|---|---|
| What is the IP address scanning the environment? | \`10.42.42.253\` | Repeated TCP probes from the source |
| What is the IP address found as a result of the scan? | \`10.42.42.50\` | Host responses to scan-related traffic |
| What is the MAC address of the Apple system? | \`00:16:cb:92:6e:dc\` | Ethernet address / vendor resolution |
| What is the IP address of the detected Windows system? | \`10.42.42.50\` | Endpoint and NetBIOS/SMB context |

## 5. Indicators and Artifacts

| Role | IP address | MAC address | Finding |
|---|---|---|---|
| Scanning host | \`10.42.42.253\` | Not retained | Source of repeated TCP probes |
| Host discovered by the scan | \`10.42.42.50\` | Not retained | Responding host identified by the challenge |
| Apple system | \`10.42.42.25\` | \`00:16:cb:92:6e:dc\` | Endpoint identified through MAC vendor information |
| Windows system | \`10.42.42.50\` | Not retained | Endpoint identified using network and protocol context |

The addresses belong to the training scenario. They should not be treated as current real-world indicators.

## 6. MITRE ATT&CK Mapping

| Technique | Name | Lab evidence and interpretation |
|---|---|---|
| [T1046](https://attack.mitre.org/techniques/T1046/) | Network Service Discovery | TCP probing used to identify reachable hosts and discover network services |

The challenge demonstrated network reconnaissance and service discovery. The available challenge findings do not establish exploitation, malware execution, or lateral movement.

## 7. Investigation Actions Completed

- Opened the supplied \`port_scan.pcap\` artifact in Wireshark.
- Reviewed TCP probe traffic and identified the repeated scanning source.
- Used TCP flag filters to inspect SYN probes and responses.
- Identified the host discovered during the scan.
- Reviewed Ethernet conversations and MAC vendor resolution to identify the Apple endpoint.
- Reviewed IPv4 endpoints and NBNS/NBSS/SMB traffic to identify the Windows endpoint.
- Recorded the four challenge answers.
- Completed all four challenge questions.

No active scanning was performed against external systems. The analysis was limited to the supplied packet capture.

## 8. Investigation Boundaries and Analyst Notes

- The original PCAP, packet screenshots, packet numbers, and local analysis outputs were not retained with the repository report.
- The report records the challenge findings and the Wireshark analysis workflow, but the packet capture cannot be independently reprocessed from this repository copy.
- The findings are described as TCP scanning/probing. A more specific scan subtype is not asserted because the retained information does not conclusively establish that every probe used the same TCP flag pattern.
- MAC vendor resolution identifies a manufacturer associated with the OUI; it is not definitive proof of device operating system.
- TTL values are supporting clues, not conclusive OS fingerprints.
- No successful exploitation, malware execution, endpoint compromise, or lateral movement was established by this challenge.
- The challenge did not include containment, eradication, or recovery actions.

## 9. Conclusion

The challenge was completed by analyzing the supplied packet capture in Wireshark and identifying the source and relevant endpoints involved in the network scanning activity.

The investigation identified \`10.42.42.253\` as the scanning host, \`10.42.42.50\` as the host discovered by the scan and the Windows endpoint, and \`10.42.42.25\` as the Apple system associated with MAC address \`00:16:cb:92:6e:dc\`.

The exercise covered TCP flag interpretation, host discovery, Ethernet address inspection, MAC vendor resolution, and the use of NetBIOS/SMB traffic as endpoint context. The available challenge findings support network scanning and service discovery, but do not establish endpoint compromise.

**Challenge Result: Completed — 100% (4/4 questions).**

**Final Assessment: TCP network scanning activity was identified, and the scanning host, discovered host, Apple endpoint, and Windows endpoint were determined. No exploitation or endpoint compromise was established.**

---

[Back to LetsDefend Challenges](./README.md) · [Back to LetsDefend Investigations](../README.md)
