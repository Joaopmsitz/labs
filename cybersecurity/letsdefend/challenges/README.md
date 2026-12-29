# LetsDefend Challenges

Completed hands-on challenges from the LetsDefend training environment.

Unlike SOC alert investigations, these exercises are documented by challenge name and artifact rather than Event ID.

## Completed Challenges

| Challenge | Category | Artifact | Report |
|---|---|---|---|
| Investigate Web Attack | Web Attack / Log Analysis | `access.log` | [Investigation Report](./investigate-web-attack.md) |
| Phishing Email | Email Analysis / Phishing | `paypal.eml` | [Investigation Report](./phishing-email.md) |
| MSHTML — 2021's 0-Day MSHTML | Malicious Office Document Analysis | Four Office documents | [Investigation Report](./mshtml.md) |
| Port Scan Activity | Network Traffic Analysis / Port Scanning | `port_scan.pcap` | [Investigation Report](./port-scan-activity.md) |
| Log Analysis With Sysmon | Windows Endpoint / Sysmon Log Analysis | `Sysmon.evtx` | [Investigation Report](./log-analysis-with-sysmon.md) |

## Documentation Principles

- Record the challenge objective and artifact analyzed.
- Explain the investigation sequence and supporting evidence.
- Distinguish observed activity from confirmed exploitation or command execution.
- Include relevant MITRE ATT&CK mappings with evidence-based rationale.
- Keep findings traceable to challenge artifacts and observed outputs; distinguish telemetry from interpretation.
- Do not publish credentials or sensitive information from challenge artifacts.

---

[Back to LetsDefend](../README.md) · [Back to Cybersecurity Labs](../../README.md)
