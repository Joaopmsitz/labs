# Deceptive Phishing Email

## 1. Alert Summary

| Field | Value |
|---|---|
| Event ID | 257 |
| Detection Rule | SOC282 - Phishing Alert - Deceptive Mail Detected |
| Event Time | 2024-05-13 09:22 |
| Severity | Medium |
| Category | Phishing |
| Recipient | Felix |
| Sender | free@coffeeshoop.com |
| SMTP IP | 103.80.134.63 |
| Subject | Free Coffee Voucher |
| Device Action | Allowed |
| Investigation Verdict | True Positive |

## 2. Investigation Overview

A phishing email using a free coffee voucher lure was delivered to the internal user Felix.

The investigation identified a malicious ZIP attachment, execution of `Coffee.exe`, and outbound communication with infrastructure associated with AsyncRAT.

The available public investigation records identify the affected endpoint as Felix (`172.16.20.151`).

## 3. Evidence Analysis

### Email Analysis

| Field | Value |
|---|---|
| Sender | free@coffeeshoop.com |
| Recipient | Felix@letsdefend.io |
| SMTP IP | 103.80.134.63 |
| Subject | Free Coffee Voucher |
| Event Time | 2024-05-13 09:22 |

The sender address is recorded as `free@coffeeshoop.com` in the challenge alert and is retained as the authoritative value in this report.

### Payload Analysis

The email contained a ZIP archive:

`free-coffee.zip`

The archive delivered the executable:

`Coffee.exe`

Sandbox analysis identified the executable as **AsyncRAT**, a Remote Access Trojan.

### Network Activity

The investigation identified outbound communication to:

| Field | Value |
|---|---|
| C2 IP | 37.120.233.226 |
| C2 Port | 3451/TCP |

An independent investigation recorded two outbound attempts to the C2 endpoint: one denied and one permitted by the firewall.

The investigation timeline records the following activity:

| Time | Activity |
|---|---|
| 09:20 | Phishing email delivered |
| 09:22 | SOC282 alert generated |
| 12:59 | User accessed the download link |
| 13:00 | `Coffee.exe` executed and C2 communication attempted |

### External References

- [Independent EventID 257 investigation](https://github.com/Avdhut-Gogawale/SOC-Analyst-Writeups/blob/main/Phishing/SOC282-Phishing-AsyncRAT.md)
- [Additional EventID 257 writeup](https://www.policytopackets.com/writeups/letsdefend/soc/282_257/)

These sources provide additional context for the payload, endpoint, and C2 connection.

## 4. MITRE ATT&CK Mapping

| Technique | Name | Supporting Evidence |
|---|---|---|
| [T1566](https://attack.mitre.org/techniques/T1566/) | Phishing | The email used a deceptive coffee-voucher lure. The retained notes refer both to a ZIP attachment and to a download-link interaction, so the exact delivery sub-technique (T1566.001 vs. T1566.002) is not asserted without the original email artifact. |
| [T1204](https://attack.mitre.org/techniques/T1204/) | User Execution | The investigation timeline records user interaction followed by execution of `Coffee.exe`. The exact interaction path (opening an attachment versus downloading from a link) is not resolved in the retained evidence. |

## 5. Response Actions

### Investigation Performed

- Reviewed the phishing email and sender infrastructure.
- Investigated the malicious ZIP attachment.
- Reviewed `Coffee.exe` sandbox classification.
- Correlated user activity with the download and execution timeline.
- Reviewed outbound firewall communication.
- Identified the C2 endpoint and malware family.
- Classified the alert as True Positive.

### Recommended Containment

- Isolate the affected endpoint if not already contained.
- Remove the malicious email and attachment.
- Block validated C2 indicators.
- Investigate persistence and credential theft.
- Hunt for related AsyncRAT indicators across the environment.

The supplied report does not independently confirm that all containment recommendations were completed.

## 6. Conclusion

The investigation confirmed a **True Positive** phishing incident involving the delivery and execution of `Coffee.exe`, identified as AsyncRAT. The event notes record outbound communication attempts to `37.120.233.226:3451`, including one permitted connection and one denied attempt.

The retained records describe both a ZIP attachment and a download-link interaction. Because the original email artifact is not available here to resolve that discrepancy, the report uses the parent Phishing technique rather than asserting a specific spearphishing delivery sub-technique. The TCP destination and port are recorded as network indicators; the application-layer protocol was not sufficiently documented to map the traffic to T1071.001.

**Final Verdict: True Positive**

**Classification: Phishing / AsyncRAT Delivery**

**Delivery Vector:** Phishing confirmed; exact attachment-versus-link path not resolved in retained evidence.

**Execution:** `Coffee.exe` execution recorded in the investigation timeline.

**C2 Protocol:** Outbound TCP connection to `37.120.233.226:3451` recorded; application-layer protocol not established.
