# Lab 04 — Microsoft Defender XDR

## 🎯 Objective

Deploy and validate Microsoft Defender XDR capabilities for endpoint security monitoring and incident investigation.

The lab focuses on onboarding a Windows Server endpoint into Microsoft Defender for Endpoint, validating endpoint telemetry, investigating process execution activity, creating and tuning a detection rule in Microsoft Sentinel, and analyzing the resulting incidents through the Microsoft Defender XDR portal.

---

## 🧪 Lab Environment

* Microsoft Defender XDR
* Microsoft Defender for Endpoint
* Microsoft Defender for Cloud
* Microsoft Sentinel
* Azure Virtual Machine
* Windows Server 2022
* Log Analytics
* KQL
* SecurityEvent
* DeviceProcessEvents
* Microsoft Defender Portal

---

## 🏗️ Architecture

```text
Endpoint process telemetry
Windows Server 2022
        ↓
Microsoft Defender for Endpoint sensor
        ↓
Microsoft Defender XDR Advanced Hunting
        ↓
DeviceProcessEvents

Separate Windows Security Event pipeline
Windows Server Security log (Event ID 4688)
        ↓
Azure Monitor Agent (AMA)
        ↓
Data Collection Rule (DCR)
        ↓
Log Analytics / Microsoft Sentinel
        ↓
SecurityEvent
        ↓
Scheduled Analytics Rule
        ↓
Sentinel Alert / Incident
```

Microsoft Defender for Endpoint populates endpoint telemetry such as `DeviceProcessEvents` in Defender XDR Advanced Hunting. Windows Security Event ID 4688 is a separate collection path: it reaches the `SecurityEvent` table through AMA and a DCR configured for Windows Security Events.

Microsoft Sentinel can also integrate with Microsoft Defender XDR through the Defender XDR data connector. That integration synchronizes Defender XDR incidents and alerts; raw Advanced Hunting events require the event-collection option to be enabled. Onboarding a device into Defender for Endpoint does **not**, by itself, prove that `DeviceProcessEvents` is being ingested into the Sentinel workspace.

---

## ⚙️ Defender for Cloud Configuration

The Defender for Cloud area was reviewed during the lab, including the Defender for Servers plan and subscription-level recommendations. The available evidence in this report does not record the exact Defender for Servers plan (Plan 1 or Plan 2) or the enabled state of every individual feature; therefore, the list below should be read as **capabilities reviewed**, not as proof that every capability was activated for this VM.

* Defender for Servers and its endpoint-protection integration
* Defender CSPM posture-management capabilities
* Vulnerability assessment
* Guest Configuration / machine configuration recommendations
* Agentless scanning
* File Integrity Monitoring (FIM)
* Defender for Key Vault

**Scope matters:** Defender for Key Vault is a separate plan for Key Vault resources; it does not protect the Windows VM. Defender for Servers Plan 2 adds agentless-scanning capabilities, and FIM must be enabled/configured rather than assumed to be active by default. Record the plan and feature switches when reproducing this lab.

---

## 🔐 Network Security Hardening

A Defender for Cloud recommendation identified exposed remote management ports on the virtual machine.

The VM's Network Security Group (NSG) was reviewed.

The original RDP rule allowed inbound TCP/3389 traffic from any source. The rule was modified to restrict access to the administrator's public IP address.

### Before

| Setting  | Value |
| -------- | ----- |
| Priority | 300   |
| Name     | RDP   |
| Port     | 3389  |
| Protocol | TCP   |
| Source   | Any   |
| Action   | Allow |

### After

| Setting  | Value                   |
| -------- | ----------------------- |
| Priority | 300                     |
| Name     | RDP                     |
| Port     | 3389                    |
| Protocol | TCP                     |
| Source   | Administrator Public IP |
| Action   | Allow                   |

This reduced the VM's RDP exposure compared with an unrestricted `Any` source rule, while preserving access from the administrator's current public IP. It is an IP allowlist, not a complete replacement for stronger administrative-access controls. For production, prefer private access through Azure Bastion or a VPN, or use Just-in-Time (JIT) VM access where appropriate; if a public-IP allowlist is retained, keep it narrow and review it when the administrator's address changes.

---

## 🖥️ Microsoft Defender for Endpoint Onboarding

The Windows Server 2022 virtual machine was onboarded into Microsoft Defender for Endpoint.

The Defender deployment package was generated from the Microsoft Defender portal and transferred to the virtual machine.

After executing the onboarding process, the endpoint appeared in Microsoft Defender XDR Device Inventory.

The device status changed from:

```text
Can be onboarded
```

to:

```text
Onboarded
Active
```

The endpoint was successfully recognized as an onboarded server by Microsoft Defender XDR.

---

## 🔎 Endpoint Validation

The Defender XDR Device Inventory was used to validate the endpoint.

### Observed Device Information

| Property   | Value               |
| ---------- | ------------------- |
| Device     | vm-soc-lab          |
| OS         | Windows Server 2022 |
| IP         | 10.0.0.4            |
| Platform   | Azure               |
| Status     | Active              |
| Onboarding | Onboarded           |

The endpoint subsequently became available for investigation through Microsoft Defender XDR.

---

## 🕵️ Advanced Hunting

Microsoft Defender XDR Advanced Hunting was used to inspect endpoint process creation telemetry through the `DeviceProcessEvents` table.

Example telemetry fields include:

* `DeviceName`
* `AccountName`
* `FileName`
* `ProcessCommandLine`
* `InitiatingProcessFileName`

This endpoint telemetry was reviewed alongside Windows Event ID 4688 data ingested into Microsoft Sentinel through the `SecurityEvent` table.

### Example Advanced Hunting Query

```kusto
DeviceProcessEvents
| where isnotempty(ProcessCommandLine)
| project
    Timestamp,
    DeviceName,
    AccountName,
    FileName,
    ProcessCommandLine,
    InitiatingProcessFileName
| order by Timestamp desc
```

This demonstrated the difference between endpoint telemetry available through Microsoft Defender XDR Advanced Hunting and Windows security events ingested into Microsoft Sentinel. `DeviceProcessEvents` is not the same table as `SecurityEvent`; raw Defender XDR events only appear in a Sentinel workspace when the Microsoft Defender XDR connector's event collection is enabled (or when using the unified Sentinel experience in the Defender portal).

---

## 🚨 Initial Detection Rule

The original Lab 03 analytics rule generated alerts for collected Windows Event ID 4688 process creation events.

```kusto
SecurityEvent
| where EventID == 4688
| project
    TimeGenerated,
    Computer,
    Account,
    NewProcessName,
    ParentProcessName,
    CommandLine
| order by TimeGenerated desc
```

Event ID 4688 represents Windows process-creation events when **Audit Process Creation** is enabled and the events are successfully collected by Microsoft Sentinel. The `CommandLine` field is populated only when the additional policy **Include command line in process creation events** is enabled and applied on the endpoint; otherwise, that field can be empty. The DCR collects the event but does not enable this Windows audit policy.

Although useful for telemetry validation, this approach generated significant alert noise because normal administrative activity such as:

* `cmd.exe`
* `powershell.exe`
* Windows services
* System processes

also generated events.

The rule therefore required tuning.

---

## 🛠️ Detection Rule Tuning

The original rule was modified to focus on potentially suspicious command-line activity rather than generating alerts for every collected process creation event.

### Rule

**Name:** Suspicious Process Execution - Windows

| Setting           | Value            |
| ------------------ | ---------------- |
| Severity           | Medium            |
| Frequency          | Every 5 minutes   |
| Lookup Period       | Last 10 minutes  |
| Incident Creation  | Enabled           |
| Alert Grouping     | Enabled           |

> **Note:** The 10-minute lookback with a 5-minute query interval creates overlapping query windows. This can help account for delayed telemetry, but the same event can be evaluated more than once and may contribute to duplicate results/alerts. Use appropriate alert grouping, suppression, or query-level deduplication for a production detection.

### Detection Logic

```kusto
SecurityEvent
| where EventID == 4688
| where isnotempty(CommandLine)
| where CommandLine has_any (
    "-enc",
    "-encodedcommand",
    "DownloadString",
    "Invoke-WebRequest",
    "FromBase64String",
    "IEX",
    "mshta",
    "rundll32",
    "regsvr32",
    "certutil"
)
| project
    TimeGenerated,
    Computer,
    Account,
    NewProcessName,
    ParentProcessName,
    CommandLine
| order by TimeGenerated desc
```

The rule was designed to reduce false positives while preserving visibility into potentially suspicious command-line execution patterns.

---

## 🧪 Detection Testing

A controlled test was performed against the Windows Server endpoint.

The test was designed to validate the command-line matching logic rather than simulate a real attack technique.

The following PowerShell command intentionally contained the `IEX` keyword monitored by the analytics rule:

```powershell
Write-Host "IEX test for Sentinel Lab 04"
```

The resulting process creation event was observed in Microsoft Sentinel.

### Observed Event

**Process**

```text
C:\Windows\System32\WindowsPowerShell\v1.0\powershell.exe
```

**Parent Process**

```text
C:\Windows\System32\WindowsPowerShell\v1.0\powershell.exe
```

**Command Line**

```text
"C:\Windows\System32\WindowsPowerShell\v1.0\powershell.exe" -Command "Write-Host 'IEX test for Sentinel Lab 04'"
```

This confirmed that command-line telemetry was available for detection and investigation.

> **Note:** The test did not execute `Invoke-Expression`. The `IEX` string was intentionally included only to validate the detection rule's command-line matching logic.

---

## 🚨 Incident Investigation

The detection generated a Microsoft Sentinel incident.

| Property      | Value                                  |
| ------------- | --------------------------------------- |
| Incident Name | Suspicious Process Execution - Windows |
| Incident reference | Lab-generated; numeric ID not retained in this write-up |
| Severity           | Medium |
| Status at triage   | Active |
| Device        | vm-soc-lab                             |
| User          | vm-soc-lab\analyst01                   |

The incident was investigated by reviewing the affected device, process execution details, command-line activity, parent process, user context, and surrounding telemetry.

The activity was identified as an intentional test generated during the lab rather than a real malicious execution. The incident was **Active at the time of triage** and was later resolved.

The incident was classified as **Benign Positive** in the Sentinel workflow. This is distinct from claiming that the simulated command was a real compromise.

---

## 🔬 Benign Positive Analysis

During testing, another incident was generated by:

**Process**

```text
C:\Windows\System32\rundll32.exe
```

**Parent Process**

```text
C:\Windows\System32\svchost.exe
```

**Command Line**

```text
"C:\Windows\system32\rundll32.exe" /d acproxy.dll,PerformAutochkOperations
```

The event demonstrated an important SOC investigation principle:

> A process name alone is not sufficient to determine whether activity is malicious.

The parent process and command line are useful context, but they do not establish legitimacy by themselves. A production investigation should also validate the executable path and signature, the DLL being loaded, the user and logon context, and whether the behavior matches an expected Windows task or service.

Although `rundll32.exe` is frequently associated with Living-off-the-Land techniques, it is also a legitimate Windows component commonly invoked by operating system services and signed Microsoft binaries.

The complete process context, parent process, command line, user, and surrounding activity must therefore be evaluated before classifying the event as malicious.

The incident was treated as a **Benign Positive** during the lab. The write-up does not retain independent signature or DLL-verification output, so this classification should be understood as the analyst's lab assessment, not a conclusion reproducible from the listed command line alone.

---

## 🧠 Investigation Workflow

```text
Endpoint Telemetry
        ↓
Process Creation Event
        ↓
KQL Detection
        ↓
Alert
        ↓
Incident
        ↓
Entity & Evidence Analysis
        ↓
Command-Line Investigation
        ↓
Benign Positive Assessment
        ↓
Incident Resolution
```

---

## 🛡️ Security Operations Concepts Demonstrated

* Microsoft Defender XDR
* Microsoft Defender for Endpoint
* Microsoft Defender for Cloud
* Endpoint Onboarding
* Device Inventory
* Endpoint Telemetry
* Advanced Hunting
* `DeviceProcessEvents`
* Microsoft Sentinel Integration
* `SecurityEvent`
* KQL
* Windows Event ID 4688
* Command-Line Investigation
* Detection Engineering
* Analytics Rule Tuning
* Alert Noise Reduction
* Benign Positive Assessment
* Incident Investigation
* Incident Classification
* Incident Resolution
* Network Security Group Hardening
* SOC Investigation Workflow

---

## 📚 SC-200 Alignment

This lab supports SC-200 preparation in areas including:

* Investigate incidents in Microsoft Defender XDR
* Investigate Microsoft Defender for Endpoint alerts
* Investigate devices and users
* Use Advanced Hunting
* Analyze endpoint telemetry
* Create and tune Microsoft Sentinel analytics rules
* Use KQL for security investigations
* Investigate process execution
* Analyze command-line activity
* Reduce false positives
* Investigate and respond to security incidents
* Apply security recommendations
* Perform incident response

---

## Evidence and Reproduction Notes

- `DeviceProcessEvents` is Defender XDR Advanced Hunting telemetry. To query the same raw events in Sentinel, enable the Microsoft Defender XDR connector's advanced-hunting event collection (or use the unified Sentinel experience in the Defender portal).
- `SecurityEvent` Event ID 4688 is a separate Windows Security Events via AMA pipeline. Confirm the endpoint audit policy and DCR independently.
- This lab's Sentinel analytics rule created the process-execution incident from `SecurityEvent`; this report does not establish that the Defender XDR connector was configured to stream raw endpoint events into the workspace.

## 📸 Evidence

### 1. Defender XDR — Endpoint Onboarded

Screenshot showing `vm-soc-lab` successfully onboarded and active in Microsoft Defender XDR Device Inventory.

<img width="1439" height="814" alt="Microsoft Defender XDR endpoint onboarded" src="https://github.com/user-attachments/assets/112533b6-b923-48a2-b61e-b203a734e83b" />

### 2. Command-Line Evidence & Resolved Incident

Screenshot showing process execution evidence, command-line telemetry, and the incident resolved after investigation.

<img width="1439" height="814" alt="Command-line evidence and resolved incident" src="https://github.com/user-attachments/assets/d206a69e-086e-48de-9f70-b80569db2290" />


---

## ✅ Status

**Completed**

The lab demonstrated endpoint onboarding into Microsoft Defender for Endpoint, device visibility in Microsoft Defender XDR, Advanced Hunting with `DeviceProcessEvents`, a separate Windows Security Event 4688 collection path into Sentinel, KQL-based detection, analytics-rule tuning, command-line investigation, incident generation, and the classification and resolution of lab-generated activity.
