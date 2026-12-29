# Lab 06 — Azure Firewall Deployment & Microsoft Sentinel Integration

## 🎯 Objective

Deploy and integrate **Azure Firewall Standard** into an existing Microsoft Sentinel lab environment.

The lab focuses on:

* Azure Firewall deployment
* Firewall Policy configuration
* User Defined Routes (UDR)
* Network traffic redirection
* Diagnostic Settings
* Log Analytics integration
* Firewall telemetry preparation for Microsoft Sentinel
* Troubleshooting asymmetric routing

The goal was not only to deploy the firewall, but also to validate the resulting network behavior and troubleshoot a real connectivity issue introduced by the routing configuration.

---

## 🧪 Lab Environment

| Component               | Configuration            |
| ----------------------- | ------------------------ |
| Microsoft Sentinel      | Existing SOC environment |
| Azure Firewall          | Standard                 |
| Firewall Policy         | `fw-soc-lab-policy`      |
| Virtual Network         | `vm-soc-lab-vnet`        |
| VNet Address Space      | `10.0.0.0/16`            |
| Firewall Subnet         | `AzureFirewallSubnet`    |
| Firewall Subnet CIDR    | `10.0.1.0/26`            |
| Firewall                | `azure-firewall`         |
| Region                  | East US                  |
| Public IP               | `fw-soc-lab-pip-v2`      |
| Route Table             | `rt-soc-lab`             |
| Log Analytics Workspace | `law-soc-lab`            |
| Diagnostic Setting      | `diag-fw-soc-lab`        |
| Workload                | Windows Server 2022      |

---

## 🔗 Integration With Previous Labs

This lab extends the existing Microsoft Sentinel environment by introducing **network security controls and firewall telemetry**.

```text
Windows Server
      │
      ▼
Azure Firewall
      │
      ▼
Log Analytics Workspace
      │
      ▼
Microsoft Sentinel
```

The architecture provides a foundation for collecting and analyzing network security telemetry alongside the security data sources configured in previous labs.

---

# 🏗️ Architecture

```text
Outbound workload traffic (intended forced path)
vm-soc-lab (workload subnet)
        │
        ▼
UDR: 0.0.0.0/0 → Virtual Appliance 10.0.1.4
        │
        ▼
Azure Firewall Standard
        │
        ▼
Internet (only when an applicable Firewall Policy rule allows it)

RDP path observed before the UDR was removed
Internet
   │
   ▼
VM public IP / Azure platform mapping
   │
   ▼
vm-soc-lab
   │
   ▼
Return traffic follows the workload subnet's UDR
   │
   ▼
Azure Firewall (which did not receive the original inbound RDP flow)
```

---

# 🛠️ Deployment

## 1. Virtual Network

The existing Sentinel lab virtual network was used as the foundation for the deployment.

**Virtual Network**

```text
vm-soc-lab-vnet
```

**Address Space**

```text
10.0.0.0/16
```

The existing workload subnet was preserved for the Windows Server VM.

---

## 2. Azure Firewall Subnet

Azure Firewall requires a dedicated subnet named:

```text
AzureFirewallSubnet
```

The following subnet was created:

```text
AzureFirewallSubnet
10.0.1.0/26
```

This isolates the firewall infrastructure from the workload subnet.

---

## 3. Azure Firewall

The firewall was deployed with the following configuration:

```text
Name:
azure-firewall

SKU:
Standard

Region:
East US

Firewall Policy:
fw-soc-lab-policy

Public IP:
fw-soc-lab-pip-v2
```

The firewall provides a centralized network security control point for the environment. A route table only selects the next hop; it does not create an allow rule. Traffic redirected to Azure Firewall still requires a matching Firewall Policy network or application rule. The report does not document an allow rule set for the workload's outbound flows, so do not assume that the default route alone provides working Internet connectivity.

---

# 🔥 Firewall Policy

A dedicated Firewall Policy was created and associated with the Azure Firewall:

```text
fw-soc-lab-policy
```

The policy provides centralized management for future firewall configurations, including:

* Network Rules
* Application Rules
* NAT Rules
* Threat Intelligence configuration

At this stage, the main objective was establishing the firewall and telemetry foundation rather than implementing an extensive rule set.

---

# 🌐 User Defined Route (UDR)

A Route Table was created to force outbound traffic from the workload subnet through Azure Firewall.

**Route Table**

```text
rt-soc-lab
```

**Default Route**

```text
Address Prefix:
0.0.0.0/0

Next Hop Type:
Virtual Appliance

Next Hop IP:
10.0.1.4
```

The address:

```text
10.0.1.4
```

is the private IP address assigned to the Azure Firewall.

### Routing Flow

```text
VM
 │
 │ 0.0.0.0/0
 ▼
Route Table
 │
 ▼
Virtual Appliance
 │
 ▼
10.0.1.4
 │
 ▼
Azure Firewall
 │
 ▼
Internet
```

The route table was associated with the workload subnet:

```text
Default Subnet
      │
      ▼
rt-soc-lab
```

---

# 🧪 Routing Validation

After associating the UDR with the workload subnet, outbound traffic was configured to use Azure Firewall as the next hop.

This validated the configured next-hop design at the route-table level:

```text
vm-soc-lab
     │
     ▼
UDR (0.0.0.0/0)
     │
     ▼
Azure Firewall private IP (10.0.1.4)
```

A configured route does not by itself prove that application traffic successfully traversed the firewall and reached the Internet. That requires an allowed Firewall Policy rule and traffic-level validation (for example, effective routes / Network Watcher next-hop checks plus firewall logs or a controlled connectivity test).

After the route association, the lab observed an unexpected RDP connectivity problem.

---

# ⚠️ Operational Challenge — Asymmetric Routing

After the UDR was associated with the workload subnet, **Remote Desktop connectivity to the VM was interrupted**.

This became an important troubleshooting scenario in the lab.

## Observed Traffic Flow

Inbound RDP traffic was still reaching the VM through its public IP:

```text
Internet
    │
    ▼
VM Public IP
    │
    ▼
vm-soc-lab
```

However, the VM's outbound traffic was now affected by the UDR:

```text
vm-soc-lab
    │
    ▼
UDR
    │
    ▼
Azure Firewall
    │
    ▼
Internet
```

This resulted in different paths being used for inbound and outbound traffic.

---

# 🧠 Root Cause Analysis

The observed connection failure is **consistent with an asymmetric return path**, but the write-up does not include a packet capture, effective-route output, Network Watcher next-hop result, or Firewall log showing the dropped RDP flow. Treat asymmetric routing as the root-cause hypothesis supported by the route design and the recovery test, not as packet-level proof.

The inbound RDP connection was entering directly through the VM's public IP, while the VM's response traffic was being redirected through Azure Firewall.

```text
Inbound

Internet
   │
   ▼
VM Public IP
   │
   ▼
VM
```

```text
Outbound

VM
   │
   ▼
UDR
   │
   ▼
Azure Firewall
   │
   ▼
Internet
```

Instead of keeping the RDP flow on a symmetric path, the inbound connection reached the VM through its public IP while the VM's response was redirected by the workload-subnet UDR to Azure Firewall. Because the firewall did not receive the original inbound RDP flow, it could not necessarily match the response to an existing stateful session; its policy could also deny traffic that has no matching rule. The observed behavior is therefore consistent with asymmetric routing and/or firewall-policy enforcement.

This demonstrated an important networking security concept:

> Routing changes can affect existing management connectivity even when the firewall itself is operating correctly.

---

# 🔧 Resolution

To restore administrative access to the VM, the UDR association was temporarily removed from the workload subnet. This restored the previous direct route for the VM's response traffic; it did **not** demonstrate that inbound RDP was successfully inspected through Azure Firewall.

```text
Default Subnet
      │
      ▼
Remove UDR Association
      │
      ▼
RDP Connectivity Restored
```

The firewall deployment and integration components were preserved while administrative connectivity was restored.

This allowed the lab to continue without leaving the VM inaccessible.

---

# 📡 Diagnostic Settings

Azure Firewall diagnostic settings were configured to send firewall telemetry to the existing Log Analytics Workspace.

**Diagnostic Setting**

```text
diag-fw-soc-lab
```

**Destination**

```text
law-soc-lab
```

**Logs**

```text
allLogs
```

### Telemetry Flow

```text
Azure Firewall
      │
      ▼
Diagnostic Settings
      │
      ▼
Log Analytics
      │
      ▼
Microsoft Sentinel
```

This establishes the diagnostic-setting configuration intended for future firewall monitoring and detection engineering. The report does not include a KQL result or sample record from the workspace, so it documents configuration rather than independently proving end-to-end firewall-log ingestion. The destination table can also depend on the diagnostic setting's destination-table mode.

---

# 🛡️ Security Concepts Demonstrated

This lab provided hands-on experience with:

* Azure Firewall
* Azure Firewall Policy
* User Defined Routes (UDR)
* Virtual Appliances
* Network Segmentation
* Secure Traffic Routing
* Log Analytics
* Diagnostic Settings
* Firewall Telemetry
* Network Security Architecture
* Asymmetric Routing
* Connectivity Troubleshooting
* Security Monitoring Foundations

---

# 📚 SC-200 Alignment

This lab supports several Microsoft Security Operations Analyst concepts, particularly around security data ingestion, network security telemetry, and investigation.

### Relevant Topics

* Configure Azure Firewall
* Integrate Azure security data sources
* Configure Log Analytics ingestion
* Understand security telemetry pipelines
* Investigate network connectivity problems
* Analyze routing behavior
* Prepare firewall telemetry for Microsoft Sentinel
* Understand how network infrastructure contributes to security monitoring

The lab also reinforces the operational mindset required in a SOC environment: **deploy → validate → observe → troubleshoot → recover**.

---

# 📊 Lab Outcome

| Component | Result |
|---|---|
| Azure Firewall Standard deployment | Deployed |
| Firewall Policy | Created and associated |
| Public IP configuration | Configured |
| AzureFirewallSubnet | Created |
| Route Table and UDR | Configured |
| Firewall as the workload next hop | Configured in the UDR; end-to-end traffic traversal not proven |
| Log Analytics destination | Configured |
| Firewall log ingestion | Not independently validated with a retained sample query |
| RDP connectivity recovery | Restored after removing the UDR association |
| Asymmetric routing analysis | Hypothesis consistent with symptoms; not confirmed by packet capture or Firewall logs |

---

# ✅ Status

**Completed**

Azure Firewall Standard was successfully deployed and integrated into the existing Microsoft Sentinel lab environment.

The lab included Firewall Policy association, dedicated firewall subnet deployment, User Defined Routes, Diagnostic Settings, and configuration of a Log Analytics destination.

During validation, associating the UDR coincided with an **RDP connectivity failure**. The documented inbound and outbound paths are consistent with an asymmetric return path and possible stateful-firewall/policy behavior. Removing the UDR association restored administrative access. Because packet-level and firewall-log evidence was not retained in this report, the precise drop point was not independently confirmed.

The firewall remained deployed, but the workload subnet was no longer forced through it after the recovery step. Therefore, this lab demonstrates deployment and troubleshooting; it does not claim a final, continuously validated forced-tunneling design.

---

## 🔭 Next Steps

Potential extensions for this environment include:

* Create Azure Firewall Network Rules
* Create Application Rules
* Configure DNAT rules
* Enable Threat Intelligence
* Query Firewall logs with KQL
* Create Microsoft Sentinel analytics rules
* Build firewall-focused workbooks
* Create incident investigation scenarios
* Integrate firewall alerts into SOC workflows

---

## 🧩 Key Takeaway

This lab demonstrates the relationship between **network security infrastructure and security operations**.

Deploying a firewall is only one part of the process. Understanding how routing changes affect connectivity, validating traffic paths, analyzing failures, and establishing telemetry for Microsoft Sentinel are equally important skills in a Cloud Security / SOC environment.
