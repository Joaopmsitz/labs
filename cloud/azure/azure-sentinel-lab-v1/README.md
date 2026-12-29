# Microsoft Sentinel SOC Lab — V1

Hands-on Azure security lab developed for SC-200 preparation and SOC operations practice.

The project documents practical exercises involving Microsoft Sentinel, Defender XDR, log ingestion, KQL, threat detection, incident investigation, threat hunting, and security automation.

## Project Status

**Status:** Completed, decommissioned, and archived

This lab was developed using an **Azure student subscription (Azure for Students)**. The lab environment has since been fully decommissioned, and the student subscription used for the project has been cancelled/retired. No lab resources remain deployed. This repository preserves the technical documentation and evidence from the completed project.

### Lab Closure Evidence

The Azure subscription overview was captured during the final teardown of the **Microsoft Sentinel SOC Lab — V1** environment. The lab ran under an Azure student subscription, which was subsequently retired. At the time of the screenshot, the portal showed:

| Metric | Snapshot |
|---|---:|
| Current subscription cost | R$311.94 |
| Cost forecast | R$316.41 |
| Cost breakdown entries displayed | R$237.43 · R$29.05 · R$25.04 · R$20.41 |
| Portal status at screenshot capture | `Cancellation in progress` |
| Final subscription status | Cancelled / retired |
| Resources listed in the subscription overview | None |

The screenshot documents the project teardown at subscription level. The displayed costs are not isolated to an individual lab or to Microsoft Defender, and the forecast is not a final invoice. The resource names in the cost breakdown were not legible in the original capture.

<img width="1126" height="768" alt="Azure subscription overview captured during retirement of the Microsoft Sentinel SOC Lab V1 environment, showing subscription cost and cancellation status" src="https://raw.githubusercontent.com/Joaopmsitz/cloud-labs/main/azure/azure-sentinel-lab-v1/assets/azure-subscription-closure-redacted.png" />

## Labs

1. **[Lab 01 — Sentinel Deployment](./lab-01-sentinel-deployment/):** Microsoft Sentinel and Log Analytics setup.
2. **[Lab 02 — Data Ingestion and KQL](./lab-02-data-ingestion-and-kql-validation/):** Log ingestion and query validation.
3. **[Lab 03 — Endpoint Monitoring](./lab-03-endpoint-monitoring/):** Azure Monitor Agent (AMA), Data Collection Rules (DCR), and endpoint telemetry.
4. **[Lab 04 — Defender XDR](./lab-04-microsoft-defender-xdr/):** Security monitoring and Advanced Hunting.
5. **[Lab 05 — SOAR Foundations](./lab-05-sentinel-soar-foundations/):** Automation rules and Logic Apps.
6. **[Lab 06 — Azure Firewall Integration](./lab-06-azure-firewall-sentinel-integration/):** Diagnostic settings and network traffic analysis.

## Technologies

- Microsoft Sentinel
- Microsoft Defender XDR and Defender for Endpoint
- Azure Monitor, AMA, and DCR
- Log Analytics Workspace
- Windows Virtual Machines
- Azure Firewall
- Kusto Query Language (KQL)
- Logic Apps

## Key Learning Outcomes

- Security monitoring and log ingestion
- KQL queries and threat hunting
- Detection and incident investigation
- Alert analysis and false-positive evaluation
- Security automation and SOAR fundamentals
- Azure resource and cost management

## Next Steps

Lessons learned from V1 will inform future lab development, with particular attention to cost management, log ingestion, detection engineering, and security monitoring.

---

[Back to Microsoft Security](../README.md) · [Back to Cybersecurity Portfolio](../../README.md)
