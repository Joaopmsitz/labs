# Investigate Web Attack

## 1. Challenge Summary

| Field | Value |
|---|---|
| Platform | LetsDefend |
| Challenge | Investigate Web Attack |
| Challenge Type | Web Server Log Investigation |
| Artifact | \`/root/Desktop/ChallengeFile/access.log\` |
| Primary Tool | Web server access-log analysis |
| Completion | Completed — 100% (7/7 questions) |
| Badge | Web Attack Investigated |
| Completed On | January 30, 2026, 03:56 PM |
| Main Finding | Multi-stage web attack activity involving reconnaissance, directory discovery, login brute force, and code-injection attempts |

### Completion Evidence

![LetsDefend Investigate Web Attack challenge completion screenshot](https://raw.githubusercontent.com/Joaopmsitz/cybersecurity-labs/main/letsdefend/challenges/evidence/investigate-web-attack-completion.png)

## 2. Lab Objective and Scope

The objective was to analyze a web server access log and reconstruct the sequence of suspicious requests. The investigation focused on identifying the reconnaissance tool, recognizing directory enumeration, assessing the login brute-force activity, and interpreting command-injection payloads submitted to the application.

The analysis covered the HTTP request paths, methods, User-Agent values, response status codes, response sizes, and URL-encoded parameters present in the supplied \`access.log\`.

The challenge included seven questions and was completed with all answers accepted by the platform.

## 3. Investigation Workflow and Findings

### 3.1 Identify Automated Web Reconnaissance

The HTTP User-Agent field identified **Nikto** as the web reconnaissance tool.

Nikto is a web server scanner used to probe websites for potentially dangerous files, outdated components, and common configuration weaknesses. The User-Agent string, combined with repeated requests over a short period, supported the identification of automated web-server scanning.

**Finding:** Nikto-based web reconnaissance.

### 3.2 Identify Directory Discovery

The log contained repeated requests for different directory and resource names. This pattern was consistent with automated directory enumeration using a wordlist.

The objective of this activity differs from credential brute force: directory discovery attempts to identify valid paths and resources, not valid passwords.

**Finding:** Directory brute-force / wordlist scanning.

### 3.3 Assess Login Brute-Force Activity

Repeated HTTP POST requests were submitted to the login functionality.

Many responses shared the same status code and response size, consistent with unsuccessful authentication attempts. A later response sequence around **log line 12,546** differed from the earlier pattern:

- An HTTP **302** redirect to the portal page.
- A subsequent HTTP **200** response.
- A response body of approximately **23,369 bytes**, compared with the repeated **4,086-byte** responses.

The change in redirect behavior and response size was treated by the challenge as evidence that the login brute-force activity eventually succeeded.

**Challenge finding:** Yes — the login attack was assessed as successful.

**Analyst interpretation:** The response pattern supports likely successful authentication. The access log alone does not expose the authenticated session or prove what resources were accessed afterward.

### 3.4 Identify Code-Injection Activity

A subsequent request contained the command:

\`\`\`text
whoami
\`\`\`

The \`whoami\` command is commonly used on Windows to identify the security identity under which a process is running.

In the context of a web request, this payload is consistent with an attempt to make the application execute an operating-system command.

**Finding:** Code-injection attempt using the \`whoami\` command.

The presence of the payload in an HTTP request does not independently prove that the web application executed it.

### 3.5 Decode the Local-Account Creation Payload

Another request contained a URL-encoded command with the following structure:

\`\`\`text
%27net%20user%20hacker%20[REDACTED]%20/add%27
\`\`\`

After URL decoding, the command structure becomes:

\`\`\`text
'net user hacker [REDACTED] /add'
\`\`\`

The Windows \`net user\` command with the \`/add\` parameter is used to create a local user account. The payload therefore indicates an attempt to create an account named \`hacker\`, potentially providing an additional way to access the system.

**Finding:** Attempted local account creation through a command-injection payload.

**Encoding identified:** URL encoding, not Base64.

The access log confirms that the payload was submitted in an HTTP request. It does not independently confirm command execution or successful account creation.

## 4. Challenge Findings and Answers

| Challenge finding / question | Identified answer | Supporting evidence |
|---|---|---|
| Web reconnaissance tool | **Nikto** | HTTP User-Agent field |
| Directory discovery method | **Directory brute force / wordlist scanning** | Repeated requests for different paths |
| Did the login brute-force activity succeed? | **Yes — according to the challenge result** | HTTP 302 redirect followed by HTTP 200 and a larger response body near line 12,546 |
| Subsequent web attack technique | **Code Injection** | Command payload submitted through an HTTP request |
| First identified operating-system command | **\`whoami\`** | Request payload |
| Purpose of the later \`net user\` command | **Attempted local account creation** | URL-decoded command with \`/add\` |
| Encoding used for the account-creation payload | **URL encoding** | Percent-encoded characters in the request |

## 5. Indicators and Artifacts

| Type | Value | Interpretation |
|---|---|---|
| Web reconnaissance tool | Nikto | Identified through the HTTP User-Agent |
| Authentication endpoint activity | Repeated HTTP POST requests | Consistent with login brute force |
| Notable response sequence | HTTP 302 → HTTP 200 | Assessed by the challenge as likely successful authentication |
| Notable log location | Approximately line 12,546 | Response pattern changed from earlier attempts |
| Command payload | \`whoami\` | Attempted command execution |
| Account name in payload | \`hacker\` | Target of the attempted local account creation |
| Account-creation command | \`net user hacker [REDACTED] /add\` | URL-decoded payload |
| Encoding | URL encoding | Used to represent command characters in the request |

Credentials are intentionally redacted. No password or secret from the challenge is reproduced in this report.

## 6. MITRE ATT&CK Mapping

| Technique | Name | Lab evidence and interpretation |
|---|---|---|
| [T1595.002](https://attack.mitre.org/techniques/T1595/002/) | Active Scanning: Vulnerability Scanning | Nikto-based web-server reconnaissance identified through the HTTP User-Agent and repeated scanning requests. |
| [T1595.003](https://attack.mitre.org/techniques/T1595/003/) | Active Scanning: Wordlist Scanning | Repeated requests used to discover directories and resources. |
| [T1110](https://attack.mitre.org/techniques/T1110/) | Brute Force | Repeated login POST requests are consistent with password-guessing activity. The challenge assessed the response pattern as a successful login, while the full authenticated session was not independently reconstructed. |

The `whoami` and `net user ... /add` strings were observed as HTTP request payloads only. The available access log does not establish that the application executed them. Therefore, T1059.003 (Windows Command Shell) and T1136.001 (Create Account: Local Account) are not mapped as confirmed behaviors. They describe the intent of the submitted payloads, not a verified command execution or account-creation event.

## 7. Investigation Actions Completed

- Opened and reviewed the supplied \`access.log\` artifact.
- Examined HTTP User-Agent values to identify the reconnaissance tool.
- Recognized repeated directory requests consistent with wordlist-based discovery.
- Compared login POST requests and their HTTP response codes and body sizes.
- Investigated the response sequence around line 12,546.
- Identified the code-injection payload containing \`whoami\`.
- URL-decoded the later \`net user\` payload.
- Identified the intended local account name and the \`/add\` operation.
- Distinguished submitted command payloads from confirmed command execution.
- Recorded the challenge findings and completed all seven questions.

No containment, eradication, account removal, or production remediation action was performed as part of this training challenge.

## 8. Investigation Boundaries and Analyst Notes

- The access log supports the identification of reconnaissance, directory enumeration, repeated login attempts, and command payloads.
- The login response pattern was accepted by the challenge as evidence of successful authentication. The log does not independently establish the full authenticated session or subsequent activity.
- The \`whoami\` and \`net user\` strings were observed as submitted request payloads. Their execution on the server was not independently established.
- Successful creation of the \`hacker\` account was not confirmed by host-level account or Security event logs.
- The original access-log artifact and packet-level or server-side execution telemetry were not retained with the report. Exact request context beyond the recorded findings cannot be independently reprocessed from this repository copy.
- No endpoint compromise, persistence, or data exfiltration was established by this challenge.

## 9. Conclusion

The challenge was completed by analyzing the supplied web server access log and identifying a multi-stage sequence of suspicious web activity. The investigation identified Nikto-based reconnaissance, directory wordlist scanning, repeated login attempts, and subsequent code-injection payloads.

The login response sequence around line 12,546 was assessed by the challenge as evidence that authentication succeeded. The later \`whoami\` and \`net user\` payloads indicated attempts to execute operating-system commands and create a local account. Those payloads were present in the HTTP requests, but successful server-side execution and account creation were not independently established.

**Challenge Result: Completed — 100% (7/7 questions), January 30, 2026.**

**Final Assessment: Multi-stage web attack activity identified, including reconnaissance, directory discovery, likely successful authentication, and command-injection attempts. The available access-log evidence does not independently confirm command execution or local account creation.**

---

[Back to LetsDefend Challenges](./README.md) · [Back to LetsDefend Investigations](../README.md)
