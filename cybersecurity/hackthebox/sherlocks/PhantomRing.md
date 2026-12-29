# PhantomRing — Sherlock (Very Easy)

**Platform:** Hack The Box — Sherlocks  
**Category:** Malware Analysis & Reverse Engineering  
**Difficulty:** Very Easy  
**Status:** Completed

## Completion Proof

[View Hack The Box Achievement](https://labs.hackthebox.com/achievement/sherlock/2578759/1296)

## 1. Challenge Summary

PhantomRing is a static malware-analysis challenge built around a suspicious Linux post-exploitation agent. The binary contains a hard-coded network endpoint, a command dispatcher, Linux host-discovery routines, SUID enumeration, and functionality designed to interfere with tracing and eBPF-based monitoring.

The analysis is focused on extracting the binary's configuration and capabilities without executing it. The presence of an embedded IP address or a destructive command handler is evidence of functionality in the sample; it is not proof that the agent ran, contacted the configured address, disabled monitoring, or deleted itself on a victim host.

## 2. Lab Objective and Scope

The investigation aimed to:

- Identify the provided executable and calculate its SHA-256 hash.
- Recover the hard-coded C2 address and port.
- Determine its reconnect delay and supported command count.
- Identify the kernel I/O interface used for file and network operations.
- Reconstruct the agent's user, process, network, and SUID discovery capabilities.
- Examine anti-monitoring behavior involving tracing and eBPF.
- Identify the procfs path and command used for self-destruction.
- Extract defensible indicators and document the limitations of static analysis.

**Safety boundary:** The sample is treated as untrusted malware. The documented workflow is read-only static analysis; the report does not recommend executing the agent or connecting it to its configured endpoint.

## 3. Sample Triage

### 3.1 Artifact

| Attribute | Value |
|---|---|
| Archive | `PhantomRing.zip` |
| Extracted file | `agent` |
| Scenario location | `/var/tmp` |
| Format | ELF 64-bit, x86-64 |
| Binary type | Position-independent executable (PIE) |
| Linking | Dynamically linked |
| Symbol information | Not stripped |
| SHA-256 | `2d7b1b2178f76c26893b2a56cbf9b36700235259e76b893d53817d5b66b634a5` |

The unstripped symbol information exposes meaningful function names, including `main`, `process_cmd`, and several `cmd_*` handlers. This makes it possible to identify the command-dispatch logic and review individual capabilities through static inspection.

### 3.2 Tools and Analysis Techniques

The documented analysis uses:

- `file` — identify the executable format and architecture.
- `sha256sum` — calculate the sample's cryptographic hash.
- `strings` — identify embedded paths, command tokens, messages, and network indicators.
- `nm` — inspect available function symbols.
- `objdump` — inspect disassembly and references to strings and imported functions.
- Static disassembly and function-level code review — understand the control flow and the intent of each command handler.

Useful read-only triage examples:

```bash
file agent
sha256sum agent
strings -a agent
nm -n agent
objdump -d agent
```

The binary should not be run on a normal workstation or production host.

## 4. Static Analysis and Findings

### 4.1 C2 Configuration

The binary contains a hard-coded network endpoint:

| Field | Value |
|---|---|
| IP address | `192.168.56.1` |
| Port | `4445/TCP` |

The address `192.168.56.1` belongs to the private IPv4 address space. It is an embedded configuration value, not evidence of an externally routable command-and-control server or a live connection observed during the challenge.

### 4.2 Reconnection Behavior

The connection error-handling path calls `sleep(120)` before retrying. The agent therefore waits **120 seconds** after a failed connection before attempting to reconnect.

This is a statically identified retry interval. No live connection attempts or retry sequence were executed as part of this documentation.

### 4.3 Command Dispatcher

The function `process_cmd` routes received command strings to individual handlers. The binary supports **11 distinct commands**, excluding invalid input.

| Command | Handler | Capability indicated by static analysis |
|---|---|---|
| `get` | `cmd_get` | Read and return file content through the agent's communication channel. |
| `recv` | `cmd_recv` | Receive file data through the agent's communication channel. |
| `users` | `cmd_users` | Enumerate logged-in users using the system's active-session database. |
| `ss` / `netstat` | `cmd_ss` | Enumerate network connections. These are two accepted command strings for one handler and count as one command capability. |
| `ps` | `cmd_ps` | Enumerate running processes. |
| `me` | `cmd_me` | Return information about the agent's own execution context. |
| `kick` | `cmd_kick` | Terminate a user session associated with a terminal. |
| `privesc` | `cmd_privesc` | Search for SUID binaries that may represent privilege-escalation opportunities. |
| `sdestruct` | `cmd_selfdestruct` | Trigger removal of the agent binary and terminate the process. |
| `killbpf` | `cmd_killbpf` | Attempt to impair tracing and identify processes associated with eBPF maps. |
| `exit` | `cmd_exit` | Terminate the agent's command session. |

The `ss` and `netstat` strings invoke the same handler, so they are not counted as separate supported commands.

The file-transfer handlers indicate functionality available to a remote operator. Static analysis does not establish that a file was actually collected, transmitted, received, or written during a real intrusion.

### 4.4 Kernel I/O Interface — io_uring

The agent uses **`io_uring`** for asynchronous file and network I/O. The binary references the liburing interface and uses helpers such as `io_uring_prep_connect`, `io_uring_prep_read`, `io_uring_prep_write`, `io_uring_prep_openat`, `io_uring_prep_send`, `io_uring_prep_recv`, and `io_uring_prep_unlinkat`.

This is relevant to defensive monitoring because a monitoring product that relies exclusively on traditional syscall-hook visibility may not observe these operations in the same way as conventional `open`, `read`, `write`, or `connect` call paths.

The correct conclusion is not that `io_uring` bypasses every EDR. It is an alternate kernel I/O interface that can reduce the effectiveness of monitoring approaches that do not collect or correlate io_uring activity.

### 4.5 Logged-In User Enumeration

The `cmd_users` handler reads:

```text
/var/run/utmp
```

The `utmp` database contains records about currently logged-in users and sessions. This provides the agent with a view of active local sessions.

This path should not be confused with `/var/log/wtmp`, which records historical login and logout activity.

### 4.6 SUID Discovery

The `cmd_privesc` handler scans:

```text
/usr/bin
```

The routine checks entries in that directory for SUID-marked executables and reports potential candidates. This is host-enumeration behavior intended to identify possible privilege-escalation opportunities.

Finding SUID files does not itself prove that the agent successfully exploited one or obtained elevated privileges.

### 4.7 Tracing and eBPF-Related Defense Impairment

The `cmd_killbpf` handler contains several anti-monitoring behaviors.

First, it attempts to modify kernel tracing configuration, beginning with:

```text
/sys/kernel/debug/tracing/tracing_on
```

The same routine also references the tracing configuration files `set_event` and `current_tracer`. The behavior is consistent with an attempt to reduce kernel tracing visibility.

The handler then enumerates process mappings under:

```text
/proc/[pid]/maps
```

It searches those mappings for the marker:

```text
anon_inode:bpf-map
```

When a matching process is identified, the code attempts to terminate it. The marker is associated with eBPF map usage and can help identify processes that interact with BPF-backed monitoring.

**Analyst caution:** A process containing `anon_inode:bpf-map` is not necessarily an EDR agent. The marker indicates eBPF map usage; process identity and context are required before classifying a matching process as a security tool.

### 4.8 Self-Destruction and Anti-Forensics

The `cmd_selfdestruct` handler reads:

```text
/proc/self/exe
```

This procfs symbolic link resolves to the running process's executable path. The handler uses the resolved path in an unlink operation and then exits.

The self-destruction routine is triggered by the command string:

```text
sdestruct
```

This demonstrates that the binary contains self-deletion functionality. It does not establish that the command was sent by a C2 operator or that the sample deleted itself during the static-analysis exercise.

## 5. Challenge Findings and Answers

| # | Challenge question | Finding |
|---:|---|---|
| 1 | SHA-256 hash of the malicious binary | `2d7b1b2178f76c26893b2a56cbf9b36700235259e76b893d53817d5b66b634a5` |
| 2 | Hard-coded C2 IP address | `192.168.56.1` |
| 3 | C2 destination port | `4445` |
| 4 | Reconnection delay after a failed connection | `120` seconds |
| 5 | Number of supported commands, excluding invalid commands | `11` |
| 6 | Linux kernel interface used for asynchronous I/O | `io_uring` |
| 7 | File read to enumerate logged-in users | `/var/run/utmp` |
| 8 | Directory scanned for SUID binaries | `/usr/bin` |
| 9 | String searched in `/proc/[pid]/maps` | `anon_inode:bpf-map` |
| 10 | First tracing file targeted for disabling | `/sys/kernel/debug/tracing/tracing_on` |
| 11 | procfs path used to resolve the agent's own executable | `/proc/self/exe` |
| 12 | Command string that triggers self-destruction | `sdestruct` |

## 6. Indicators and Artifacts

| Type | Indicator | Assessment |
|---|---|---|
| File | `agent` | Challenge sample name. |
| SHA-256 | `2d7b1b2178f76c26893b2a56cbf9b36700235259e76b893d53817d5b66b634a5` | Cryptographic fingerprint of the sample. |
| C2 IP | `192.168.56.1` | Hard-coded private IPv4 address in the binary. |
| C2 port | `4445/TCP` | Hard-coded destination port. |
| Reconnect delay | `120 seconds` | Static retry interval. |
| I/O interface | `io_uring` | Used for asynchronous file and network operations. |
| Session database | `/var/run/utmp` | Read by the user-enumeration routine. |
| SUID search directory | `/usr/bin` | Target directory for SUID discovery. |
| eBPF marker | `anon_inode:bpf-map` | String searched in process memory-map records. |
| Tracing control | `/sys/kernel/debug/tracing/tracing_on` | First tracing control path targeted by the anti-monitoring routine. |
| Process mapping path | `/proc/[pid]/maps` | Read during the eBPF-related process search. |
| Self executable path | `/proc/self/exe` | Resolved before the self-delete operation. |
| Self-destruct trigger | `sdestruct` | Command string routed to the self-destruct handler. |

## 7. MITRE ATT&CK Mapping

The mappings below describe capabilities identified in the binary's static code. They do not imply that the sample executed these actions against a live endpoint during the challenge.

| Technique | Name | Evidence and limitation |
|---|---|---|
| [T1049](https://attack.mitre.org/techniques/T1049/) | System Network Connections Discovery | The `ss` / `netstat` command handler is designed to enumerate network connections. |
| [T1057](https://attack.mitre.org/techniques/T1057/) | Process Discovery | The agent includes a process-listing handler and iterates through process-related procfs entries. |
| [T1685](https://attack.mitre.org/techniques/T1685/) | Disable or Modify Tools | The `killbpf` routine attempts to disable tracing and terminate processes identified through eBPF map markers. This is a static capability, not an observed live defense-impairment event. |
| [T1070.004](https://attack.mitre.org/techniques/T1070/004/) | Indicator Removal: File Deletion | The `sdestruct` handler resolves the running executable path and attempts to unlink the agent binary. |

The SUID search routine is mapped as capability reconnaissance only; it does not establish successful privilege escalation. File transfer handlers are also present, but the exercise does not demonstrate a completed transfer or exfiltration event. No live C2 communication is claimed.

## 8. Investigation Actions Completed

- Identified the sample as a 64-bit Linux ELF executable.
- Calculated and recorded its SHA-256 hash.
- Reviewed embedded strings, symbols, and disassembly.
- Reconstructed the network configuration and retry delay.
- Identified the command dispatcher and counted its supported commands.
- Examined the user-enumeration and SUID-discovery handlers.
- Reviewed the `io_uring` usage and the eBPF/tracing interference logic.
- Identified the self-location and self-deletion workflow.
- Documented the challenge answers, indicators, capabilities, and limitations.

## 9. Investigation Boundaries and Analyst Notes

- The investigation is based on static analysis. The agent was not executed as part of the documented workflow.
- The C2 endpoint is an embedded configuration value. No live connection to `192.168.56.1:4445` was established or observed.
- The command list describes the agent's supported functionality. It does not prove that a remote operator issued each command.
- The SUID scan identifies candidate binaries; it does not prove successful exploitation or privilege escalation.
- The eBPF marker can identify processes using BPF maps, but it does not uniquely identify security products.
- The tracing and process-termination routines demonstrate intended defense-impairment behavior, not a completed attack against a live EDR.
- The self-destruct handler demonstrates the ability to unlink the executable when triggered. It was not activated during static analysis.
- No actual exfiltration, persistence installation, process termination, or endpoint impact is confirmed by the supplied exercise evidence.

## 10. Conclusion

PhantomRing is a Linux post-exploitation agent with a hard-coded endpoint at `192.168.56.1:4445`, an 11-command control interface, and a 120-second reconnect delay. Its code uses `io_uring` for asynchronous file and network operations, reads `/var/run/utmp` to enumerate active sessions, and scans `/usr/bin` for SUID binaries.

The most significant defensive behavior is concentrated in `cmd_killbpf`: the routine attempts to interfere with kernel tracing and searches process mappings for `anon_inode:bpf-map` before attempting to terminate matching processes. The `sdestruct` handler can locate and unlink the agent through `/proc/self/exe`.

These findings establish the binary's capabilities and embedded configuration through static analysis. They do not establish that the binary was executed, connected to its configured endpoint, disabled live monitoring, escalated privileges, transferred data, or self-deleted on a victim system.

**Final Assessment:** Malicious Linux post-exploitation agent — static capabilities identified; live execution and impact not demonstrated.

---

[Back to Sherlocks](./README.md) · [Back to Hack The Box](../README.md)
