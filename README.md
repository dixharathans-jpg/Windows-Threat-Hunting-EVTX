# Windows Threat Hunting with Real Attack Logs

I did threat hunting on real Windows attack logs from the **EVTX-ATTACK-SAMPLES** dataset, using **Hayabusa** and its Sigma-based detection rules. I scanned 278 log files, then picked 5 attacks and investigated each one by checking the raw events myself in Event Viewer. For each case I explained what happened, why it is malicious, and mapped it to **MITRE ATT&CK**, **NIST CSF 2.0**, **ISO/IEC 27001:2022** and **CIS Controls v8**.

This is a beginner SOC portfolio project.

---

## Objectives

- Detect attacker activity in Windows event logs using Sigma-based detection rules
- Check each alert against the original raw event, not just trust the tool
- Explain each attack in simple words and map it to security frameworks
- Suggest how to respond and how to detect it in a SIEM

---

## Lab setup

| Item | Detail |
|---|---|
| Environment | Windows 11 VM (Oracle VirtualBox), snapshot taken before and restored after |
| Dataset | [EVTX-ATTACK-SAMPLES](https://github.com/sbousseaden/EVTX-ATTACK-SAMPLES) – 278 .evtx files |
| Tool | [Hayabusa](https://github.com/Yamato-Security/hayabusa) v4.1.0 |
| Rules | Hayabusa / Sigma rules (updated with `update-rules`) |
| Other tools | Windows Event Viewer, PowerShell |

<img src="screenshots/01b-hayabusa-folder.png" alt="Hayabusa folder" width="800">

<img src="screenshots/02-hayabusa-help.png" alt="Hayabusa help" width="800">


---

## Method

1. Scanned the full dataset with Hayabusa:
   ```powershell
   .\hayabusa.exe dfir-timeline -d C:\Hunt\samples -o C:\Hunt\results\all-alerts.csv -H C:\Hunt\results\summary.html -w -U -C
   ```
2. Reviewed the critical and high alerts
3. Picked 5 attacks from 5 different MITRE tactics
4. Scanned each attack file on its own with the `verbose` profile to get MITRE tags
5. Opened each log in Event Viewer and found the raw event behind the alert
6. Wrote a case file for each attack: evidence, timeline, MITRE mapping, impact, response and detection idea

<img src="screenshots/03a-scan-running.png" alt="Scan running" width="800">


---

## Overall scan results

| Item | Result |
|---|---|
| Log files scanned | 278 |
| Total events | 7,033 |
| Events with detections | 3,127 |
| Total detections | 5,362 (439 unique rules) |
| Critical | 25 (12 unique) |
| High | 587 (184 unique) |
| Medium | 945 (148 unique) |
| Low | 538 (51 unique) |
| Informational | 3,267 (44 unique) |
| Event time range | 2017-06-09 to 2023-01-24 (UTC) |

The computer with the most high and critical alerts was **MSEDGEWIN10**, followed by **IEWIN7**.

<img src="screenshots/03-scan-summary.png" alt="Scan summary" width="800">

<img src="screenshots/04-html-report.png" alt="HTML report" width="800">

<img src="screenshots/04b-all-alerts-table.png" alt="All alerts table" width="800">

<img src="screenshots/05-high-crit-alerts.png" alt="High and critical alerts" width="800">

<img src="screenshots/06-eid-metrics.png" alt="Event ID metrics" width="800">

<img src="screenshots/07-logon-summary.png" alt="Logon summary" width="800">


---

## Findings summary

| Case | Attack | Computer | Key Event IDs | MITRE | Verdict |
|---|---|---|---|---|---|
| [01](case01-credential-access/) | LSASS credential dumping with Mimikatz | PC04.example.corp | Sysmon 10 | T1003.001 | True positive |
| [02](case02-execution/) | PowerShell process injection into notepad.exe | IEWIN7 | Sysmon 10, 8, 7 | T1059.001, T1055 | True positive |
| [03](case03-persistence/) | UAC bypass via scheduled task DLL hijack | LAPTOP-JU4M3I0E | Sysmon 11, 13, 1, 7 | T1548.002, T1574.001, T1053.005 | True positive |
| [04](case04-lateral-movement/) | PsExec lateral movement, command run as SYSTEM | MSEDGEWIN10 | Sysmon 12, 17, 1, 3, 18 | T1021.002, T1569.002 | True positive* |
| [05](case05-defense-evasion/) | Security log cleared | PC01.example.corp | Security 1102 | T1070.001 | True positive* |

\* PsExec and log clearing can also be done by real admins. In a real SOC I would confirm with the IT team before closing.

### Case summaries (simple)

- **Case 01 – LSASS Credential Dumping:** Mimikatz opened lsass.exe with memory-read access (0x1010) to steal passwords.
- **Case 02 – PowerShell Process Injection:** PowerShell put its code inside notepad.exe to hide. The code came from memory, not from a real file.
- **Case 03 – UAC Bypass:** A tool changed the user's "systemroot" setting so a Windows task running as admin loaded a fake, unsigned DLL. Admin rights with no UAC pop-up.
- **Case 04 – PsExec Lateral Movement:** PsExec created the PSEXESVC service on another computer and used it to run mspaint.exe as SYSTEM.
- **Case 05 – Log Clearing:** The domain user user01 cleared the Security log to hide what happened before.

---

## Framework mapping

| Case | MITRE ATT&CK | CIA impact | NIST CSF 2.0 | ISO/IEC 27001:2022 Annex A | CIS Controls v8 |
|---|---|---|---|---|---|
| 01 LSASS dumping | T1003.001 OS Credential Dumping: LSASS Memory | Confidentiality | DE.CM-09, DE.AE-02 | A.8.2 Privileged access rights, A.8.5 Secure authentication | 5 Account Management, 6 Access Control |
| 02 PowerShell injection | T1059.001 PowerShell, T1055 Process Injection | Integrity (also Confidentiality) | DE.CM-09, DE.AE-02 | A.8.7 Protection against malware | 2 Software Inventory, 10 Malware Defenses |
| 03 UAC bypass | T1548.002 Bypass UAC, T1574.001 DLL Search Order Hijacking, T1053.005 Scheduled Task | Integrity | DE.CM-09, DE.AE-02 | A.8.2 Privileged access rights, A.8.9 Configuration management | 4 Secure Configuration, 6 Access Control |
| 04 PsExec | T1021.002 SMB/Windows Admin Shares, T1569.002 Service Execution, S0029 PsExec | Confidentiality, Integrity, Availability | DE.CM-01, DE.AE-03 | A.8.2 Privileged access rights, A.8.20 Networks security | 6 Access Control, 13 Network Monitoring |
| 05 Log cleared | T1070.001 Clear Windows Event Logs | Integrity, Availability | PR.PS-04, DE.CM-09 | A.8.15 Logging | 8 Audit Log Management |

**How the project fits the bigger frameworks:**

- **NIST SP 800-61 (incident response):** this project is the *Detection & Analysis* phase. The "Recommended response" in each case covers *Containment, Eradication & Recovery*.
- **NIST CSF 2.0:** the project is mainly in the **Detect** function (DE.CM continuous monitoring, DE.AE adverse event analysis).
- **ISO/IEC 27001:2022:** A.8.15 Logging and A.8.16 Monitoring activities apply to every case. Without logs, none of these attacks would be visible.

---

## Detection recommendations

| Case | What I would alert on in a SIEM (e.g. Wazuh) |
|---|---|
| 01 | Sysmon Event 10 where TargetImage is lsass.exe and GrantedAccess includes memory read (0x1010, 0x1410, 0x1FFFFF) |
| 02 | Sysmon Event 8 where SourceImage is powershell.exe and the target is a different program, especially with an empty StartModule |
| 03 | Sysmon Event 13 when `Environment\systemroot` or `Environment\windir` is changed; Sysmon Event 7 when taskhostw.exe loads an unsigned DLL from outside C:\Windows |
| 04 | Sysmon Event 17/18 with pipe name PSEXESVC; Sysmon Event 1 with parent PSEXESVC.exe; System Event 7045 for a new PSEXESVC service |
| 05 | Every Security Event 1102 and System Event 104 (log cleared) |

---

## What I learned

- **Event Viewer shows local time, Hayabusa shows UTC.** My VM is UTC+8, so events showed one day later in Event Viewer. SOC reports should always use UTC.
- **"User: SYSTEM" at the bottom of a Sysmon event is not the attacker.** It is the account Sysmon uses to write the log. The real user is inside the event data.
- **Don't trust tool tags blindly.** Hayabusa tagged Case 03 as T1204 (User Execution), but the evidence showed it was a UAC bypass and DLL hijack. One alert in Case 04 had no MITRE tag, so I mapped it myself.
- **Some events don't display normally** in Event Viewer if they were recorded with a different Sysmon version. XML View still shows the data.
- **One alert is never the whole story.** Looking at all the events around an alert (the timeline) shows how the attack actually happened.

---

## Repository structure

```text
Windows-Threat-Hunting-EVTX/
├── README.md                      ← this report
├── screenshots/                   ← setup and full-scan screenshots
├── case01-credential-access/      ← case file + screenshots
├── case02-execution/
├── case03-persistence/
├── case04-lateral-movement/
└── case05-defense-evasion/
```

---

## Credits

- **Dataset:** EVTX-ATTACK-SAMPLES by Samir Bousseaden – https://github.com/sbousseaden/EVTX-ATTACK-SAMPLES
- **Tool:** Hayabusa by Yamato Security – https://github.com/Yamato-Security/hayabusa
- **Detection rules:** Sigma project and Hayabusa rules
- **Framework:** MITRE ATT&CK – https://attack.mitre.org

The dataset and tool are not included in this repo; please get them from the links above.
