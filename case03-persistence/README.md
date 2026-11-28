# Case 03 – UAC Bypass via Scheduled Task DLL Hijack

## Summary
On 26 November 2020 at 17:38 UTC, a hacking tool called byeintegrity5 on the computer LAPTOP-JU4M3I0E used a fake DLL and a Windows scheduled task to get admin rights, without showing the UAC pop-up.

## Sample
- File: sysmon_uacbypass_CDSSync_schtask_hijack_byeintegrity5.evtx
- Source: EVTX-ATTACK-SAMPLES / Privilege Escalation


## Hayabusa alerts
| Rule title | Level | Event ID | Time (UTC) |
|---|---|---|---|
| Suspicious Binaries and Scripts in Public Folder | High | 11 | 2020-11-26 17:38:11.147 |


## Evidence (from the raw events)
- Computer: LAPTOP-JU4M3I0E
- User: LAPTOP-JU4M3I0E\bouss (normal user account)
- Hacking tool: C:\Users\Public\tools\privesc\uac\byeintegrity5-uac.exe
- Fake DLL: C:\Users\Public\tools\privesc\uac\system32\npmproxy.dll 
- Registry changed: HKU\S-1-5-21-...-1001\Environment\systemroot = C:\Users\Public\tools\privesc\uac
- Windows task program: C:\Windows\System32\taskhostw.exe (PID 17336), IntegrityLevel: High
- Command line: taskhostw.exe $(Arg0)
- Parent: svchost.exe -k netsvcs -p -s Schedule (the Task Scheduler service)

## Timeline (2020-11-26, UTC)
| Time | Event ID | What happened |
|---|---|---|
| 17:38:11.147 | 11 – File created | Tool creates fake npmproxy.dll in a fake system32 folder |
| 17:38:11.151 | 13 – Registry changed | Tool changes the user's "systemroot" to point to its own folder |
| 17:38:11.153 | 1 – Process created | Task Scheduler starts taskhostw.exe with High (admin) rights |
| 17:38:11.170 | 7 – Image loaded | taskhostw.exe loads the fake, unsigned npmproxy.dll |

## What happened
The attacker wanted admin rights without the UAC pop-up. The tool byeintegrity5 ,first put a fake npmproxy.dll in a fake system32 folder. Then it changed a registry setting so Windows would look in the attacker's folder instead of the real Windows folder. When the Windows task (taskhostw.exe) started with admin rights, it loaded the fake DLL. So the attacker's code ran as admin, and no pop-up appeared.

## Why it is malicious
- A normal user changed the "systemroot" setting. Normal programs never do this.
- A fake system32 folder was made in the Public folder.
- The DLL pretends to be a Windows file, but it is not signed by Microsoft.
- A Windows task running as admin loaded the fake DLL.
- All of this happened in less than 1 second, so a tool did it.

## MITRE ATT&CK
- Privilege Escalation / Defense Evasion – T1548.002 Bypass User Account Control
- Persistence / Privilege Escalation – T1574.001 DLL Search Order Hijacking
- Execution / Persistence – T1053.005 Scheduled Task

Note: Hayabusa tagged this alert as T1204.001 (User Execution: Malicious Link). After checking the events, I don't think this fits, because there is no link and no sign a user was tricked. The main techniques are UAC Bypass (T1548.002) and DLL Hijacking (T1574.001).

## CIA impact
Integrity – the attacker got admin rights without permission and can change anything on the computer. Confidentiality and Availability are also at risk, because with admin rights they can steal data or break the system.

## Verdict
True positive

## Recommended response
- Disconnect the computer from the network
- Delete C:\Users\Public\tools and the fake npmproxy.dll
- Remove the fake "systemroot" value from HKCU\Environment
- Check what ran with admin rights after the bypass
- Set UAC to "Always notify" and do not give normal users admin rights

## Detection idea
- Alert on Sysmon Event ID 13 when "Environment\systemroot" or "Environment\windir" is changed in the registry.
- Alert on Sysmon Event ID 7 when taskhostw.exe loads an unsigned DLL from outside C:\Windows.
- Alert on Sysmon Event ID 11 when .dll or .exe files are created in C:\Users\Public.

## Screenshots
![file search](case03-file-search.png)
![hayabusa alerts](case03-alerts.png)
![raw event](case03-raw-event.png)