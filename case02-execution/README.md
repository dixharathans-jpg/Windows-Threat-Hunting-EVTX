# Case 02 – Powershell Process Injection

## Summary
On 18 may 2018,powershell from hoat IEWIN7 injected code into notepad.exe

## Sample
- File: de_unmanagedpowershell_psinject_sysmon_7_8_10.evtx
- Source: EVTX-ATTACK-SAMPLES / defence evasion

## Hayabusa alerts
| Rule title | Level | Event ID | Time (UTC) |
|---|---|---|---|
| Remote thread Creation Via Powershell | mid | 8 | 2019-05-18 17:16:16:176 +00:00 |

## Evidence (from the raw event)
- Event ID: 8 in Sysmon log
- Computer: IEWIN7
- User: SYSTEM
- Source process: C:\Windows\System32\WindowsPowershell\v1.0\powershell.exe
- Target process:notepad.exe
-StartAddress:0x00590000

## What happened
PowerShell injected its code into Notepad so the attack would look like it came from a harmless program. I proved it with Sysmon Event ID 8, which showed PowerShell creating threads inside Notepad from memory instead of from a real file.

## Why it is malicious
powershell should never put its code inside notepad,no normal program would do it.Many threads were created in few seconds which showing it done by a automated hacking tool.Powershell used notepad to avoid security tools that only watch powershell

## MITRE ATT&CK
- Tactic: Execution tactic
- Technique: T1059.001  Command and Scripting Interpreter :Powershell

## CIA impact
Confidentiality and integrity,a harmful code cannot be runned inside a trusted programs which is notepad.exe.and it is used to steal credentials and data.

## Verdict
True positive

## Recommended response
- isolate the IEWIN7 host from the network
- stop notepad.exe and powershell.exe
- Turn on PowerShell Script Block Logging

## Detection idea
i would create an alert at event id 8,wehre the source image is powershell.exe and target image is different program

## Screenshots
![file search](case02-file-search.png)
![alert summary](case02-alert-summary.png)
![raw event](case02-raw-event.png)