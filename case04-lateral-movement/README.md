# Case 04 – PsExec Lateral Movement

## Summary
 9 December 2020 at 16:52 UTC,an attacker used PsExec to connect to the computer over the network and ran a command there as SYSTEM.

## Sample
- File: sysmon_privesc_psexec_dwell.evtx
- Source: EVTX-ATTACK-SAMPLES / Lateral movement
- Total events in the file: 12

## Hayabusa alerts
| Rule title | Level | Event ID | Time (UTC) |
|---|---|---|---|
| PsExec Service Child Process Execution as LOCAL SYSTEM
 | HIgh | 1 |16:52:45:141 +00:00 |
| PsExec Tool Execution From Suspicious Locations - PipeName | mid | 17, 18 | 16:52:34 / 16:52:44 |
| PsExec Service Execution | Mid | 1 | 16:52:41.861 |
| PsExec Default Named Pipe | low | 17, 18 | 16:52:34 – 16:52:44 |



## Evidence (from the raw events)
- Computer: MSEDGEWIN10
- Main event: Event ID 1 at 16:52:45.011
- Program that ran: C:\Windows\System32\mspaint.exe
- Command line: C:\Windows\System32\mspaint.exe
- User: NT AUTHORITY\SYSTEM
- Parent program:: C:\Windows\PSEXESVC.exe
- Network connection: from 10.0.2.17 to 10.0.2.15 (Event ID 3)
- Named pipe: : \PSEXESVC

## Timeline (<date>, UTC)
| Time | Event ID | What happened |
|---|---|---|
| 16:52:28 | 12 | registry object created  |
| 16:52:34 | 1 | Process Created |
| 16:52:41 | 1 | PSEXESVC service started |
| 16:52:42 | 3+18 | network and pipe connection started by the attacker |
| 16:52:45 | 1 | attacker's command run as system |
| 16:53:23 | 12 | registry change again,,,should have been removed|

## What happened
attackers used PsExec,a Microsoft tool thta can run commands on remote computers.They used a "pipe"(private channel) to communicate wit PsExec to be installed a smallservice called PSEXESVC on MSEDGEWIN10(computer).Then the service ran the attackers command with SYSTEM rights.This is called lateral movement ,move one computer from another computer.

## Why it is malicious
- the command attackers used ran as SYSTEM,which is highes priviledged
-the service was created and dleted in just short amount of period ,which looks like attack. 

## MITRE ATT&CK
- lateral movemnet – T1021.002 SMB/Windows Admin Shares
- exec – T1569.002 Service Execution
- Tool: S0029 PsExec

Note: i mapped myself based on other psexec alerts bcos this alert don't have mitre tags

## CIA impact
Confidentiality , Integrity and Availability this is because,with SYSTEM access(highest privileged)you can do anything,steal data,change data,and shutdown the services.

## Verdict
True positive

## Recommended response
- contain, e.g. disconnect the computer from the network,in this case the computer is MSEDGEWIN10
-investigate the source ip
-Reset all the passwords used
-Block PsExec where it is not needed.and limit who can use admin shares.

## Detection idea
- Alert on Sysmon Event ID 17/18 when a pipe named PSEXESVC is created or connected.
- Alert on Sysmon Event ID 1 when the parent program is PSEXESVC.exe.


## Screenshots
![file search](case04-file-search.png)
![raw event](case04-raw-event.png)