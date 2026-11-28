# Case 01 – LSASS Credential Dumping

## Summary
on 17 march 2019 at19:37 UTC,mimikatz on the host which is PC04.example.corp accessed the momory of Isaas.exe,were consistent with credential dumping.

## Sample
- File: sysmon_10_lsass_mimikatz_sekurlsa_logonpasswords.evtx
- Source: EVTX-ATTACK-SAMPLES / Credential Access

## Hayabusa alerts
| Rule title | Level | Event ID | Time (UTC) |
|---|---|---|---|
| HackTool-Generic Process Access | High | 10 | 2019-03-17 19:37:11.661 |

## Evidence (from the raw event)
- Event ID: 10 (Process Access) in Sysmon log
- Computer: PC04.example.corp
- User: SYSTEM shown in Event Viewer 
- Source process: C:\Users\IEUser\Desktop\mimikatz_trunk\Win32\mimikatz.exe
- Target process: C:\Windows\system32\lsass.exe (PID 476)
- GrantedAccess: 0x1010 (which means permission to read lsass memory)
- CallTrace: shows mimikatz.exe as the code that opened lsass
- Command line: not available 

## What happened
 Mimikatz got runned from the SYSTEM, and it opened the lsass.exe process with memory-read access (0x1010). lsass.exe stores password hashes and sometimes plaintext passwords of logged-in users, so reading its memory lets the attacker collect those credentials.

## Why it is malicious
.Normal program wont read Isaas memory;only trusted system and security tools do.Mimikatz.exe is a known credential theft tool.which got caught running from the user's desktop instead of system folder.The granted rights is 0x1010,which matches the exact pattern of Mimikatz's sekurlsa::logonpasswords command. 

## MITRE ATT&CK
- Tactic: Credential Access (TA0006)
- Technique: T1003.001 OS Credential Dumping: LSASS Memory

## CIA impact
Confidentiality – This is because the stolen credentials from the theif lets unauthaurised party to access ,confidential things which only authourised person allowed to do.

## Verdict
True positive

## Recommended response
- Isolate PC04 from the network to stop further use of stolen credentials
- Reset passwords for all accounts that were logged in to PC04, especially admin accounts
- Remove mimikatz.exe and investigate how it got onto the machine


## Detection idea
Alert on Sysmon Event ID 10 where TargetImage ends with lsass.exe and GrantedAccess includes memory read ( 0x1010), and SourceImage is not a trusted system or security tool. In Wazuh this can be a custom rule on the Sysmon event channel.

## Screenshots
![file search](case01-file-search.png)
![hayabusa alerts](case01-alerts.png)
![raw event](case01-raw-event.png)
![keyword search](case01-keyword-search.png)