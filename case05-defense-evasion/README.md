###### Case 05 – Security Log Clearing

###### Summary

On 19 March 2019 at 23:35 UTC, the domain user EXAMPLE\\user01 cleared the Security event log on the computer PC01.example.corp. This hides what happened on the computer before that time.



###### Sample

* File: DE\_1102\_security\_log\_cleared.evtx
* Source: EVTX-ATTACK-SAMPLES / Defense Evasion
* Total events in the file: 112



###### Hayabusa alerts

|Rule title|Level|Event ID|Time (UTC)|
|-|-|-|-|
|Log cleared|High|1102|2019-03-19 23:35:07.524|

Note: Event Viewer shows this as 20 Mar 2019, 7:35 AM because my VM uses Malaysia time (UTC+8).



###### Evidence (from the raw event)

* Event ID: 1102
* Computer: PC01.example.corp
* Account: EXAMPLE\\user01 (domain account)
* Security ID: S-1-5-21-1587066498-1489273250-1035260531-1106
* Logon ID: 0x17DAD
* Result: Audit Success (the log was really cleared)
* Other events: 111 × Event ID 4663 (registry access), all at 23:35:15 UTC, 8 seconds after the log was cleared
* 4663 details: Object \\REGISTRY\\MACHINE\\SYSTEM\\ControlSet001\\Control\\Lsa, Process svchost.exe, Logon ID 0x3E5



###### Timeline (2019-03-19, UTC)

|Time|Event ID|What happened|
|-|-|-|
|before 23:35:07|–|Everything that happened before this time was deleted|
|23:35:07.524|1102 – Log cleared|user01 cleared the Security log|
|23:35:15|4663 – Object access (×111)|\\svchost.exe|
|accessed registry keys same logon session|||

###### 

###### What happened

The attacker wanted to hide what they did on the computer. Windows keeps a record of important actions in the Security log, so the attacker deleted it using the account user01. Clearing the log removes all the old events, but Windows always writes one new event (1102) to say the log was cleared. Because of this, we can still see who did it and when.

###### 

###### 

###### Why it is malicious

* Normal users do not clear the Security log.
* It removes evidence, so investigators can't see what happened before.
* It was done by a normal domain user, not a known admin task.
* Attackers often clear logs at the end of an attack to hide their tracks.

###### 

###### MITRE ATT\&CK

* Defense Evasion – T1070.001 Indicator Removal: Clear Windows Event Logs

###### 

###### CIA impact

Integrity – the log records were destroyed, so the history of the computer can't be trusted. Availability is also



## Screenshots

<img src="case05-file-search.png" alt="file search" width="800">

<img src="case05-raw-event.png" alt="raw event" width="800">

