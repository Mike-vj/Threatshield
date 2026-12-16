# Data Dictionary

## Sysmon Event 13 (Registry value set), EVTX sample
Source: EVTX-ATTACK-SAMPLES/Persistence/persistence_startup_UserShellStartup_Folder_Changed_sysmon_*.evtx
Techniques: T1547.001

| Field | Meaning | Detection use |
|---|---|---|
| EventID | 13, registry value set | Filter for registry modifications |
| UtcTime | Time of the change (UTC) | Timeline reconstruction |
| ProcessGuid / ProcessId | Process that made the change | Correlate with process creation |
| Image | Executable that made the change (reg.exe here) | Flags suspicious tools |
| TargetObject | Registry key and value name | Key match on User Shell Folders\startup |
| Details | New value written | Unusual path (ProgramData) is the signal |

## Mordor JSON records (Winlogbeat-style)
# Data Dictionary

Four sources are documented below. Each lists the file it came from, the techniques it supports, and what each field means for detection.

## 1. Sysmon Event 13 (registry value set), EVTX sample
Source: EVTX-ATTACK-SAMPLES/Persistence/persistence_startup_UserShellStartup_Folder_Changed_sysmon_*.evtx
Techniques: T1547.001

| Field | Meaning | Detection use |
|---|---|---|
| EventID | 13, registry value set | Filter for registry modifications |
| UtcTime | Time of the change (UTC) | Timeline reconstruction |
| ProcessGuid / ProcessId | Process that made the change | Correlate with process creation |
| Image | Executable that made the change (reg.exe here) | Flags unexpected tools |
| TargetObject | Registry key and value name | Match on User Shell Folders\startup |
| Details | New value written | A ProgramData path is the signal, not the default AppData path |

## 2. Security Event 4698 (scheduled task created), EVTX sample
Source: EVTX-ATTACK-SAMPLES/Execution/temp_scheduled_task_4698_4699.evtx (also LM_ScheduledTask_ATSVC_target_host.evtx and PrivEsc_SeImpersonatePriv_enabled_back_for_upnp_localsvc_4698.evtx)
Techniques: T1053.005

| Field | Meaning | Detection use |
|---|---|---|
| EventID | 4698, task created (4699 = deleted) | Pair creation with deletion for timing |
| SubjectUserName / SubjectDomainName | Account that created the task (Administrator, EXAMPLE) | Check whether the account should create tasks |
| TaskName | Task name (random in these samples) | Do not match on it; attackers choose their own names |
| TaskContent (XML) | Full task definition | Holds Principal, Command, and Arguments |
| TaskContent / Principal UserId | S-1-5-18 means LocalSystem | SYSTEM tasks are the high-risk case |
| TaskContent / Command and Arguments | Executable and parameters | cmd.exe with \Temp\ output, or a binary under a user-writable path |

## 3. Sysmon Events 1 (process creation) and 3 (network connection), EVTX sample
Source: EVTX-ATTACK-SAMPLES/Lateral Movement/LM_sysmon_psexec_smb_meterpreter.evtx
Techniques: T1059.001 (event 1), T1071 (event 3)

The filename says PsExec, but the file has no PsExec artifacts. Its named pipe is \ntsvcs, the normal Service Control Manager pipe, not \PSEXESVC.

Event 1 fields:

| Field | Meaning | Detection use |
|---|---|---|
| Image | Process executable | Match on powershell.exe |
| CommandLine | Full arguments | -w hidden, -noni, FromBase64String, -enc |
| ParentImage / ParentCommandLine | Process that started this one | Shows launcher chains |
| User / IntegrityLevel | Account and privilege (System = SYSTEM) | Hidden PowerShell as SYSTEM is high risk |
| UtcTime / ProcessId | Time and process ID | Links events to the same process |

Event 3 fields:

| Field | Meaning | Detection use |
|---|---|---|
| Image | Process making the connection | Ties the connection to a process |
| DestinationIp / DestinationPort | Remote address and port | Port 4444 is the default Metasploit listener |
| SourceIp / SourcePort | Local address and port | Identifies the host |
| Initiated | True if this host started the connection | Separates outbound from reply traffic |
| User | Account running the process | SYSTEM here |

## 4. Mordor psh_httplistener (flattened JSON records)
Source: mordor-extracted/psh_httplistener/*.json
Techniques present: T1070.001 (event 1102). Used as a negative control for T1003.001 and T1547.001.

The filename says PowerShell, but the file contains no PowerShell events (no 4104 script block, no 4688 process creation). It is a Security and Sysmon file.

Event counts:

| EventID | Count | Channel | Meaning |
|---|---|---|---|
| 1102 | 1 | Security | Audit log cleared (supports T1070.001) |
| 10 | 67 | Sysmon | Process access, none targeting lsass.exe |
| 13 | 15 | Sysmon | Registry value set, none on the startup key |
| 12 | 13 | Sysmon | Registry create or delete |
| 7 | 8 | Sysmon | Image loaded |
| 22 | 1 | Sysmon | DNS query |
| 5154, 5156, 5158 | 1, 1, 3 | Security | Windows Filtering Platform network events |

Field names in this file:

| Field | Meaning |
|---|---|
| EventID | Windows event ID |
| Channel | Log source (Security or Microsoft-Windows-Sysmon/Operational) |
| Hostname | Machine that generated the event |
| Message | Human-readable event text |
| Task / Level / Keywords | Event task, severity, and keyword flags |
| ProviderGuid / SourceName | Which provider wrote the event |
| @timestamp | Event time (ISO 8601) |

For event 10, the fields SourceImage, TargetImage, GrantedAccess, SourceProcessId, and TargetProcessId are present. None of the 67 records targets lsass.exe.