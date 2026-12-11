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
Source: mordor-extracted/psh_httplistener/*.json
Techniques: TBD (confirm after event ID count)

| Field | Meaning |
|---|---|
| EventID | Windows event ID (1102 = log cleared) |
| Channel | Log source (Security, Sysmon, PowerShell) |
| Hostname | Machine that generated the event |
| Message | Human-readable event text |
| @timestamp | Event time (ISO 8601) |