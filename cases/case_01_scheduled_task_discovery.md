# Case 01: SYSTEM Scheduled Task Running Discovery to Temp File

## Summary
A scheduled task created under the Administrator account ran cmd.exe as LocalSystem, executing tasklist and writing the output to %windir%\Temp. The task was deleted after creation.

## Timeline
| TimeCreated | Id | User | Task |
|---|---|---|---|
| 19-03-2019 05:32:04 | 4698 | Administrator | \CYAlyNSS |
| 19-03-2019 05:32:04 | 4699 | Administrator | \CYAlyNSS |

## Evidence
- Event 4698: task CYAlyNSS, Command cmd.exe, Arguments /C tasklist > %windir%\Temp\CYAlyNSS.tmp 2>&1, Principal LocalSystem, author Administrator (EXAMPLE domain)
- Event 4699: task deleted

## ATT&CK mapping
- T1053.005 Scheduled Task (persistence / execution as SYSTEM)
- T1057 Process Discovery (tasklist)

## Root cause
Valid Administrator credentials were used to create a SYSTEM-level task, a privilege escalation path that does not require exploiting a vulnerability.

## Impact
Discovery output written to a shared temp directory; the task could be used to run any command as SYSTEM.

## Detection
scheduled_task_cmd_temp_output.yml: 1 match on this file.

## Closure
True positive. Escalate to the host owner, disable the Administrator account if unexpected, and review other 4698 events on the same host.