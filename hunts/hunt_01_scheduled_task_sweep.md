# Hunt 01: Scheduled Task Sweep (T1053.005)

## Hypothesis
Scheduled tasks that run cmd.exe or powershell.exe with output or payloads in user-writable paths indicate persistence or discovery as SYSTEM.

## Data
All EVTX samples under EVTX-ATTACK-SAMPLES containing Security 4698 (full sweep, all folders).

## Query
Get-ChildItem EVTX-ATTACK-SAMPLES -Recurse -Filter *.evtx, then for each file, Get-WinEvent filtered to Id 4698, extracting Command and Arguments from the task XML.

## Findings
| File | Command | Arguments |
|---|---|---|
| temp_scheduled_task_4698_4699.evtx | cmd.exe | /C tasklist > %windir%\Temp\CYAlyNSS.tmp 2>&1 |
| LM_ScheduledTask_ATSVC_target_host.evtx | cmd.exe | /C tasklist > %windir%\Temp\CYAlyNSS.tmp 2>&1 |
| PrivEsc_SeImpersonatePriv_enabled_back_for_upnp_localsvc_4698.evtx | C:\Users\Public\Tools\TokenManip\FullPowers.exe | -t 4932 |

## Coverage check
- Matched by scheduled_task_cmd_temp_output.yml: temp_scheduled_task_4698_4699, LM_ScheduledTask_ATSVC_target_host
- Matched by scheduled_task_user_writable_action.yml: PrivEsc_SeImpersonatePriv_enabled_back_for_upnp_localsvc_4698
- Missed by the cmd/Temp rule: PrivEsc_SeImpersonatePriv (no cmd.exe, no Temp path)

## Negative control
Live 4698/4699 events from a benign BenignTest task (notepad.exe in System32): 10 events, 0 matches for the user-writable rule.

## Conclusion
Hypothesis partly supported. Attackers used cmd.exe with Temp output in two samples and a binary from C:\Users\Public in a third. The two rules together cover all three samples. No benign task produced a match.