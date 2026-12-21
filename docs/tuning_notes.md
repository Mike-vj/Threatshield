# Tuning Notes

## Tuning pass 1: hidden_encoded_powershell_child.yml
- Observed false positive: the attack file matched 2 events, the outer launcher and the encoded child, both from one attack chain.
- Change: added a filter excluding command lines containing IntPtr::Size (the launcher's architecture check).
- Trade-off: the launcher is no longer alerted. The encoded child is still alerted, and it carries the payload.
- After tuning: 1 match on the attack file, 0 on the Mordor control (limited).

## Tuning pass 2: scheduled_task_user_writable_action.yml
- Observed false positive: four Windows Defender scheduled tasks (Cache Maintenance, Cleanup, Scheduled Scan, Verification) run MpCmdRun.exe from C:\ProgramData\Microsoft\Windows Defender\Platform\, as SYSTEM.
- Change: excluded tasks whose command is MpCmdRun.exe under the Defender Platform folder. The version folder is not part of the match, since Defender updates change it.
- Trade-off: a different binary placed inside the Defender Platform folder would be missed. The filter requires MpCmdRun.exe, which narrows that gap. A write to that folder is protected and would already raise other alerts.
- After tuning: attack file still matches 1 event; test-task records still match (4); Defender records removed.

## Tuning pass 3: clear_windows_event_logs.yml
- Observed false positive: an administrator cleared the Application log on the VM (System 104, "The Application log file was cleared", 21-12-2026 12:12:07). The System 104 branch matched any log clear, so routine maintenance would alert.
- Change: System 104 now matches only when the message names the Security or System log. The Security 1102 branch is unchanged.
- Trade-off: clearing only the Application log no longer alerts. Security and System carry the logon, process, and service evidence that matters for defense evasion, so the gap is accepted.
- Limitation: event 104 does not record the account that cleared the log, so attribution depends on the Security 1102 branch.
- After tuning: attack sample DE_104_system_log_cleared matches 1; VM live events with an Application-only clear match 0.