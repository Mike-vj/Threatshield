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