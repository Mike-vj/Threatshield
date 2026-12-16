# PB-01: Scheduled Task Created for SYSTEM Execution

## Trigger
- Sigma rules: `scheduled_task_cmd_temp_output.yml`, `scheduled_task_user_writable_action.yml`
- Event IDs: Security 4698 (task created), 4699 (task deleted)
- Severity: high

## Initial triage (first 15 minutes)
1. Search the host's Security log for 4698 events with `cmd.exe` in the task content and a `\Temp\` path. Any match is a likely true positive.
2. Confirm the host is in scope: is it a production or user workstation, and does anyone expect a scheduled task to run as SYSTEM from it?
3. Decide: true positive if the task runs a command you cannot account for and writes output to a temp folder. False positive if it matches a known maintenance or software installer, verified by the task author and publisher.

## Investigation
1. Pull the full 4698 XML for the matching task. Record `TaskName`, `Command`, `Arguments`, `Principal` (LocalSystem), and `SubjectUserName`.
2. Find the matching 4699 event to see when the task was deleted. A task created and deleted within seconds, as in Case 01, suggests a one-time discovery run.
3. Check the account named in `SubjectUserName`. Confirm whether it was used at that time and from where.
4. Scope check: search all hosts' Security logs for 4698 events with the same command pattern or task name. The task name is random in our sample, so match on the command and the temp path.

## Containment
- Isolate the host if the task ran a command you cannot explain. Keep other hosts connected until scoping is complete.
- Disable the account named in `SubjectUserName` if its use cannot be explained. Reset its credentials after review.
- Preserve evidence before cleanup: export the Security log and the Task Scheduler log, and copy any output files left in `%windir%\Temp`.

## Eradication and recovery
- Remove the scheduled task if it still exists. Confirm with `schtasks /query`.
- Delete any output files in `%windir%\Temp` only after they are exported.
- Restore the host to service and confirm no 4698 events with the matching pattern appear after cleanup.

## Communication
- Notify: the host owner and the security lead.
- Include: the task XML, the timeline (4698 and 4699 times), the account name, and the host name.
- Escalate if: the task was created by an account that should not have administrative rights, or the same pattern appears on more than one host.

## Evidence references
- Case: `cases/case_01_scheduled_task_discovery.md`
- Hunt: `hunts/hunt_01_scheduled_task_sweep.md`
- Test data: `EVTX-ATTACK-SAMPLES/Execution/temp_scheduled_task_4698_4699.evtx`