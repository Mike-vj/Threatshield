# PB-03: LSASS Memory Dump via comsvcs.dll MiniDump

## Trigger
- Sigma rules: `lsass_comsvcs_minidump.yml` (process creation), `lsass_access.yml` (process access)
- Event IDs: Sysmon 1 (process creation), Sysmon 10 (process access)
- Severity: critical

## Initial triage (first 15 minutes)
1. Search Sysmon 1 for `rundll32.exe` with `comsvcs` and `MiniDump` in the command line. Any match is a likely true positive.
2. Search Sysmon 10 for `TargetImage` = `lsass.exe` with `GrantedAccess` of `0x1010`, `0x1410`, or `0x1FFFFF`. A match on the same host within a few seconds of step 1 confirms the dump.
3. Decide: true positive if a process reads LSASS memory and writes a dump file. False positive only if a verified security tool or debugger owns the process, and that is recorded in the alert.

## Investigation
1. Record the full command line from the Sysmon 1 event, including the PID (756 in our sample), the output path, and the parent process.
2. Record the source process and access mask from the Sysmon 10 event. In our sample, `rundll32.exe` opened `lsass.exe` with `0x1410` and then `0x1FFFFF`.
3. Find the dump file at the path from the command line and record its name, size, and creation