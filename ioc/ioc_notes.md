# IOC Research Notes

Indicators below come from the sample data used in the cases and hunts. Each entry records where it was seen, what it means, and how it feeds a detection. Entries marked "context only" are not safe to block on their own.

## Network indicators

| IOC | Type | Seen in | Context | Operational use |
|---|---|---|---|---|
| 10.0.2.19 | IP address | `LM_sysmon_psexec_smb_meterpreter` (Sysmon 3) | Destination of an outbound connection from a SYSTEM PowerShell process; also the endpoint of an SMB reply connection | Watchlist entry for egress blocking; private (RFC 1918) address, so it is a lab indicator, not an internet one |
| TCP 4444 | Port | Same file | Default Metasploit listener port | Feeds `network_powershell_port_4444` and `hidden_powershell_then_port_4444`. Context only: legitimate software also uses 4444 |

## Host and process indicators

| IOC | Type | Seen in | Context | Operational use |
|---|---|---|---|---|
| `C:\Users\wardog\AppData\Local\Temp\lsass-comsvcs.dmp` | File path (dump output) | `psh_lsass_memory_dump_comsvcs` | LSASS memory dump written via comsvcs.dll MiniDump | Search endpoints for `lsass*.dmp` in user temp folders. Feeds PB-03 triage |
| `PSEXESVC` | Service name | `persist_valid_account_guest_rid_hijack` (Sysmon 13) | Service that PsExec installs for remote execution | Feeds `psexec_service_install`. Context only: legitimate PsExec use creates the same service |
| `EulaAccepted` under Sysinternals\PsExec | Registry value | Same file | Written when a user first accepts the PsExec EULA | Feeds `psexec_eula_accepted`. Context only |
| `Users\000001F5` under SAM Domains Account | Registry key | Same file (MSBuild.exe writer) | Guest account database key written by a non-system process | Feeds `registry_sam_account_write`. The RID change itself is unconfirmed |
| `\CYAlyNSS` | Scheduled task name | `temp_scheduled_task_4698_4699` | Random name chosen by the attacker | Do not block on the name; it changes per run. Match on the command and Temp output path instead |

## Context-only entries (not indicators)

- **Windows Defender tasks under ProgramData\Microsoft\Windows Defender\Platform\**: legitimate, running MpCmdRun.exe as SYSTEM. Excluded by the user-writable task rule (tuning pass 2). Do not treat as an IOC.
- **Account `THANU` and host `IEWIN7` / `WORKSTATION5`**: names from our own test runs or sample data. Not indicators for any real environment.

## Open research

## Sources

1. **comsvcs.dll MiniDump as an LSASS dump method.** LOLBAS Project, comsvcs.dll entry (data file): https://raw.githubusercontent.com/LOLBAS-Project/LOLBAS/master/yml/OSLibraries/comsvcs.yml. Lists `rundll32 comsvcs.dll MiniDump {LSASS_PID}` as a dump of lsass.exe, mapped to T1003.001. Accessed 21-12-2026.
2. **Metasploit default listener port 4444.** Metasploit Framework API, Msf::Handler::Reverse: https://docs.metasploit.com/api/Msf/Handler/Reverse.html. Shows `Opt::LPORT(4444)` as the default. Accessed 21-12-2026.
3. **PsExec purpose and -accepteula.** Microsoft Learn, Sysinternals PsExec: https://learn.microsoft.com/sysinternals/downloads/psexec. Describes PsExec as a tool to execute processes on other systems, and -accepteula as the flag that suppresses the license dialog. Accessed 21-12-2026.

Note: the PSEXESVC service and its artifacts (service 7045, PSEXESVC.exe, event 5145) are documented independently by JPCERT/CC: https://jpcertcc.github.io/ToolAnalysisResultSheet/details/PsExec.htm. The EULA registry write is not documented by Microsoft; it is supported only by our sample data (Sysmon 13), so cite the file, not an external source.