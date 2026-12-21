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

The PRD asks for context from published threat intelligence. Before this section is final, verify and cite:
- Metasploit's default listener port (4444) on the Metasploit project documentation
- The comsvcs.dll MiniDump method on the LOLBAS project entry for rundll32
- PsExec's service and EULA behavior on the Sysinternals documentation

Record the page title and date for each citation. Do not cite a source you haven't opened.