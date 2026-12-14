# ATT&CK Coverage Matrix

Status key:
- **Validated**: rule written, tested against attack data, and negative-tested against benign data
- **Data identified**: telemetry found in a dataset, rule not yet written or tested
- **Not started**: no data or rule yet

| Technique | Name | Tactic | Data source | Rule | Status |
|---|---|---|---|---|---|
| T1003.001 | LSASS Memory | Credential Access | Mordor `psh_lsass_memory_dump_comsvcs` (Sysmon 1, 10) | `lsass_access.yml`, `lsass_comsvcs_minidump.yml` | **Validated** |
| T1070.001 | Clear Windows Event Logs | Defense Evasion | Mordor `psh_powershell_httplistener` (Security 1102) | Not written | Data identified |
| T1547.001 | Registry Run Keys / Startup Folder | Persistence | EVTX `persistence_startup_UserShellStartup_Folder_Changed` (Sysmon 13) | `registry_startup_folder_redirect.yml` | **Validated** |
| T1547.001 | Registry Run Keys / Startup Folder | Persistence | EVTX `persistence_startup_UserShellStartup_Folder_Changed` (Sysmon 13) | Not written | Data identified |
| T1059.001 | PowerShell | Execution | EVTX/Mordor execution sample (not yet confirmed) | Not written | Not started |
| T1053.005 | Scheduled Task | Persistence | Not yet located | Not written | Not started |
| T1021.002 | SMB/Windows Admin Shares | Lateral Movement | Not yet located | Not written | Not started |
| T1078 | Valid Accounts | Initial Access | EVTX `persist_valid_account_guest_rid_hijack` (not yet verified) | Not written | Not started |

## Negative controls
- `psh_powershell_httplistener` (Mordor): 67 Sysmon event 10 records, all benign access to svchost, powershell, conhost, and similar processes. Both T1003.001 rules return 0 matches.