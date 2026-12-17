# ATT&CK Coverage Matrix

Status key:
- **Covered**: rule tested on attack data and a benign control, with a documented false-positive review
- **Partially Covered**: rule tested, but the control is limited or not run, or some behavior is untested
- **Not Covered**: no tested rule

| Technique | Name | Tactic | Data source | Rule | Status |
|---|---|---|---|---|---|
| T1003.001 | LSASS Memory | Credential Access | Mordor `psh_lsass_memory_dump_comsvcs` (Sysmon 1, 10) | `lsass_access.yml`, `lsass_comsvcs_minidump.yml` | **Validated** |
| T1070.001 | Clear Windows Event Logs | Defense Evasion | EVTX `DE_1102_security_log_cleared` (Security 1102) | `clear_windows_event_logs.yml` | **Validated** |
| T1547.001 | Registry Run Keys / Startup Folder | Persistence | EVTX `persistence_startup_UserShellStartup_Folder_Changed` (Sysmon 13) | `registry_startup_folder_redirect.yml` | **Validated** |
| T1059.001 | PowerShell | Execution | EVTX `phish_windows_credentials_powershell_scriptblockLog_4104` (4104) | `powershell_base64_gzip_scriptblock.yml` | **Validated** (base64/gzip payload; benign control 0 of 20 matches) |
| T1053.005 | Scheduled Task | Persistence | EVTX `temp_scheduled_task_4698_4699`, `LM_ScheduledTask_ATSVC_target_host`, `PrivEsc_SeImpersonatePriv_enabled_back_for_upnp_localsvc_4698` (Security 4698) | `scheduled_task_cmd_temp_output.yml`, `scheduled_task_user_writable_action.yml` | **Validated** (cmd/Temp: 2 matches; user-writable: 1 match; benign control: 10 events, 0 matches) |
| T1021.002 | SMB/Windows Admin Shares | Lateral Movement | EVTX `persist_valid_account_guest_rid_hijack` (Sysmon 13, PSEXESVC service install) | `psexec_service_install.yml` | **Partially Covered**: 1 match on attack data; negative control not run (no Sysmon on test hosts); SMB network traffic not tested |
| T1078 | Valid Accounts | Initial Access | EVTX `persist_valid_account_guest_rid_hijack` (not yet verified) | Not written | Not started |

## Negative controls
- `psh_powershell_httplistener` (Mordor): 67 Sysmon event 10 records, all benign access to svchost, powershell, conhost, and similar processes. Both T1003.001 rules return 0 matches.
- EVTX `de_powershell_execpolicy_changed_sysmon_13` (Defense Evasion): 0 matches for the event log clearing rule.

## Known gaps
- T1059.001: the obfuscated download cradle in the phish file (event 1, ScriptBlock ID fdd51159-9602-40cb-839d-c31039ebbc3a) is not detected by the base64/gzip rule. A separate string-based rule is needed.
- T1053.005: the lateral-movement task file `LM_ScheduledTask_ATSVC_target_host` is not tested. The rule only covers the cmd.exe temp-redirect pattern.
- T1021.002 sample: the same file contains a MSBuild.exe write to the Guest account's SAM key (Users\000001F5). The RID change cannot be confirmed because the Details field is binary. Not covered by a rule.