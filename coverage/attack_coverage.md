# ATT&CK Coverage Matrix

Status key:
- **Covered**: rule tested on attack data and a benign control, with a documented false-positive review
- **Partially Covered**: rule tested, but the control is limited or not run, or some behavior is untested
- **Not Covered**: no tested rule

| Technique | Name | Tactic | Data source | Rule(s) | PRD status | Note |
|---|---|---|---|---|---|---|
| T1003.001 | LSASS Memory | Credential Access | Mordor `psh_lsass_memory_dump_comsvcs` | `lsass_access`, `lsass_comsvcs_minidump`, `lsass_dump_then_lsass_access` | Covered | Control: 67 Sysmon 10 events, 0 matches |
| T1070.001 | Clear Windows Event Logs | Defense Evasion | EVTX `DE_1102_security_log_cleared` | `clear_windows_event_logs` | Covered | Control: EVTX `de_powershell_execpolicy_changed_sysmon_13` |
| T1547.001 | Registry Run Keys / Startup Folder | Persistence | EVTX `persistence_startup_UserShellStartup_Folder_Changed` | `registry_startup_folder_redirect` | Covered | Control limited (0 of 15 Sysmon 13 events) |
| T1059.001 | PowerShell | Execution | EVTX `phish_windows_credentials_powershell_scriptblockLog_4104` | `powershell_base64_gzip_scriptblock`, `hidden_encoded_powershell_child`, `hidden_powershell_then_port_4444` | Partially Covered | Obfuscated download cradle not detected (known gap) |
| T1053.005 | Scheduled Task | Persistence | EVTX `temp_scheduled_task_4698_4699`, `PrivEsc_SeImpersonatePriv...`, `LM_ScheduledTask_ATSVC` | `scheduled_task_cmd_temp_output`, `scheduled_task_user_writable_action`, `scheduled_task_create_then_delete_temp` | Covered | Defender false positive tuned (pass 2) |
| T1218.011 | Rundll32 | Defense Evasion | EVTX `rundll32_cmd_schtask` | `rundll32_user_writable_dll` | Covered | Control limited; DATAUS~1.DLL event without a path is missed |
| T1112 | Modify Registry | Defense Evasion | EVTX `persist_valid_account_guest_rid_hijack` (Sysmon 13) | `registry_sam_account_write` | Partially Covered | Control limited (15 events); no tuning pass |
| T1021.002 | SMB/Windows Admin Shares | Lateral Movement | EVTX `persist_valid_account_guest_rid_hijack` (PSEXESVC install) | `psexec_service_install` | Partially Covered | Negative control not run (no Sysmon on test hosts) |
| T1569.002 | Service Execution | Execution | EVTX `persist_valid_account_guest_rid_hijack` (PsExec EULA, service) | `psexec_eula_accepted`, `psexec_service_install` | Partially Covered | Tag to verify against MITRE page |
| T1078 | Valid Accounts | Initial Access | EVTX `persist_valid_account_guest_rid_hijack` | None | Not Covered | Sample does not show a RID change |
| T1071.001 | Web Protocols | Command and Control | EVTX `LM_sysmon_psexec_smb_meterpreter` | `hidden_powershell_then_port_4444` (hunt 02) | Partially Covered | No benign control for network side |
| T1571 | Non-Standard Port | Command and Control | EVTX `LM_sysmon_psexec_smb_meterpreter` (event 3, port 4444) | `network_powershell_port_4444` (base rule only) | Partially Covered | Base rule does not alert alone |
| T1057 | Process Discovery | Discovery | EVTX `temp_scheduled_task_4698_4699` (tasklist in arguments) | None | Not Covered | Seen in task arguments only |
| T1027 | Obfuscated Files or Information | Defense Evasion | EVTX `phish_windows_credentials_powershell_scriptblockLog_4104` | None | Not Covered | Known gap, not tested |
| T1105 | Ingress Tool Transfer | Command and Control | EVTX `phish_windows_credentials_powershell_scriptblockLog_4104` | None | Not Covered | Download cradle is a known gap |
| T1543.003 | Windows Service | Persistence | EVTX `persist_valid_account_guest_rid_hijack` (PSEXESVC) | None | Not Covered | Service creation seen; no separate rule |
| T1036 | Masquerading | Defense Evasion | None reviewed | None | Not Covered | No sample reviewed yet |
| T1055 | Process Injection | Defense Evasion | None reviewed | None | Not Covered | No sample reviewed yet |
| T1562.001 | Impair Defenses: Disable or Modify Tools | Defense Evasion | None reviewed | None | Not Covered | No sample reviewed yet |
| T1087 | Account Discovery | Discovery | None reviewed | None | Not Covered | No sample reviewed yet |

## Negative controls
- `psh_powershell_httplistener` (Mordor): 67 Sysmon event 10 records, all benign access to svchost, powershell, conhost, and similar processes. Both T1003.001 rules return 0 matches.
- EVTX `de_powershell_execpolicy_changed_sysmon_13` (Defense Evasion): 0 matches for the event log clearing rule.

## Known gaps
- T1059.001: the obfuscated download cradle in the phish file (event 1, ScriptBlock ID fdd51159-9602-40cb-839d-c31039ebbc3a) is not detected by the base64/gzip rule. A separate string-based rule is needed.
- T1053.005: the lateral-movement task file `LM_ScheduledTask_ATSVC_target_host` is not tested. The rule only covers the cmd.exe temp-redirect pattern.
- T1021.002 sample: the same file contains a MSBuild.exe write to the Guest account's SAM key (Users\000001F5). The RID change cannot be confirmed because the Details field is binary. Not covered by a rule.