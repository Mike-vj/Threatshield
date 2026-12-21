# Severity Rationale

Each rule's `level` field is set using three questions:
1. **Impact:** what an attacker gains if the behavior is real (SYSTEM, credential exposure, persistence, or only discovery).
2. **Fidelity:** how rarely benign activity matches, based on the false-positive review and controls.
3. **Confidence in validation:** whether the rule passed both an attack test and a benign control, or only one of them.

Levels follow the Sigma scale: informational, low, medium, high, critical.

## Alerting rules (15)

| Rule | Level | Impact | Fidelity | Validation | Rationale |
|---|---|---|---|---|---|
| lsass_comsvcs_minidump | critical | Credential exposure | High (command-line pattern is specific) | Attack 1, control limited | Credential dumping gives the attacker reusable passwords and hashes. The comsvcs MiniDump pattern is rare in normal use. |
| lsass_dump_then_lsass_access | critical | Credential exposure | High (two events, same process) | Attack 2 chains, control limited | Correlation of the dump process with its LSASS read. Confirms the dump, not just the tool. |
| lsass_access | high | Credential exposure | Medium (security tools also read LSASS) | Attack 2 matches, control limited | Read access to LSASS is high impact, but EDR and debuggers do the same, so it is one step below critical. |
| hidden_powershell_then_port_4444 | critical | SYSTEM-level C2 | Medium-high (port 4444 is specific to one tool) | Attack 1 chain, control not run | A SYSTEM process connecting out on a listener port with hidden, encoded PowerShell is a live command channel. Critical because the control is not yet tested. |
| hidden_encoded_powershell_child | high | Payload execution | Medium (admin scripts use -enc) | Attack 1 (2 matches, one chain), control 0 of 3 | Hidden, encoded PowerShell runs a payload. Kept at high, not critical, because the child process alone does not prove network access. |
| powershell_base64_gzip_scriptblock | high | Payload execution | Medium (unpacking tools use gzip) | Attack 1, benign control 0 of 20 | Decoded and decompressed script blocks are a strong sign of a staged payload. High, since the obfuscated cradle is a known gap. |
| scheduled_task_create_then_delete_temp | high | Persistence or discovery as SYSTEM | Medium (installers create short-lived tasks) | Timing confirmed (0.03 s) | Creation and deletion in one second matches a one-time run as SYSTEM. High, not critical, because the same pattern can come from software. |
| scheduled_task_cmd_temp_output | high | Discovery as SYSTEM | Medium | Attack 2 matches, control 0 of 10 | SYSTEM task writing command output to Temp is a clear attacker pattern, but rare admin tools can do the same. |
| scheduled_task_user_writable_action | high | SYSTEM execution of a user-writable binary | Medium-high after pass 2 (Defender excluded) | Attack 1, control 0 after tuning | A SYSTEM task running a binary from a user-writable folder can escalate privileges. Tuned to exclude Defender. |
| psexec_service_install | high | Remote execution, lateral movement | Medium (admins use PsExec) | Attack 1, control not run | Remote command execution over SMB is high impact. Kept at high because legitimate admin use is common, and the control is not yet tested. |
| registry_sam_account_write | high | Account privilege change | High (few tools write SAM) | Attack 1, control 0 of 15 | A non-system process writing to the account database can change account rights. Specific, but the control is limited. |
| registry_startup_folder_redirect | high | Persistence at logon | Medium-high (folder redirection is rare outside managed setups) | Attack 1, control 0 of 15 | A logon persistence path pointing outside AppData. Redirection by admins is the main false positive. |
| clear_windows_event_logs | high | Defense evasion | High (event 1102 is rare) | Attack 1, control 0 | Clearing the Security log removes evidence. Admins do sometimes clear logs, so it is high rather than critical. |
| rundll32_user_writable_dll | high | Defense evasion, code execution | Medium (installers load helper DLLs) | Attack 3 matches, control 0 | rundll32 loading a DLL from a user path is a common proxy-execution pattern. The short-name gap (DATAUS~1.DLL) is recorded. |
| psexec_eula_accepted | medium | Indicator that PsExec was run | Low-medium (admins accept the EULA legitimately) | Attack 1, control limited | Shows that PsExec was used, not that it was used maliciously. Medium, since it is a usage artifact, not an action. |

## Base and correlation rules that do not alert alone

- `scheduled_task_deleted_base` and `network_powershell_port_4444`: informational. They feed correlations and are not alerted on their own.

## Notes

- Levels were set before the full benign controls were available. When a control is run later, review the level and record any change here.
- Critical is reserved for credential exposure and confirmed SYSTEM command channels. Nothing in the set is critical without a chain of two events.