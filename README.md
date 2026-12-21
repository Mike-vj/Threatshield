# Cyberion ThreatShield

A detection engineering and threat hunting project. It contains Sigma detection rules mapped to MITRE ATT&CK, two threat hunts, two incident case reports, three incident response playbooks, and an ATT&CK coverage matrix. Every rule is tested against public attack data and a benign control.

## Validated techniques

## Covered techniques (rule, attack test, benign control)

| Technique | Name | Rule(s) | Attack test | Benign control |
|---|---|---|---|---|
| T1003.001 | LSASS Memory | `lsass_access`, `lsass_comsvcs_minidump`, `lsass_dump_then_lsass_access` | 2, 1, and 2 chains | 0 matches (Mordor `psh_httplistener`, limited) |
| T1547.001 | Startup Folder Redirect | `registry_startup_folder_redirect` | 1 match | 0 of 15 Sysmon 13 events (limited) |
| T1070.001 | Clear Windows Event Logs | `clear_windows_event_logs` | 1 match | 0 matches (tuned in pass 3) |
| T1053.005 | Scheduled Task | `scheduled_task_cmd_temp_output`, `scheduled_task_user_writable_action`, `scheduled_task_create_then_delete_temp` | 2, 1, and timing 0.03 s | 0 of 10 live events; Defender excluded (pass 2) |
| T1218.011 | Rundll32 | `rundll32_user_writable_dll` | 3 matches | 0 matches (Mordor `psh_httplistener`, limited) |

## Partially covered

| Technique | Name | Rule(s) | Limit |
|---|---|---|---|
| T1059.001 | PowerShell | `powershell_base64_gzip_scriptblock`, `hidden_encoded_powershell_child`, `hidden_powershell_then_port_4444` | Obfuscated download cradle not detected |
| T1112 | Modify Registry | `registry_sam_account_write` | Control limited; no tuning on it yet |
| T1021.002 | SMB/Windows Admin Shares | `psexec_service_install` | Negative control not run (no Sysmon on test hosts) |
| T1569.002 | Service Execution | `psexec_eula_accepted` | Usage indicator, not a technique on its own |
| T1071.001 | Web Protocols | `hidden_powershell_then_port_4444` | No benign network control |
| T1571 | Non-Standard Port | `network_powershell_port_4444` (base rule only) | Does not alert alone |

See `coverage/attack_coverage.md` for the full matrix, including techniques not yet covered and known gaps.

## Folder layout

- `rules/sigma/`: detection rules in Sigma YAML
- `hunts/`: hypothesis-driven hunts, with queries, findings, and conclusions
- `cases/`: incident case reports with timelines and ATT&CK mapping
- `playbooks/`: response steps for each validated detection
- `coverage/`: ATT&CK coverage matrix and known gaps
- `datasets/`: data dictionary for the sample event sources
- `data/raw/`: downloaded sample data (not committed; see below)

## Reproducing the tests

1. Clone the sample sets into `data/raw/`:
   - `git clone --depth 1 https://github.com/sbousseaden/EVTX-ATTACK-SAMPLES.git`
   - `git clone --depth 1 https://github.com/OTRF/Security-Datasets.git mordor-src`
2. Run each rule's test query listed in the matching hunt or case file.
3. An attack test passes when the expected match count is reached. A benign control passes when the count is zero.

## Limitations

- All testing uses public sample data and a small lab. No production environment was tested.
- Benign controls are small. The Mordor control for process creation has 3 events, and the live controls have 10 to 20 events. A zero means no match in that sample, not a proven absence of false positives.
- The obfuscated PowerShell download cradle, the ATSVC lateral-movement scheduled task, and T1021.002 SMB lateral movement are not covered by a validated rule. See the known gaps in the coverage matrix.
- A dashboard and database platform, described in the project brief, have not been built. Detections were tested with PowerShell queries against the event files.