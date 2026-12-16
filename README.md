# Cyberion ThreatShield

A detection engineering and threat hunting project. It contains Sigma detection rules mapped to MITRE ATT&CK, two threat hunts, two incident case reports, three incident response playbooks, and an ATT&CK coverage matrix. Every rule is tested against public attack data and a benign control.

## Validated techniques

| Technique | Name | Rule(s) | Attack test | Benign control |
|---|---|---|---|---|
| T1003.001 | LSASS Memory | `lsass_access.yml`, `lsass_comsvcs_minidump.yml` | 2 and 1 matches | 0 matches (Mordor `psh_httplistener`) |
| T1547.001 | Startup Folder Redirect | `registry_startup_folder_redirect.yml` | 1 match | 0 matches |
| T1070.001 | Clear Windows Event Logs | `clear_windows_event_logs.yml` | 1 match | 0 matches (EVTX `de_powershell_execpolicy_changed_sysmon_13`) |
| T1059.001 | PowerShell | `powershell_base64_gzip_scriptblock.yml` | 1 match | 0 of 20 events (live VM script blocks) |
| T1053.005 | Scheduled Task | `scheduled_task_cmd_temp_output.yml`, `scheduled_task_user_writable_action.yml` | 2 and 1 matches | 0 matches of 10 events (live host and VM) |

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