# Methodology

## Approach
Each detection follows the same cycle: pick a technique, find sample data that shows it, write a Sigma rule, and test the rule on two inputs. The rule must match the attack sample and must not match a benign control. A rule is marked validated only when both tests pass.

## Data sources
- **EVTX-ATTACK-SAMPLES**: Windows event logs (Security, Sysmon, PowerShell) recorded during attack simulations, grouped by ATT&CK tactic.
- **OTRF Security-Datasets (Mordor)**: JSON event records from adversary emulation runs, with flattened fields.
- **Live benign controls**: events generated on a lab machine running routine commands, such as scheduled tasks created and deleted with notepad.exe, and PowerShell script blocks from ordinary admin commands. These were exported and tested the same way as the samples.

## Testing rules
1. Count matching events in the attack file. Expected count is stated in the rule's test note.
2. Count matching events in the benign control. Expected count is zero.
3. Where the file names mislead, read the event content before relying on it. For example, a file named for PsExec contained no PsExec artifacts, and a file named for PowerShell contained no PowerShell events in one case.
4. Record the exact query and counts in the matching hunt or case file.

## Decisions and corrections made during the work
- Mordor's `psh_httplistener` file was first treated as a PowerShell source. It contained Security 1102 and Sysmon events, so it was used only as a negative control for rules where it had no matching events.
- The first T1053.005 negative control ran on the host, where no 4698 events existed, so the zero did not count. It was rerun from an elevated session where the events existed.
- A two-match result for the hidden PowerShell rule was checked against the command lines. Both matches came from one launch chain, so the hunt documents two alerts per incident, not a false positive.
- Timestamps in event XML are UTC. Times in the case files are shown as local time, with the UTC values noted.

## Limitations
- Benign controls are small, so a zero means no match in that sample, not a proven absence of false positives.
- Rules were tested with PowerShell queries against event files. No live SIEM or dashboard was used.
- Some techniques are only partly covered. See `coverage/attack_coverage.md` for the known gaps.