# Presentation Outline

Target length: about 12 slides, 15 minutes. Each slide states one point and shows its evidence on the slide.

1. **Title.** Cyberion ThreatShield: detection engineering and threat hunting. Name, date.
2. **Problem.** Attackers hide in normal Windows activity. Analysts need rules that catch them and documentation that proves they work.
3. **Method.** Pick a technique, find sample data, write a Sigma rule, test it on an attack sample and a benign control. A rule counts as validated only when both tests pass. Show the test command on the slide.
4. **Results at a glance.** 15 alerting rules, 3 correlations, 2 hunts, 2 cases, 3 playbooks, 20 techniques assessed. Source: README and coverage matrix.
5. **Case 01: SYSTEM scheduled task.** Timeline: task created and deleted in the same second, running `cmd.exe` to write `tasklist` output to Temp. Evidence: Security 4698 and 4699, Administrator account. Rule: `scheduled_task_cmd_temp_output`. Closure: true positive.
6. **Case 02: hidden encoded PowerShell with C2.** Timeline: launcher and encoded child at 01:56:52, connection to 10.0.2.19 port 4444 at 01:56:54, as SYSTEM. Rule: `hidden_powershell_then_port_4444` (correlation). Closure: true positive.
7. **Hunts.** Hunt 01 found three SYSTEM tasks; the first rule missed one, which led to the user-writable rule. Hunt 02 found the C2 chain. Show the negative results too.
8. **Tuning.** Two passes: the hidden-PowerShell launcher (excluded, trade-off recorded), and the Defender false positive (excluded by path and MpCmdRun, trade-off recorded). Show one before and after count.
9. **Coverage.** Matrix summary: Covered, Partially Covered, Not Covered counts. Name the gaps honestly: obfuscated download cradle, T1021.002 network side, controls that are limited or not run.
10. **Response.** Three playbooks, with the first-15-minute triage step for each.
11. **Limits.** Small benign controls, no live SIEM or dashboard, lab-generated data where stated.
12. **Next steps.** Larger benign data, close the cradle gap, verify the remaining citations, and build a dashboard if the work continues.

Speaker notes: for slides 5 and 6, read the timeline in order and point to the event ID on the slide. Say what the rule catches and what it doesn't.