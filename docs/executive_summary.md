# Executive Summary: Cyberion ThreatShield

## Purpose
ThreatShield is a detection engineering project. It builds rules that spot attacker behavior in Windows event logs, then tests each rule on known attack data and on normal activity, to confirm it catches the attack without flagging routine work.

## What was delivered
- Five techniques fully covered, each with a detection rule, an attack test, and a benign control. Six more are partially covered, with the remaining gaps stated in the coverage matrix.
- Two threat hunts that search historical event data for patterns the rules might miss.
- Two incident case reports showing how a detection becomes an investigation, with timelines and closure decisions.
- Three incident response playbooks that tell an analyst what to do when each detection fires.
- A coverage matrix showing what is validated, what is partly covered, and what is not yet tested.

## Key findings
- **Scheduled tasks used for SYSTEM-level activity.** An Administrator-created task ran a discovery command as SYSTEM and wrote its output to a temp folder. The task was created and deleted within the same second. A second sample ran a privilege-escalation tool from a public user folder.
- **Hidden, encoded PowerShell with an outbound connection.** A hidden PowerShell process ran as SYSTEM and connected to a remote host on port 4444, the default port for a common penetration-testing listener.
- **Credential dumping through a built-in Windows feature.** A process used a legitimate system DLL to read the memory of the credential service (LSASS) and write a dump file. Such dumps can expose passwords.

## Confidence and limits
- Each validated rule catches its attack sample and produced no matches on the normal-activity control. The controls are small, so the absence of false positives in a larger environment is not proven.
- Several attack techniques are not covered: an obfuscated PowerShell download cradle, a remote scheduled-task creation path, and SMB-based lateral movement.
- The project did not build a live dashboard or database. Results come from scripted queries against sample files.

## Recommended next steps
1. Test the rules against a larger, benign production-like log set before deployment.
2. Close the known gaps, starting with the obfuscated PowerShell cradle, which is the most common of the three in real incidents.
3. Turn the rules and playbooks into a monitored dashboard, if the project continues beyond this course.