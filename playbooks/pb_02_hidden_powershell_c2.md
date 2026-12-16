# PB-02: Hidden Encoded PowerShell with Outbound C2

## Trigger
- Sigma rules: `hidden_encoded_powershell_child.yml`
- Event IDs: Sysmon 1 (process creation), Sysmon 3 (network connection)
- Severity: high

## Initial triage (first 15 minutes)
1. Find Sysmon 1 events where `powershell.exe` has `-w hidden` or `-noni` and `FromBase64String` or `-enc` in the command line. Note the parent process.
2. Check Sysmon 3 for the same process making an outbound connection to a non-standard port, such as 4444. Common Metasploit listener ports are 4444 and 4443.
3. Decide: true positive if an encoded, hidden PowerShell runs with an outbound connection to an unknown host. False positive if it is a known administrative script, verified by the parent and the destination.

## Investigation
1. Decode the encoded command from the child process's command line to see what it runs. Save the decoded text to the case file.
2. Record the account the process ran as. In Case 02, it was NT AUTHORITY\SYSTEM.
3. Identify the parent chain. In Case 02, a hidden launcher started the encoded child. Find out what started the launcher, since the data may not show it.
4. Check the destination IP and port in Sysmon 3, and search other hosts for connections to the same address.
5. Scope check: search all hosts for `powershell.exe` with `-w hidden` and `FromBase64String` in process creation. Match on the pattern, since the payload may differ.

## Containment
- Isolate the host from the network. Keep it powered on, since in-memory payloads are lost on reboot.
- Block the destination IP and port at the perimeter.
- Capture a memory image before any cleanup.

## Eradication and recovery
- Stop the PowerShell process and confirm it is not restarted by a scheduled task or service.
- Rebuild the host if the process ran as SYSTEM and the initial access path is unknown.
- Confirm the detection is quiet after cleanup by re-running the rule on the host's logs.

## Communication
- Notify: the host owner and the security lead.
- Include: the encoded command (decoded), the destination IP and port, the account, and the timeline.
- Escalate if: the destination is external, or the same pattern appears on another host.

## Evidence references
- Case: `cases/case_02_hidden_powershell_c2.md`
- Hunt: `hunts/hunt_02_hidden_powershell_c2.md`
- Test data: `EVTX-ATTACK-SAMPLES/Lateral Movement/LM_sysmon_psexec_smb_meterpreter.evtx`