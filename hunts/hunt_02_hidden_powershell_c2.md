# Hunt 02: Hidden Encoded PowerShell with Outbound C2 (T1059.001, T1071)

## Hypothesis
A hidden, encoded PowerShell process, often running as SYSTEM, makes an outbound connection to a non-standard port (here 4444), indicating a reverse shell or Meterpreter stager.

## Data
EVTX `LM_sysmon_psexec_smb_meterpreter` (Sysmon 1, 3, 10, 13, 18). Filename suggests PsExec, but the file contains no PsExec artifacts (pipe is \ntsvcs, not \PSEXESVC).

## Findings
- Event 1: powershell.exe (parent: powershell.exe launcher with -noni -nop -w hidden) runs an encoded child with -w hidden and FromBase64String, as NT AUTHORITY\SYSTEM.
- Event 3: powershell.exe (SYSTEM) connects from 10.0.2.18 to 10.0.2.19:4444 over TCP.
- Event 3: System (PID 4) connects from port 445 to 10.0.2.19:33801 (SMB reply traffic, supporting only).

## Coverage check
- Rule `hidden_encoded_powershell_child.yml`: 2 matches in the attack file, both from one chain: the outer launcher (its arguments contain the encoded payload) and the encoded child.

## Negative control
- Mordor `psh_webserver`: 0 matches of 3 process-creation (event 1) records. Limited control, since the file has few process-creation events.

## Known gaps
- Port 4444 is the default Metasploit listener and is not a complete indicator. A network rule on powershell.exe outbound connections would be needed for broader coverage.
- T1021.002 is not validated here: the SMB evidence is reply traffic only.

## Conclusion
Rule validated as detecting the launch chain. It flags both the launcher and the child, so one incident produces two alerts. Analysts should treat them as a single incident.