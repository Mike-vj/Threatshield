# Case 02: Hidden Encoded PowerShell Launcher with Outbound Connection to 10.0.2.19:4444

## Summary
A hidden, encoded PowerShell launcher ran as NT AUTHORITY\SYSTEM on host IEWIN7 (10.0.2.18) and started a child PowerShell that decoded and ran a base64/gzip payload. The same process opened an outbound TCP connection to 10.0.2.19 on port 4444.

## Timeline
| TimeCreated (local) | Sysmon ID | Process | Detail |
|---|---|---|---|
| 01-05-2019 01:56:52 | 1 | cmd.exe | Parent of launcher chain |
| 01-05-2019 01:56:52 | 1 | powershell.exe (launcher) | -noni -nop -w hidden -c, decodes base64/gzip payload |
| 01-05-2019 01:56:52 | 1 | powershell.exe (child) | -noni -nop -w hidden -c, decodes FromBase64String and GzipStream |
| 01-05-2019 01:56:53 | 3 | System (PID 4) | TCP 10.0.2.18:445 to 10.0.2.19:33801 (SMB reply traffic) |
| 01-05-2019 01:56:54 | 3 | powershell.exe (SYSTEM) | TCP 10.0.2.18 to 10.0.2.19:4444 |

## Evidence
- Event 1 (launcher): command line includes if([IntPtr]::Size -eq 4) and selects 32- or 64-bit powershell.exe before launching the child
- Event 1 (child): base64 payload decompressed with GzipStream
- Event 3: outbound connection on port 4444, default Metasploit listener port
- Event 18 (PipeName \ntsvcs): standard Service Control Manager pipe, not PsExec

## ATT&CK mapping
- T1059.001 PowerShell (hidden, encoded launch)
- T1071 Application Layer Protocol / T1571 Non-Standard Port (C2 on 4444)
- T1027 Obfuscated Files or Information (base64/gzip payload)

## Root cause
The data does not show how the launcher was started. It ran as SYSTEM, so the initial access path is unknown.

## Impact
A SYSTEM-level process reached out to a remote listener. The payload was staged in memory and not written to disk in the events we have.

## Detection
- hidden_encoded_powershell_child.yml: 2 matches in this file, both from the same chain (launcher and child)
- Mordor psh_webserver control: 0 matches of 3 process-creation events

## Closure
True positive. Isolate IEWIN7, capture memory, search for connections to 10.0.2.19:4444 across the network, and check for other hosts running the same launcher pattern.