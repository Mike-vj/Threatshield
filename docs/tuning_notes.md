# Tuning Notes

## Tuning pass 1: hidden_encoded_powershell_child.yml
- Observed false positive: the attack file matched 2 events, the outer launcher and the encoded child, both from one attack chain.
- Change: added a filter excluding command lines containing IntPtr::Size (the launcher's architecture check).
- Trade-off: the launcher is no longer alerted. The encoded child is still alerted, and it carries the payload.
- After tuning: 1 match on the attack file, 0 on the Mordor control (limited).