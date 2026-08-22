# Final validation — IPS blocking confirmed

The last stage of the project: a clean end-to-end test proving the finished sensor does exactly what an IPS is supposed to do — block malicious traffic while leaving legitimate traffic alone. This is the "prevention" half of the project's core claim: **traffic → detection → analysis → rule tuning → validation → prevention.**

## What was tested

With Suricata running fully inline (`af-packet`, `copy-mode: ips`, no kernel bridge involved), three things were run back to back against the same sensor:

1. A `SYN` port scan from Kali (`nmap -sS`) — traffic the custom rule is designed to catch
2. An authenticated SMB session (`smbclient`) — real, legitimate traffic
3. A basic `ping` — the simplest possible legitimate traffic

The point of running all three together is that a working IPS has to do two things correctly, not just one: it has to **stop the bad thing**, and it has to **not stop the normal things**. An IPS that blocks everything isn't useful — it has to be selective.

## What actually happens in `fast.log`

When the scan runs, Suricata matches it against the custom rule and logs a `[Drop]` action — the packet is discarded before it ever reaches the Windows target. This is different from the earlier IDS stage, where the same rule (`alert` instead of `drop`) would have logged the exact same match but let the packet through regardless.

When the ping and SMB session run, no drop rule matches them, so Suricata simply forwards them through — same as it does with every other packet — and they complete normally on the other side.

## Screenshots

- **`ips fast log pass.png`** — `fast.log` showing the SMB/NTLM authentication traffic logged normally, with no drop action — confirming legitimate traffic is inspected and passed through, not blocked
- **`nmap scan blocked.png`** — the SYN scan from Kali, now visibly failing/timing out at the network level (not just filtered by the target) because Suricata is discarding the SYN packets before they arrive
- **`real traffic passed(smb and ping).png`** — ping and the authenticated SMB session both completing successfully in the same window, confirming the drop rule is scoped to the scan pattern specifically and isn't blocking traffic indiscriminately

## Why this matters

This is the check most home-lab IPS setups skip, and it's the one that actually proves the system works: it's easy to write a rule that blocks *something*, but proving it blocks *only the right thing* is what separates a working IPS from a rule that happens to break the network. This final test is the evidence that the sensor is doing selective, targeted prevention — not just indiscriminately dropping traffic.
