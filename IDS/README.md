# Network setup & IDS detection

Screenshots covering the initial lab build: isolating Kali and the Windows target onto separate VMware networks, bridging them through the Ubuntu sensor, and getting Suricata running in passive detection (IDS) mode.

## What's covered here

- VMware Virtual Network Editor — creating two isolated host-only networks (VMnet2, VMnet3)
- Network adapter configuration for each VM (Kali, Ubuntu, Windows target)
- Ubuntu sensor with a Linux kernel bridge (`br0`) joining the two lab interfaces
- Suricata installed and pointed at `br0`
- First confirmed detections — SMB/NTLM authentication traffic caught by ET Open rules, and a custom SYN-scan rule (`sid:1000001`) written and validated against `nmap -sS`

## Topology at this stage

```
Kali (192.168.50.10) ── VMnet2 ── Ubuntu (br0 bridge, Suricata reads it) ── VMnet3 ── Windows target (192.168.50.20)
```

At this point Suricata is purely observational — the kernel bridge does the actual packet forwarding, and Suricata only sees a copy. It can alert on traffic, but has no ability to block anything yet. That capability is added in the IPS stage (see the second folder).
