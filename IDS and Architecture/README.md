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



What's covered here

Network isolation (VMware)

vmnet2 new network.png, vmnet3 new network.png — creating the two isolated host-only networks in the Virtual Network Editor
kali new adapter vm2.png, kali adapter to vm2.png — adding Kali's adapter and binding it to VMnet2
win11 new adapter.png, win 11 adapter to vm3 only.png — same process for the Windows target, bound to VMnet3 only (its original bridged adapter removed)
dded 2 adapters in ubuntu.png — Ubuntu given two additional adapters (one per VMnet), on top of its existing bridged adapter for management

Bridging the sensor

ubuntu bridge networking bw kali and win.png — building the br0 kernel bridge joining Ubuntu's two new interfaces, making it sit transparently inline between Kali and the target
target win11 vm network config same subnet.png — static IP configuration on the Windows target, matching Kali's subnet so the bridge stays transparent
target win11 reachable from kali.png — first successful ping across the bridge, confirming traffic physically passes through Ubuntu
win 11firewall rule for ping.png — Windows Firewall rule allowing inbound ICMP, needed before the target would respond to pings/scans

Suricata (IDS)

suricata install.png — installing Suricata via the OISF PPA
changed suricata config as per lab.png — pointing Suricata's af-packet interface at br0 in suricata.yaml
custom rule syn scan detected by suricata.png — custom threshold-based rule (sid:1000001) detecting an nmap -sS scan, confirmed in fast.log
