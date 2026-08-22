# Suricata-Based Network IDS/IPS Deployment

A hands-on lab project where I built a transparent Layer 2 network sensor using **Suricata**, took it from passive detection (IDS) to active traffic blocking (IPS), and validated it against real reconnaissance and authentication traffic in a segmented VMware environment.

This project covers the full lifecycle: designing a network topology that forces traffic through a sensor, deploying Suricata for passive detection, writing and tuning a custom detection rule, validating against real authentication traffic, and converting the sensor to active inline blocking — including diagnosing and resolving a packet-forwarding failure along the way.

---

## Lab Topology

```
                 ┌─────────────────────┐
                 │   Kali (Attacker)    │
                 │   192.168.50.10      │
                 └──────────┬───────────┘
                            │
                       VMnet2 (isolated)
                            │
                 ┌──────────┴───────────┐
                 │   Ubuntu Sensor VM    │
                 │                       │
                 │  ens37 ─┐             │
                 │         ├─ Suricata   │──→ inspects + forwards every packet
                 │  ens38 ─┘             │
                 │                       │
                 │  ens33 (bridged)      │──→ SSH / internet mgmt only
                 └──────────┬───────────┘
                            │
                       VMnet3 (isolated)
                            │
                 ┌──────────┴───────────┐
                 │  Windows 11 (Target)  │
                 │  192.168.50.20        │
                 └───────────────────────┘
```

**Key design decisions:**

- Kali and the Windows target sit on **separate VMware virtual switches** (VMnet2 / VMnet3), so they have no direct path to each other — the only way traffic can cross is through the Ubuntu sensor.
- Both endpoints use IPs from the **same subnet** (`192.168.50.0/24`) even though they're physically on different virtual switches, because the sensor operates at Layer 2. Neither machine has a gateway configured — as far as they know, they're on one flat network.
- A third NIC on Ubuntu (bridged, separate subnet) is used purely for SSH and package installs — it has nothing to do with the traffic path being inspected.

---

## Stage 1 — IDS (Detection Only)

Installed Suricata 8.0.6 via the official OISF PPA, and initially used a Linux kernel bridge (`br0`) joining the two lab-facing NICs so traffic could flow while Suricata passively observed it.

```bash
sudo add-apt-repository ppa:oisf/suricata-stable -y
sudo apt install suricata jq -y
```

```bash
sudo ip link add name br0 type bridge
sudo ip link set ens37 master br0
sudo ip link set ens38 master br0
sudo ip link set br0 up
```

Suricata was pointed at the bridge interface instead of a physical NIC:

```yaml
af-packet:
  - interface: br0
```

At this stage Suricata could see and log everything crossing the bridge, but had no ability to stop any of it — the kernel bridge was doing the actual forwarding underneath it.

**Result:** confirmed working end-to-end with a bidirectional ping test through the bridge, and verified visibility using `eve.json` / `fast.log`.

---

## Stage 2 — Custom Detection Rule

Ran a SYN scan from Kali against the target:

```bash
nmap -sS 192.168.50.20
```

Rather than relying only on default ET Open rules, I wrote a custom rule to detect the scan behavior itself — based on connection *volume/pattern*, not on how the target responds. This matters because a well-defended target might silently drop unsolicited packets, which is exactly the kind of traffic a real scan-detection rule needs to catch regardless of the response.

`/var/lib/suricata/rules/local.rules`
```
alert tcp any any -> $HOME_NET any (msg:"CUSTOM Possible SYN port scan detected"; flags:S; threshold:type both, track by_src, count 20, seconds 10; classtype:attempted-recon; sid:1000001; rev:1;)
```

- `flags:S` — matches the SYN-only packets sent during a scan (first half of a TCP handshake)
- `threshold: count 20, seconds 10` — fires only when the same source sends 20+ SYNs within 10 seconds, which distinguishes a scan from normal traffic

Registered it in `suricata.yaml`:
```yaml
rule-files:
  - suricata.rules
  - local.rules
```

**Result:** the rule fired reliably against repeated scans, confirmed via `fast.log`.

---

## Stage 3 — Real-World Use Case: SMB Authentication

To go beyond synthetic scan traffic, I exposed a real Windows SMB file share and interacted with it from Kali — replicating one of the most common things a network sensor watches for in an actual organization.

```bash
nmap -p 445 192.168.50.20          # confirm SMB is reachable
smbclient -L 192.168.50.20 -N      # anonymous listing — rejected (secure default)
smbclient -L 192.168.50.20 -U win  # authenticated listing — succeeded
smbclient //192.168.50.20/ShareTest -U win
```

This produced a full, real NTLM authentication exchange — negotiate, challenge, and auth — which Suricata's built-in ET Open ruleset detected without any custom rule:

```
ET INFO NTLM Session Setup Request - Negotiate
ET INFO NTLMv1 Session Setup Response - Challenge
ET INFO NTLM Session Setup Request - Auth
```

**Finding worth noting:** anonymous SMB enumeration was correctly rejected by the target (`NT_STATUS_ACCESS_DENIED`) — a good example of host-level hardening being visible and confirmable through sensor logs, even when the attempt itself doesn't succeed.

---

## Stage 4 — IPS (Active Prevention)

This is where the project moved from "watching" to "stopping."

### Why this needed a different architecture

In Stage 1–3, the **Linux kernel** was doing the actual packet forwarding via `br0` — Suricata only ever saw a copy. To actually block traffic, Suricata itself had to become the thing forwarding packets, so it could choose *not* to forward the bad ones.

```bash
# remove the kernel bridge — Suricata takes over forwarding duty
sudo ip link set ens37 nomaster
sudo ip link set ens38 nomaster
sudo ip link delete br0
```

New `af-packet` config, running Suricata in true inline mode:

```yaml
af-packet:
  - interface: ens37
    threads: auto
    cluster-id: 99
    cluster-type: cluster_flow
    defrag: no
    use-mmap: yes
    buffer-size: 64535
    copy-mode: ips
    copy-iface: ens38
  - interface: ens38
    threads: auto
    cluster-id: 100
    cluster-type: cluster_flow
    defrag: no
    use-mmap: yes
    buffer-size: 64535
    copy-mode: ips
    copy-iface: ens37
```

The custom rule was switched from `alert` to `drop` — the keyword that tells inline Suricata to actually discard a matching packet instead of just logging it:

```
drop tcp any any -> $HOME_NET any (msg:"CUSTOM Possible SYN port scan detected - BLOCKED"; flags:S; threshold:type both, track by_src, count 20, seconds 10; classtype:attempted-recon; sid:1000001; rev:2;)
```

### Debugging a broken inline path

After switching to inline mode, basic connectivity broke — `ping` between Kali and the target failed entirely. Isolated the issue methodically rather than guessing:

| Check | Command | Finding |
|---|---|---|
| Is the ARP request reaching the sensor at all? | `tcpdump -i ens37 arp` | Yes — request arrives fine |
| Is it being forwarded to the other side? | `tcpdump -i ens38 arp` | No reply seen initially |
| Is this a driver/offload issue? | `ethtool -i ens37` | Driver is `e1000` — ruled out common vmxnet3 issues |
| Is Suricata actually receiving packets? | `jq` on `eve.json` capture stats | Confirmed — packets were arriving |
| Is inline mode even active? | `ps aux \| grep suricata` | Confirmed `--af-packet` mode running correctly |

Cross-referenced with Suricata's own IPS documentation and known community bug reports for af-packet inline mode, and applied the settings recommended for reliable inline packet copying: `defrag: no`, `use-mmap: yes`, `buffer-size: 64535`. After reapplying config and retesting, ARP began forwarding correctly and connectivity was restored — now flowing *through* Suricata's own forwarding logic rather than the kernel's.

### Final validation

```bash
ping -c 3 192.168.50.20                        # legitimate traffic — passes cleanly
nmap -sS 192.168.50.20                          # scan — dropped after threshold
smbclient //192.168.50.20/ShareTest -U win      # legitimate authenticated access — passes
```

`fast.log` output confirming active blocking:
```
[Drop] [**] [1:1000001:2] CUSTOM Possible SYN port scan detected - BLOCKED [**]
[Classification: Attempted Information Leak] [Priority: 2] {TCP} 192.168.50.10:64514 -> 192.168.50.20:199
```

Legitimate ping and SMB traffic continued to pass through unaffected — confirming the rule targets scan *behavior* specifically, not all traffic from that host.

---

## Summary

| Stage | Outcome |
|---|---|
| Network design | Two isolated VMware segments joined only through a Layer 2 sensor |
| IDS | Suricata installed, visible, logging real traffic (`eve.json`, `fast.log`) |
| Custom detection | Threshold-based rule for SYN scan recon, independent of target response |
| Real-world case | ET Open rules detecting live SMB/NTLM authentication traffic |
| IPS | Suricata converted to inline `af-packet` forwarding, actively drops malicious traffic |
| Validation | Legitimate traffic (ping, SMB) unaffected; malicious traffic (scan) blocked |

**Tools used:** Suricata 8.0.6, VMware Workstation, Kali Linux, Windows 11, Wireshark/tcpdump, custom Suricata rule syntax, ET Open ruleset.

---

## Screenshots

- `/network-and-ids/` — VMware network configuration, bridge setup, initial IDS detection
- `/ips-and-tuning/` — inline mode configuration, troubleshooting steps, final blocking test
