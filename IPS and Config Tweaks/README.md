# IPS conversion, troubleshooting & final validation

Screenshots covering the move from passive detection (IDS) to active blocking (IPS) — converting Suricata from a passive observer on a kernel bridge into the thing actually forwarding traffic, then debugging a connectivity break this caused, and validating that the finished sensor blocks malicious traffic while leaving legitimate traffic untouched.

## What changed, and why

In the IDS stage, a Linux kernel bridge (`br0`) did the real work of forwarding packets between Kali and the Windows target — Suricata only ever read a copy of what crossed it. That's enough to detect and log, but gives Suricata no power to stop anything.

To get real blocking, Suricata had to become the forwarder itself. This meant:

1. Removing the kernel bridge (`br0`) entirely
2. Reconfiguring Suricata's `af-packet` section to run in inline mode — receiving on one interface (`ens37`) and forwarding out the other (`ens38`), and vice versa, with `copy-mode: ips`
3. Switching the custom detection rule from `alert` to `drop`, so a matching packet is discarded instead of just logged

This is a genuine architecture change, not a config toggle — the kernel is no longer involved in forwarding at all; every packet's fate is now decided by Suricata.

## Troubleshooting: connectivity broke after switching to inline mode

After removing the bridge and switching to `copy-mode: ips`, basic connectivity (`ping`) between Kali and the target failed. This wasn't a rule blocking anything — nothing should have been dropping a single ping — so it pointed to a forwarding problem in the new inline setup itself.

Diagnosed methodically:
- Confirmed ARP requests were reaching the sensor's first interface but not arriving on the second, using `tcpdump` on both `ens37` and `ens38`
- Ruled out a driver/offload issue (`ethtool -i` confirmed a standard `e1000` driver, not a known-problematic vmxnet3 setup)
- Confirmed Suricata was genuinely running in `--af-packet` inline mode and receiving packets (via `eve.json` capture stats)
- Cross-referenced Suricata's own IPS documentation and applied the recommended inline-mode settings (`defrag: no`, `use-mmap: yes`, `buffer-size: 64535`) that weren't present in the initial config

After reapplying the corrected config, ARP began forwarding correctly and connectivity was restored — this time via Suricata's own forwarding path rather than the kernel's.

## Screenshots

- **`suricata yaml for ips(network architecture change).png`** — the reconfigured `af-packet` section: `copy-mode: ips`, paired `copy-iface`, and the inline-mode tuning settings, replacing the old single-interface `br0` config
- **`ping failed before and suceess afterwards from kali'.png`** — connectivity broken immediately after the bridge was removed, then restored once Suricata's inline forwarding was correctly configured
- **`checking arp response using tcp dump.png`** — `tcpdump` on the sensor's two interfaces, used to confirm ARP requests were arriving but not being relayed, pinpointing where the forwarding path was breaking
- **`general traffic also failing like ping that shoulndt trigger rule.png`** — confirms the outage was a forwarding-path issue, not the detection rule misfiring against harmless traffic
- **`nmap ss scan to win11.png`** — re-running the SYN scan against the target once the inline sensor was stable, to trigger the custom rule under real IPS conditions
- **`custom drop rule for syn scans suricata ips working.png`** — final result: `fast.log` showing the custom rule firing with a `[Drop]` action, confirming Suricata is actively discarding the scan traffic rather than just alerting on it

## Result

With the sensor running fully inline:
- Legitimate traffic (ping, authenticated SMB access) passes through unaffected
- A SYN scan matching the custom rule's threshold is actively dropped, not just logged

That's the full loop closed: **traffic → detection → analysis → rule tuning → validation → prevention.**
