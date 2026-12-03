# 07 — Monitoring & Detection

Preventive controls (firewalls, TLS, segmentation) shrink the attack surface, but **network visibility** is what detects active intrusion, lateral movement, and data exfiltration when prevention fails. Network Security Monitoring (**NSM**) combines three complementary layers of telemetry: **Full Packet Capture (PCAP)**, **Structured Protocol Logs**, and **Signature/Behavioral Alerts**.

---

## 1. Mental Model: The Network Visibility Pyramid

```text
               /\
              /  \         Alerts (Suricata IDS/IPS)
             /────\        "Known-bad signatures & protocol anomalies"
            /      \
           /────────\      Protocol & Flow Telemetry (Zeek, NetFlow/IPFIX)
          /          \     "Structured logs of every conn, DNS, TLS, HTTP, SSH session"
         /────────────\
        /              \   Full Packet Capture (tcpdump / Wireshark / PCAP)
       /────────────────\  "Ground truth bytes on the wire (short retention)"
```

### How the Core Tools Fit Together

| Tool | Primary Role | Output | Strengths & Trade-offs |
|---|---|---|---|
| **`tcpdump` / `tshark`** | CLI packet capture & BPF filtering | `.pcap` / `.pcapng` or stdout | Lightweight, everywhere, surgical debugging; huge storage cost if run continuously at high Gbps |
| **Wireshark** | Interactive deep packet dissection | GUI protocol tree & stream reassembly | Gold standard for learning protocols and investigating specific incidents |
| **Zeek** | Network Security Monitor (protocol analyzer) | Structured logs (`conn.log`, `dns.log`, `ssl.log`, `http.log`, `weird.log`) | Exceptional for threat hunting and forensics; not a traditional signature blocker |
| **Suricata** | Signature-based IDS/IPS & EVE JSON logger | `eve.json` (alerts + flow/protocol metadata + JA3/JA4) | Fast multi-threaded signature matching (inline IPS drop or passive IDS alert) |
| **NetFlow / IPFIX / VPC Flow Logs** | Aggregated L3/L4 session summaries | `(src_ip, dst_ip, src_port, dst_port, proto, bytes, packets, duration)` | Scales effortlessly across cloud/enterprise backbones; no L7 visibility |

---

## 2. Detecting Threats in an Encrypted World (TLS 1.3 & QUIC)

With TLS 1.3 and QUIC encrypting almost all payloads and certificates, modern network detection relies heavily on **metadata and behavioral analysis** rather than plaintext payload regexes:

1. **Connection & Flow Behavior (`conn.log` / Flow Logs):**
   - **Beaconing:** Regular, periodic outbound connections with low jitter to low-reputation or newly registered domains.
   - **Asymmetric Byte Ratios:** Sustained high outbound-to-inbound byte ratios indicating data staging/exfiltration.
   - **Internal Fan-Out:** A single workstation suddenly probing dozens of internal hosts or administrative ports (`22`, `445`, `3389`, `5985`).
2. **TLS & Client Fingerprinting (JA3 / JA4):**
   - Even when traffic is encrypted, the TLS `ClientHello` reveals structural metadata (TLS version, cipher list, extensions, ALPN). Fingerprints like **JA4** (supported natively in Suricata and Zeek packages) help distinguish normal browsers/runtime libraries from custom C2 implants or scanners.
3. **DNS Telemetry (`dns.log`):**
   - High-entropy subdomain labels (DNS tunneling), sudden `NXDOMAIN` spikes (Domain Generation Algorithms / DGA), and unusual `TXT` record volume.
4. **Certificate & SNI Anomalies (`ssl.log`):**
   - Self-signed certificates on external connections, mismatched SNI vs. HTTP Host headers, or newly issued certs for lookalike domains.

---

## 3. Writing & Reading Detection Logic

### BPF (Capture Filters — used by `tcpdump` & capture engines)
Executed in the kernel **before** packets reach userspace, keeping overhead low:
```text
tcp and port 443 and not host 127.0.0.1
```

### Wireshark Display Filters (Post-Capture Analysis)
Dissected at Layer 7 for precise investigation:
```text
tls.handshake.type == 1                    # TLS ClientHello messages
dns.flags.response == 0 && dns.qry.type == 16  # Outbound DNS TXT queries
tcp.analysis.retransmission || tcp.flags.reset == 1  # Network drops or resets
```

### Anatomy of a Suricata Rule
```text
alert dns $HOME_NET any -> any 53 (
    msg:"Suspicious high-frequency DNS TXT query to untrusted domain";
    dns.query; content:"example-suspicious.test"; nocase;
    flow:to_server;
    sid:1000001; rev:1;
)
```
- **Action:** `alert` (IDS) or `drop` (inline IPS).
- **Header:** Protocol, source/destination IP & port, direction (`->`).
- **Options:** Human-readable `msg`, protocol sticky buffers (`dns.query`, `tls.sni`, `http.uri`), `flow` state, and unique `sid`/`rev`.

---

## 4. Security & Auditing Angle

### Common Monitoring Blind Spots
- **Inspecting only North-South (perimeter) traffic:** Misses east-west lateral movement entirely once an attacker enters the network.
- **Unmonitored Encrypted DNS (DoH):** Endpoints bypassing internal resolvers via external DoH hide DNS telemetry unless governed by egress policy and endpoint telemetry.
- **Alert Fatigue & Unvalidated Rules:** Turning on every IDS rule without tuning creates thousands of false positives, causing real alerts to be ignored.
- **Clock Drift Across Sensors:** Unsynchronized timestamps (missing NTP/chrony) make correlating PCAPs, firewall logs, Zeek logs, and host logs nearly impossible during incident response.

---

## 5. Practical Inspection Commands

```bash
# Capture 50 DNS packets on your active interface and write to a PCAP file (replace en0 / eth0)
sudo tcpdump -i en0 -c 50 -w /tmp/dns_sample.pcap 'port 53'

# Read a PCAP file without resolving hostnames (fast, safe offline inspection)
tcpdump -nn -r /tmp/dns_sample.pcap

# Extract DNS queries or TLS SNI fields from a PCAP using tshark (if Wireshark CLI is installed)
tshark -r /tmp/dns_sample.pcap -Y "dns.flags.response == 0" -T fields -e ip.src -e dns.qry.name
tshark -r /tmp/tls_sample.pcap -Y "tls.handshake.extensions_server_name" -T fields -e ip.dst -e tls.handshake.extensions_server_name

# Run Zeek offline against a PCAP to generate conn.log, dns.log, ssl.log (if Zeek is installed)
zeek -r /tmp/dns_sample.pcap
```

---

## 6. References

- **Wireshark Official Documentation:** *User's Guide & Display Filter Reference* — [https://www.wireshark.org/docs/](https://www.wireshark.org/docs/) | [https://www.wireshark.org/docs/wsug_html/index](https://www.wireshark.org/docs/wsug_html/index)
- **Zeek Official Documentation:** *Zeek Manual & Log Reference* — [https://docs.zeek.org/en/current/](https://docs.zeek.org/en/current/)
- **Suricata Official User Guide:** *Rules Format, EVE JSON, TLS & JA3/JA4 Keywords* — [https://docs.suricata.io/en/latest/](https://docs.suricata.io/en/latest/)
- **NIST SP 800-94:** *Guide to Intrusion Detection and Prevention Systems (IDPS)* — [https://csrc.nist.gov/pubs/sp/800/94/final](https://csrc.nist.gov/pubs/sp/800/94/final)
- **MITRE ATT&CK Data Source `DS0029`:** *Network Traffic (Flow & Content)* — [https://attack.mitre.org/datasources/DS0029/](https://attack.mitre.org/datasources/DS0029/)
