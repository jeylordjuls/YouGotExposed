# Network Security Learning Track

A structured, reference-backed curriculum for understanding how modern networks operate, how they are audited in authorized engagements, and how they are defended in depth.

> **Authorization & Ethics Note:** All active scanning, packet inspection, and testing techniques covered in these notes must only be performed on networks and systems you own or have explicit written authorization to test.

---

## Curriculum Roadmap

Work through these modules sequentially—each layer builds directly on the protocols and threat models introduced in the previous one.

| # | Module | Core Focus | Key Artifacts & Protocols |
|---|---|---|---|
| 01 | [Networking Fundamentals](./01_networking_fundamentals.md) | Protocol layers, encapsulation, addressing, TCP/UDP state machines | Ethernet, ARP, IPv4/IPv6, TCP, UDP, ICMP |
| 02 | [DNS & Name Resolution](./02_dns_and_name_resolution.md) | Hierarchical resolution, record types, DNS security extensions, encrypted DNS | DNS, DNSSEC, DoT, DoH, CAA, SPF/DKIM/DMARC |
| 03 | [TLS & Cryptographic Transport](./03_tls_and_cryptographic_transport.md) | TLS 1.2 vs 1.3, PKI/X.509, mTLS, QUIC, and TLS libraries (`rustls` vs OpenSSL/BoringSSL) | TLS 1.3, X.509, CT, HSTS, QUIC, `rustls` |
| 04 | [Perimeter & Network Controls](./04_perimeter_and_network_controls.md) | Firewalls, NAT, VLANs, VPNs, micro-segmentation, Zero Trust Architecture | Stateful/NGFW, WireGuard, IPsec, ZTA |
| 05 | [Network Recon & Enumeration](./05_network_recon_and_enumeration.md) | Passive vs active discovery, port/service scanning, TLS & banner enumeration | Nmap, CT logs, `openssl`, `dig`, ATT&CK Recon |
| 06 | [Network Attacks & Defenses](./06_network_attacks_and_defenses.md) | Layer 2–7 network attacks, threat mechanics, and protocol/architectural defenses | ARP/AiTM, BGP/RPKI, Downgrades, DDoS, Pivoting |
| 07 | [Monitoring & Detection](./07_monitoring_and_detection.md) | Packet capture, flow telemetry, NSM, signature & behavioral IDS/IPS | `tcpdump`, Wireshark, Zeek, Suricata, JA4 |

---

## How Each Module Is Structured

1. **Mental Model & Core Mechanics** — How the protocol or control actually works on the wire.
2. **Security & Auditing Angle** — Failure modes, common misconfigurations, attack surfaces, and defensive design.
3. **Practical Inspection Commands** — Safe, read-only / lab-friendly CLI commands to observe real behavior yourself.
4. **References** — Primary specifications (IETF RFCs), standards (NIST, OWASP, MITRE ATT&CK), and official documentation.

---

## Recommended Local Lab Practice

To practice safely without touching external infrastructure:
- Inspect your own host's interfaces, sockets, routing table, and loopback traffic (`127.0.0.1` / `::1`).
- Spin up isolated local containers or VMs (e.g., Docker bridge networks or QEMU/UTM VMs) to observe multi-host handshakes, firewall rules, and packet captures end-to-end.
- Pair theory with packet-level inspection: every time you read about a handshake (ARP, TCP, DNS, TLS), capture it locally with `tcpdump` or Wireshark and verify the headers field by field.
