# 05 — Network Recon & Enumeration

Reconnaissance is the systematic process of mapping an organization's attack surface—live hosts, open ports, exposed services, certificates, and software versions—before vulnerability validation. In authorized security auditing (see NIST SP 800-115), thorough recon prevents blind spots and reveals shadow IT that defenders often forget exists.

> **Authorization Reminder:** Active scanning sends packets directly to target infrastructure and is logged by IDS/firewalls. Only perform active recon against assets explicitly listed in a signed scope of engagement or your own lab environment.

---

## 1. Mental Model: Passive vs. Active Recon

```text
PASSIVE RECON (Zero packets to target)        ACTIVE RECON (Direct probing of target)
──────────────────────────────────────        ───────────────────────────────────────
• WHOIS / RDAP & ASN / BGP prefix lookup      • Host discovery (ARP, ICMP, TCP ping)
• Public DNS records (A, MX, TXT, SPF)        • Port scanning (TCP SYN, Connect, UDP)
• Certificate Transparency (CT) logs          • Service & version banner grabbing
• Public internet scan archives               • TLS cipher & certificate probing
• Public repos, job posts, tech metadata      • Protocol-specific enumeration (HTTP/DNS/SMB)
```

**Why start passive?**
1. Builds an accurate asset inventory (subdomains, IP ranges, ASNs) before sending a single probe.
2. Minimizes operational disruption on fragile systems (legacy OT/IoT devices can crash under aggressive active scans).
3. Maps directly to defender exposure: anything discoverable passively is already visible to every threat actor on the internet.

---

## 2. How Port Scanning Works Under the Hood

Port scanners infer port states (`open`, `closed`, `filtered`) from how the target TCP/IP stack (RFC 9293) responds to crafted probes:

| Scan Technique | What the Scanner Sends | Response if Port Open | Response if Port Closed | Response if Filtered (Firewall Drop) |
|---|---|---|---|---|
| **TCP Connect (`-sT`)** | Full OS 3-way handshake (`SYN` → `SYN-ACK` → `ACK`) | `SYN-ACK`, completes handshake then closes | `RST-ACK` | Timeout / ICMP Unreachable |
| **TCP SYN / Half-Open (`-sS`)** | Raw `SYN` (requires root/raw sockets) | `SYN-ACK`, scanner replies `RST` (never completes L7 session) | `RST-ACK` | Timeout / ICMP Unreachable |
| **UDP Scan (`-sU`)** | Empty or protocol-specific UDP payload | Protocol response (or silence → `open\|filtered`) | ICMP Type 3 Code 3 (`Port Unreachable`) | Silence (`open\|filtered`) or other ICMP Unreachable |

### Key Practical Realities
- **UDP scanning is slow and noisy:** Many kernels rate-limit ICMP Port Unreachable errors (e.g., 1/sec on Linux), making unfiltered UDP scans slow unless protocol-specific payloads are used (DNS, SNMP, NTP, QUIC).
- **Port numbers lie:** Services frequently run on non-standard ports (e.g., SSH on `2222`, internal HTTP admin panels on `8443`). **Service/version probing** (`-sV`) sends protocol handshakes to identify what is *actually* listening.
- **TLS & Certificate Enumeration:** Even before an HTTP request, inspecting the TLS handshake reveals:
  - **SANs (Subject Alternative Names):** Often list internal or adjacent hostnames on shared certificates.
  - **Supported protocol versions & ciphers:** Immediately flags deprecated TLS 1.0/1.1 or weak suites.
  - **ALPN & HTTP headers:** Reveals reverse proxies, HTTP/2 or HTTP/3 support, and security header posture.

---

## 3. Security & Auditing Angle (MITRE ATT&CK Mapping)

Understanding offensive recon techniques lets defenders harden their external footprint and write better detections:

- **MITRE ATT&CK `T1595` (Active Scanning):** External scanning of IP blocks (`T1595.001`) and vulnerability scanning (`T1595.002`).
- **MITRE ATT&CK `T1046` (Network Service Discovery):** Post-compromise internal port/service scanning—including local discovery protocols like **mDNS/Bonjour** (`_ssh._tcp`, `_http._tcp`) on macOS/LANs.

### Defender Countermeasures Against Recon
1. **Minimize exposed attack surface:** Close unused ports, bind admin services to loopback or private management networks, and decommission orphaned subdomains/IPs.
2. **Audit your own CT logs & DNS continuously:** Run the same passive discovery against your own domains to catch shadow assets before attackers do.
3. **Avoid leaking unnecessary metadata:** Strip verbose version banners where practical (defense-in-depth—never a substitute for patching) and avoid naming internal environments in public wildcard/SAN certificates unless required.
4. **Detect internal scanning (`T1046`):** External internet scanning is constant background noise, but **internal** port sweeps (one internal host touching many IPs/ports rapidly) are a high-signal indicator of compromise.

---

## 4. Practical Inspection Commands (Lab / Authorized Scope Only)

Use `127.0.0.1` or an isolated local lab network to practice safely:

```bash
# Passive: look up ASN & IP prefix ownership via Team Cymru WHOIS
whois -h whois.cymru.com " -v 93.184.216.34"

# Passive: query DNS records for a domain you own or example.com
dig +noall +answer example.com ANY

# Active (localhost lab): TCP connect scan + service/version detection on your own machine
nmap -sT -sV -p 1-1024 127.0.0.1

# Active (localhost lab): inspect TLS ciphers and certificate info on a local HTTPS service
nmap --script ssl-enum-ciphers,ssl-cert -p 443 127.0.0.1

# Inspect what your own macOS/Linux host is advertising via mDNS (local discovery)
dns-sd -B _services._dns-sd._udp .   # macOS (Ctrl+C to exit)
```

---

## 5. References

- **NIST SP 800-115:** *Technical Guide to Information Security Testing and Assessment* — [https://csrc.nist.gov/pubs/sp/800/115/final](https://csrc.nist.gov/pubs/sp/800/115/final)
- **Nmap Official Guide:** *Nmap Network Scanning* (Gordon "Fyodor" Lyon) — [https://nmap.org/book/](https://nmap.org/book/)
- **MITRE ATT&CK `T1595`:** *Active Scanning* — [https://attack.mitre.org/techniques/T1595/](https://attack.mitre.org/techniques/T1595/)
- **MITRE ATT&CK `T1046`:** *Network Service Discovery* — [https://attack.mitre.org/techniques/T1046/](https://attack.mitre.org/techniques/T1046/)
- **IETF RFC 9162:** *Certificate Transparency Version 2.0* — [https://datatracker.ietf.org/doc/html/rfc9162](https://datatracker.ietf.org/doc/html/rfc9162)
