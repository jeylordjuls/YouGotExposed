# 06 — Network Attacks & Defenses

Most network attacks succeed by abusing **missing authentication in foundational protocols** (ARP, DNS, BGP, LLMNR), **resource asymmetry** (DoS/amplification), or **flat internal trust** (lateral movement and tunneling). Every attack below is paired with the specific protocol or architectural defense that breaks it.

---

## 1. Layer 2 & Local-Link Attacks (Adversary-in-the-Middle — `T1557`)

### ARP Cache Poisoning (`T1557.002`)
- **Mechanics:** An attacker on the same L2 broadcast domain sends forged ARP replies claiming the attacker's MAC address owns the default gateway's IP (and vice versa). Victim traffic routes through the attacker, enabling sniffing, modification, or denial of service.
- **Defenses:**
  - **Dynamic ARP Inspection (DAI)** + **DHCP Snooping** on managed switches (drops ARP packets that violate the DHCP IP↔MAC binding table).
  - **L2 segmentation / Private VLANs** to isolate untrusted endpoints.
  - **End-to-end TLS + HSTS** so even an on-path attacker cannot read or silently alter application traffic.

### LLMNR / NBT-NS / mDNS Poisoning & SMB Relay (`T1557.001`)
- **Mechanics:** On corporate Windows/mixed LANs, when DNS fails to resolve an internal hostname, hosts fall back to link-local broadcast/multicast queries (**LLMNR**, **NBT-NS**, **mDNS**). An attacker replies claiming to be the target host, captures NTLMv2 challenge-response hashes, or relays authentication directly to another internal service (SMB/LDAP/HTTP).
- **Defenses:**
  - Disable **LLMNR** and **NetBIOS over TCP/IP (NBT-NS)** via Group Policy / host configuration.
  - Enforce **SMB Signing** (`RequireSecuritySignature`), **LDAP Signing + Channel Binding**, and **Extended Protection for Authentication (EPA)** to neutralize relay attacks.

### DHCP Spoofing (`T1557.003`)
- **Mechanics:** A rogue DHCP server races the legitimate server to hand out an attacker-controlled default gateway and DNS resolver.
- **Defenses:** Enable **DHCP Snooping** on access switch ports so only trusted uplink ports may emit `DHCP Offer`/`Ack` frames.

---

## 2. Routing & Internet-Scale Attacks: BGP Hijacking

- **Mechanics:** **BGP-4 (RFC 4271)** routes traffic between Autonomous Systems (ASes) on the Internet. Because BGP historically lacked built-in cryptographic origin verification, a misconfigured or malicious AS can announce a more-specific IP prefix (e.g., `/24` inside a victim's `/22`) and attract global traffic for interception, blackholing, or fraudulent CA domain validation.
- **Defenses:**
  - **RPKI (Resource Public Key Infrastructure)** with **Route Origin Authorizations (ROAs)** and **BGP Prefix Origin Validation (RFC 6811 / RFC 8481)** so transit providers drop `RPKI-Invalid` route announcements.
  - **MANRS** routing security practices (prefix filtering, anti-spoofing) and continuous BGP/CT-log monitoring.
  - **End-to-end TLS** (plus multi-perspective domain validation by CAs) to prevent traffic interception even during a hijack.

---

## 3. Protocol Downgrade & SSL-Stripping Attacks

- **Mechanics:** An active on-path attacker interferes with connection negotiation to force plaintext HTTP (**SSL stripping**) or a weaker TLS version/cipher suite susceptible to known cryptographic attacks.
- **Defenses:**
  - **TLS 1.3** (RFC 8446) embeds cryptographic downgrade-protection sentinels inside `ServerHello.random`, allowing TLS 1.3-capable clients to detect forced downgrades to TLS 1.2 or earlier.
  - Disable TLS 1.0/1.1 (RFC 8996) and weak ciphers completely.
  - Deploy **HSTS** (`max-age`, `includeSubDomains`, preload list) and `Secure` cookies (`__Secure-` prefix).

---

## 4. Network Denial of Service (`T1498`)

| Attack Class | Mechanism | Primary Defenses |
|---|---|---|
| **Volumetric Flood (`T1498.001`)** | Exhausts link bandwidth with massive UDP/ICMP/IP packet floods | Upstream ISP/CDN scrubbing, anycast absorption, rate limiting |
| **Reflection & Amplification (`T1498.002`)** | Attacker spoofs victim's IP as source to stateless UDP reflectors (open DNS resolvers, NTP, Memcached, SSDP) that send 10x–1000x larger responses to the victim | **BCP 38 / RFC 2827** & **RFC 8704** (ingress/uRPF anti-spoofing filtering), disable open reflectors, DNS Response Rate Limiting (RRL) |
| **Protocol / State Exhaustion (SYN Flood)** | Floods half-open TCP `SYN` packets to fill the server's `SYN-RECEIVED` backlog table | **SYN Cookies** (stateless cryptographic sequence encoding until final `ACK` arrives), SYN proxies |
| **Application-Layer DoS (L7)** | Low-bandwidth requests targeting expensive backend work (slowloris, heavy search/crypto endpoints) | Connection/header timeouts, reverse-proxy buffering, per-client rate limits, caching |

---

## 5. Tunneling, Proxying & Lateral Movement (`T1090`)

Once an attacker has a foothold inside a segmented network, they use network pivoting to reach restricted internal zones:
- **SSH Port Forwarding / SOCKS Proxies** (`-L`, `-R`, `-D`) and multi-hop proxies (`T1090.003`).
- **Protocol Tunneling:** Encapsulating arbitrary TCP/IP traffic inside allowed outbound protocols such as **DNS**, **ICMP**, or **HTTPS/WebSockets**.
- **Defenses:**
  - **Strict egress filtering** (default-deny outbound from servers; allowlist only required destinations/ports).
  - **Micro-segmentation & mTLS** so a compromised frontend host cannot connect to arbitrary internal IPs/ports.
  - **Deep network telemetry** (Zeek/Suricata) to flag long-lived beaconing, anomalous DNS entropy, and unexpected internal proxy connections.

---

## 6. Attack-to-Defense Quick Reference

| Layer | Threat | Breaks It |
|---|---|---|
| L2 | ARP spoofing / rogue DHCP | Switch DAI + DHCP Snooping + VLAN isolation |
| L2/L3 | LLMNR/NBT-NS poisoning & relay | Disable LLMNR/NBT-NS + SMB/LDAP signing + EPA |
| L3 | IP spoofing & UDP amplification | BCP 38 / uRPF ingress filtering + close open reflectors |
| L3 (WAN) | BGP prefix hijacking | RPKI ROAs + Route Origin Validation (RFC 6811/8481) |
| L4 | TCP SYN flood | SYN cookies + upstream scrubbing |
| L4–L7 | Passive sniffing / downgrades | TLS 1.3 + HSTS + `rustls`/modern TLS defaults |
| Internal | Pivoting & C2 tunneling | Zero Trust micro-segmentation + egress allowlisting + NSM |

---

## 7. References

- **MITRE ATT&CK `T1557`:** *Adversary-in-the-Middle* — [https://attack.mitre.org/techniques/T1557/](https://attack.mitre.org/techniques/T1557/)
- **MITRE ATT&CK `T1498`:** *Network Denial of Service* — [https://attack.mitre.org/techniques/T1498/](https://attack.mitre.org/techniques/T1498/)
- **MITRE ATT&CK `T1090`:** *Proxy* — [https://attack.mitre.org/techniques/T1090/](https://attack.mitre.org/techniques/T1090/)
- **IETF RFC 2827 (BCP 38):** *Network Ingress Filtering: Defeating DoS Attacks Which Employ IP Source Address Spoofing* — [https://datatracker.ietf.org/doc/html/rfc2827](https://datatracker.ietf.org/doc/html/rfc2827)
- **IETF RFC 8704 (BCP 84):** *Enhanced Feasible-Path Unicast Reverse Path Forwarding* — [https://datatracker.ietf.org/doc/html/rfc8704](https://datatracker.ietf.org/doc/html/rfc8704)
- **IETF RFC 4271:** *A Border Gateway Protocol 4 (BGP-4)* — [https://datatracker.ietf.org/doc/html/rfc4271](https://datatracker.ietf.org/doc/html/rfc4271)
- **IETF RFC 6811 & RFC 8481:** *BGP Prefix Origin Validation (RPKI)* — [https://datatracker.ietf.org/doc/html/rfc6811](https://datatracker.ietf.org/doc/html/rfc6811) | [https://datatracker.ietf.org/doc/html/rfc8481](https://datatracker.ietf.org/doc/html/rfc8481)
