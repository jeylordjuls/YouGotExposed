# 02 — DNS & Name Resolution

DNS (Domain Name System) translates human-readable domain names into IP addresses and service metadata. Because almost every network transaction starts with a DNS query—and because DNS is frequently permitted through firewalls—it is critical for **availability, integrity, privacy, reconnaissance, and command-and-control (C2) detection**.

---

## 1. Mental Model: How Resolution Works

A typical uncached lookup flows from your device (**stub resolver**) through a **recursive resolver** (ISP, corporate DNS, or public resolver like `1.1.1.1`/`9.9.9.9`) across the global DNS hierarchy:

```text
[Stub Resolver]
      │  1. "What is A for api.example.com?" (recursive)
      ▼
[Recursive Resolver] ──2. Ask Root (.)──────► [Root NS] ("Ask .com TLD NS")
      │
      ├──3. Ask .com TLD NS─────────────────► [TLD NS] ("Ask example.com Auth NS")
      │
      └──4. Ask Authoritative NS────────────► [Auth NS] ("api.example.com = 203.0.113.10, TTL=300")
      │
      ▼  5. Cache answer for TTL & return to Stub Resolver
```

### Transport Details
- Classic DNS uses **UDP port 53** for small queries/responses and falls back to **TCP port 53** when responses exceed size limits (truncated `TC` flag) or for zone transfers (`AXFR`/`IXFR`).
- **EDNS(0)** extends DNS payload sizes over UDP and carries flags like `DO` (DNSSEC OK).

### Essential DNS Record Types for Security

| Record | Purpose | Security Relevance |
|---|---|---|
| `A` / `AAAA` | Maps hostname to IPv4 / IPv6 | Reveals hosting providers, CDN vs. origin IP exposure |
| `CNAME` | Canonical alias to another domain | **Dangling CNAMEs** pointing to unclaimed cloud services enable **subdomain takeover** |
| `NS` | Authoritative nameservers for a zone | Misconfigured or hijacked NS = total domain control |
| `MX` | Mail exchangers | Reveals email stack; targets for phishing/mail spoofing |
| `TXT` | Arbitrary text metadata | Carries **SPF**, **DKIM**, **DMARC**, and domain-ownership verification tokens (which can leak third-party SaaS inventory) |
| `CAA` | Certification Authority Authorization | Restricts which CAs are allowed to issue TLS certificates for the domain |
| `PTR` | Reverse DNS (IP → hostname) | Reveals internal naming conventions and infrastructure roles |
| `SRV` | Service discovery (`_kerberos._tcp`, `_sip._tls`) | Exposes internal services in corporate/Active Directory networks |

---

## 2. Securing DNS: Integrity vs. Confidentiality

Classic DNS (RFC 1035) provides **neither integrity nor confidentiality**—anyone on-path can read your queries or forge responses. Two distinct technologies solve these two distinct problems:

| Mechanism | Protects Against | Does NOT Protect Against | Standard |
|---|---|---|---|
| **DNSSEC** | Forged/tampered DNS records (cache poisoning, on-path spoofing) via cryptographic signatures (`RRSIG`, `DNSKEY`, `DS`) chained from the root zone | Eavesdropping on which domains you look up | RFC 9364 (BCP 237) |
| **DoT** (DNS over TLS, TCP/853) | On-path eavesdropping & tampering between stub and recursive resolver | Malicious/compromised upstream resolver or forged unsigned authoritative records | RFC 7858 |
| **DoH** (DNS over HTTPS, TCP/443) | Same as DoT, plus blends into standard HTTPS traffic | Same as DoT; can bypass enterprise DNS visibility/filtering if unmanaged | RFC 8484 |

> **Key mental model:** **DNSSEC** authenticates *data origin* end-to-end (authoritative zone → validating resolver). **DoT/DoH** encrypts the *transport hop* (client → recursive resolver). They are complementary, not substitutes.

---

## 3. Security & Auditing Angle

### Common Attack Surfaces & Misconfigurations
- **Zone Transfer Exposure (`AXFR`):** If an authoritative nameserver permits unrestricted `AXFR` queries, anyone can dump the entire zone file (every internal hostname and IP).
- **Subdomain Takeover:** An orphaned `CNAME` (e.g., `blog.example.com -> old-site.github.io`) where the target SaaS resource was deleted lets an attacker claim that resource and serve content—and even obtain a valid TLS certificate—under `blog.example.com`.
- **DNS Cache Poisoning:** Injecting forged responses into a recursive resolver's cache (historically Kaminsky-style attacks). Mitigated by source port randomization, 0x20 case randomization, and DNSSEC validation.
- **DNS Rebinding:** Serving a short-TTL record that resolves first to an attacker's IP and then to `127.0.0.1` or an internal RFC 1918 IP, bypassing browser Same-Origin Policy to probe internal services.
- **DNS Tunneling & Exfiltration:** Encoding data inside subdomain labels (e.g., `<hex-encoded-chunk>.c2.attacker.tld`) and responses (`TXT`/`NULL`/`CNAME`) to bypass firewalls that allow outbound DNS.
- **Missing Email & Certificate Controls:** Missing `CAA` records allow any trusted CA to issue certs; missing/weak SPF/DKIM/DMARC enables domain spoofing.

### Defensive Checklist
- Enable **DNSSEC** signing on authoritative zones and validation on recursive resolvers.
- Restrict `AXFR`/`IXFR` strictly to authorized secondary nameservers using **TSIG** keys.
- Publish **`CAA`** records restricting certificate issuance to intended CAs.
- Monitor for **dangling DNS records** whenever cloud resources are decommissioned.
- Enforce centralized internal DNS resolvers, log DNS queries for anomaly detection (high-entropy subdomains, unusual `TXT` volume), and govern DoH/DoT egress policy.

---

## 4. Practical Inspection Commands

```bash
# Trace full delegation chain from Root -> TLD -> Authoritative NS
dig +trace example.com

# Query specific security-relevant record types
dig +short example.com A AAAA MX NS TXT CAA

# Check whether DNSSEC signatures exist and whether your resolver validated them (look for 'ad' flag)
dig +dnssec example.com A

# Check DMARC policy for a domain
dig +short _dmarc.example.com TXT

# Reverse DNS lookup for an IP
dig -x 93.184.216.34 +short

# Test DNS over TLS (DoT) directly against a public resolver (requires dig 9.18+)
dig @1.1.1.1 +tls example.com A
```

---

## 5. References

- **IETF RFC 1035 (STD 13):** *Domain Names — Implementation and Specification* — [https://datatracker.ietf.org/doc/html/rfc1035](https://datatracker.ietf.org/doc/html/rfc1035)
- **IETF RFC 9364 (BCP 237):** *DNS Security Extensions (DNSSEC)* — [https://datatracker.ietf.org/doc/html/rfc9364](https://datatracker.ietf.org/doc/html/rfc9364)
- **IETF RFC 7858:** *Specification for DNS over Transport Layer Security (TLS)* — [https://datatracker.ietf.org/doc/html/rfc7858](https://datatracker.ietf.org/doc/html/rfc7858)
- **IETF RFC 8484:** *DNS Queries over HTTPS (DoH)* — [https://datatracker.ietf.org/doc/html/rfc8484](https://datatracker.ietf.org/doc/html/rfc8484)
- **IETF RFC 8659:** *DNS Certification Authority Authorization (CAA) Resource Record* — [https://datatracker.ietf.org/doc/html/rfc8659](https://datatracker.ietf.org/doc/html/rfc8659)
