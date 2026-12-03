# 04 — Perimeter & Network Controls

Network architecture determines how far an attacker can move after a single compromise. Historically, organizations relied on a "castle-and-moat" perimeter firewall. Modern network security combines **defense-in-depth segmentation**, **cryptographic transport**, and **Zero Trust Architecture (ZTA)** so that network location alone never grants implicit trust.

---

## 1. Mental Model: Firewalls, NAT, Segmentation & VPNs

### Firewall Generations

| Type | Inspection Layer | How It Decides | Blind Spots |
|---|---|---|---|
| **Stateless Packet Filter** (ACLs, cloud NACLs) | L3–L4 | Matches each packet independently against IP/port/protocol rules | No connection state tracking; must allow broad ephemeral return ports |
| **Stateful Firewall** (`nftables`/`pf`, cloud Security Groups) | L3–L4 + state table | Tracks TCP/UDP/ICMP flows; automatically permits established return traffic | Blind to malicious payloads riding over permitted ports (e.g., HTTPS/443, DNS/53) |
| **Application Proxy / WAF / Reverse Proxy** | L7 | Terminates connections, parses HTTP/gRPC/SQL semantics, enforces app-level policy | Can be bypassed if origin IPs are directly reachable or if parsers disagree with backend (HTTP request smuggling) |
| **NGFW (Next-Gen Firewall)** | L3–L7 + Identity | Stateful inspection + protocol/app identification, TLS inspection, IPS signatures | High operational complexity; TLS decryption raises privacy & certificate-pinning trade-offs |

### NAT Is NOT a Security Boundary
**Network Address Translation (NAT)** rewrites private RFC 1918 addresses (`10.0.0.0/8`, `172.16.0.0/12`, `192.168.0.0/16`) to public IPs. While NAT happens to drop unsolicited inbound packets without a mapping, it is an addressing mechanism—**not a firewall**. Always enforce explicit default-deny firewall policies (both ingress and egress), especially on IPv6 where NAT is absent.

### Network Segmentation (Three-Tier & Micro-Segmentation)
Following OWASP's Network Segmentation guidance, separate workloads into distinct security zones with explicit default-deny policies between them:

```text
Internet
   │
   ▼
[ FRONTEND / DMZ ]     Reverse proxies, WAF, load balancers, public API gateways
   │  (only allowed L7 ports)
   ▼
[ MIDDLEWARE / APP ]   Application servers, auth services, message queues
   │  (only DB/service ports)
   ▼
[ BACKEND / DATA ]     Databases, KMS/secrets, directory services (NO direct internet egress)
```

- **VLANs (802.1Q):** Logical Layer 2 segmentation on switches; requires proper switch hardening (preventing VLAN hopping/double tagging) and L3 firewalling between VLANs.
- **Micro-segmentation:** Enforcing workload-to-workload policies (via host firewalls, eBPF/Cilium network policies, cloud Security Groups, or mTLS service meshes) to stop **east-west lateral movement**.

### VPNs & Overlay Networks: WireGuard vs. IPsec
- **IPsec (IKEv2 + ESP):** Mature enterprise standard for site-to-site and remote access VPNs. Highly configurable, FIPS-friendly, but complex negotiation surface and larger codebase.
- **WireGuard:** Modern Layer 3 UDP VPN built on a fixed, opinionated cryptographic suite (**Curve25519**, **ChaCha20-Poly1305**, **BLAKE2s**, **HKDF**, and the **`Noise_IK`** handshake). Tiny auditable codebase, silent to unauthenticated probes (drops invalid packets without replying), and fast kernel-space operation.
- **Key caveat (OWASP Authentication Patterns):** Node-level VPNs (WireGuard/IPsec) authenticate *hosts/nodes*, not individual users or applications—pair them with L7 authentication and authorization.

---

## 2. Zero Trust Architecture (NIST SP 800-207)

Zero Trust shifts enforcement from **static network perimeters** to **per-request verification of identity, device posture, and resource policy**:

```text
[Subject / Device] ──► [Policy Enforcement Point (PEP)] ──► [Protected Resource]
                                   ▲
                                   │ allow / deny decision
                        [Policy Engine / Policy Admin]
                        (Identity, Device Health, Telemetry, Threat Intel)
```

Core ZTA tenets:
1. **No implicit trust by network location** — Traffic on the corporate LAN or VPC is treated as untrusted until authenticated and authorized.
2. **Least privilege, per-session access** — Short-lived credentials/certificates instead of broad standing subnet access.
3. **Encrypt everywhere** — Both north-south (internet ↔ edge) and east-west (service ↔ service) traffic use strong TLS/mTLS.
4. **Continuous verification & telemetry** — Monitor asset posture and network flows continuously rather than only at login.

---

## 3. Security & Auditing Angle

### Common Misconfigurations
- **Permissive Egress ("Allow All Outbound"):** Enables compromised hosts to exfiltrate data, pull secondary payloads, or establish reverse shells/C2 channels over arbitrary ports.
- **Origin Bypass Behind CDN/WAF:** Publicly exposing a web server's direct IP allows attackers to bypass WAF/DDoS protections completely.
- **Overly Broad Security Groups / Flat VPCs:** Allowing `0.0.0.0/0` to SSH (`22`), RDP (`3389`), databases (`5432`/`3306`/`6379`), or Kubernetes APIs (`6443`), or allowing `10.0.0.0/8` everywhere internally.
- **Shadow Rules & Rule Ordering Bugs:** A permissive rule placed above a deny rule silently overrides intended restrictions.
- **Split-Tunnel / Unscoped VPN Access:** Granting remote VPN users routing access to entire internal RFC 1918 subnets instead of specific jump hosts or services.

---

## 4. Practical Inspection Commands

```bash
# Linux: inspect active nftables firewall ruleset
sudo nft list ruleset

# macOS: check Packet Filter (pf) status and loaded rules
sudo pfctl -s info
sudo pfctl -s rules

# Inspect WireGuard interfaces, peers, allowed IPs, and latest handshakes (if installed)
sudo wg show

# Verify which egress path/interface packets take toward a destination IP
ip route get 1.1.1.1          # Linux
route -n get 1.1.1.1          # macOS
```

---

## 5. References

- **NIST SP 800-41 Rev. 1:** *Guidelines on Firewalls and Firewall Policy* — [https://csrc.nist.gov/pubs/sp/800/41/r1/final](https://csrc.nist.gov/pubs/sp/800/41/r1/final)
- **NIST SP 800-207:** *Zero Trust Architecture* — [https://csrc.nist.gov/pubs/sp/800/207/final](https://csrc.nist.gov/pubs/sp/800/207/final)
- **OWASP Cheat Sheet Series:** *Network Segmentation Cheat Sheet* — [https://cheatsheetseries.owasp.org/cheatsheets/Network_Segmentation_Cheat_Sheet.html](https://cheatsheetseries.owasp.org/cheatsheets/Network_Segmentation_Cheat_Sheet.html)
- **OWASP Cheat Sheet Series:** *Zero Trust Architecture Cheat Sheet* — [https://cheatsheetseries.owasp.org/cheatsheets/Zero_Trust_Architecture_Cheat_Sheet.html](https://cheatsheetseries.owasp.org/cheatsheets/Zero_Trust_Architecture_Cheat_Sheet.html)
- **OWASP Cheat Sheet Series:** *Authentication Patterns Cheat Sheet (Network-Layer Authentication)* — [https://cheatsheetseries.owasp.org/cheatsheets/Authentication_Patterns_Cheat_Sheet.html](https://cheatsheetseries.owasp.org/cheatsheets/Authentication_Patterns_Cheat_Sheet.html)
- **WireGuard Official Specification:** *Protocol & Cryptography* — [https://www.wireguard.com/protocol/](https://www.wireguard.com/protocol/)
