# 01 — Networking Fundamentals

Understanding network security starts with understanding what actually crosses the wire. Almost every network attack—ARP spoofing, SYN floods, TCP hijacking, firewall bypasses, or traffic tunneling—exploits an assumption made at one of these protocol layers.

---

## 1. Mental Model: OSI vs. TCP/IP & Encapsulation

In practice, the Internet runs on the **TCP/IP (4-layer) model**, while security engineers frequently use **OSI (7-layer) numbers** as shorthand (e.g., "L2 switching," "L3 routing," "L4 firewall," "L7 reverse proxy").

```text
OSI Layer                  TCP/IP Layer      Data Unit (PDU)   Key Protocols
──────────────────────────────────────────────────────────────────────────────────
7. Application  ┐
6. Presentation ├─►        Application       Message / Stream  HTTP, DNS, TLS*, SSH
5. Session      ┘
4. Transport    ──►        Transport         Segment / Dgram   TCP, UDP, QUIC
3. Network      ──►        Internet          Packet            IPv4, IPv6, ICMP
2. Data Link    ──►        Network Access    Frame             Ethernet, Wi-Fi, ARP
1. Physical     ──►                          Bits / Signals    Copper, Fiber, RF
```

*\*TLS sits conceptually between Transport (L4) and Application (L7), wrapping TCP (or UDP via DTLS/QUIC).*

### Encapsulation on the Wire

Each layer wraps the payload from the layer above with its own header (and sometimes trailer):

```text
[ Ethernet Header | IP Header | TCP Header | TLS Record | HTTP Request | Ethernet FCS ]
  ◄─── L2 ───────► ◄── L3 ───► ◄── L4 ───► ◄──────── L7 Payload ──────► ◄─── L2 ───►
```

**Security implication:** A device inspecting only L3/L4 headers (e.g., a packet filter or stateless ACL) sees source/destination IPs, ports, and flags, but is completely blind to what lives inside the L7 payload—and if TLS is used, even an L7 proxy cannot see plaintext without terminating TLS.

---

## 2. Core Protocols by Layer

### Layer 2 — Ethernet & ARP
- **Ethernet** moves frames within a single local broadcast domain (LAN/VLAN) using **48-bit MAC addresses**.
- **ARP (Address Resolution Protocol, RFC 826)** maps an IPv4 address to a MAC address on the local link ("Who has `192.168.1.1`? Tell `192.168.1.42`").
- In IPv6, ARP is replaced by **NDP (Neighbor Discovery Protocol)** over ICMPv6.
- **Key weakness:** Standard ARP is **stateless and unauthenticated**—hosts often accept unsolicited ARP replies ("gratuitous ARP") and overwrite their ARP cache, enabling L2 Adversary-in-the-Middle (AiTM) attacks.

### Layer 3 — IPv4, IPv6 & ICMP
- **IP** provides logical addressing and best-effort, connectionless packet routing across networks (hops).
- Key header fields that matter in security:
  - **Source / Destination IP:** Easily spoofed on networks without egress filtering (BCP 38 / uRPF).
  - **TTL (IPv4) / Hop Limit (IPv6):** Decremented at each router hop to prevent routing loops; also used by `traceroute` and passive OS fingerprinting.
  - **Fragmentation fields (IPv4):** Historically abused to evade naive IDS/firewalls that fail to reassemble overlapping fragments identically to the target OS.
- **ICMP / ICMPv6:** Control and diagnostic messages (`Echo Request/Reply`, `Destination Unreachable`, `Time Exceeded`). Blocking *all* ICMPv6 breaks Path MTU Discovery and Neighbor Discovery.

### Layer 4 — TCP vs. UDP

| Property | TCP (RFC 9293) | UDP (RFC 768) |
|---|---|---|
| Connection model | Connection-oriented, stateful | Connectionless, stateless |
| Reliability | Sequence numbers, ACKs, retransmissions, ordering | Best-effort (reliability left to app/QUIC) |
| Overhead | 20-byte minimum header + handshake | 8-byte header, zero handshake |
| Security profile | Vulnerable to state-exhaustion (SYN flood); harder to spoof full sessions due to Initial Sequence Number (ISN) | Trivial to spoof source IP; primary vehicle for reflection/amplification DDoS |

#### The TCP 3-Way Handshake & Connection States

```text
Client                                   Server
  │                                        │
  │──── SYN (seq=x) ──────────────────────►│  Server allocates state (SYN-RECEIVED)
  │                                        │
  │◄─── SYN-ACK (seq=y, ack=x+1) ──────────│  Proves client can receive at claimed IP
  │                                        │
  │──── ACK (seq=x+1, ack=y+1) ───────────►│  Connection ESTABLISHED
```

Key TCP flags to recognize in captures and firewall logs:
- `SYN` — Initiate connection and synchronize sequence numbers.
- `ACK` — Acknowledge received bytes.
- `FIN` — Graceful close of one direction of the stream.
- `RST` — Immediate abort (e.g., port closed, firewall active reject, or tampered injection).
- `PSH` — Push buffered data immediately to the application.

---

## 3. Security & Auditing Angle

### Common Misconfigurations & Failure Modes
- **Implicit trust of source IP addresses:** Relying on IP allowlists alone for authentication breaks down under NAT, shared cloud egress IPs, or spoofed UDP traffic.
- **Flat Layer 2 networks:** Large broadcast domains allow any compromised host to sniff broadcast/multicast traffic or poison ARP/NDP across unrelated workloads.
- **Predictable TCP ISNs / ephemeral ports:** Modern OS kernels randomize Initial Sequence Numbers (RFC 6528 / integrated into RFC 9293) and ephemeral ports to prevent blind off-path TCP hijacking and RST injection.
- **Exposed localhost vs. wildcard binds:** Binding internal services to `0.0.0.0` (all interfaces) instead of `127.0.0.1` accidentally exposes administrative ports to the LAN or internet.

### What Auditors Check First
1. **Listening sockets and bind addresses** (`0.0.0.0` vs. loopback vs. internal interface).
2. **Routing boundaries and default gateways** (can this host reach management subnets or cloud metadata IPs like `169.254.169.254`?).
3. **Egress controls** (can an internal server initiate arbitrary outbound TCP/UDP connections?).

---

## 4. Practical Inspection Commands

Run these safely on your own local machine (macOS / Linux):

```bash
# View network interfaces and IP/MAC addresses
ifconfig                  # macOS / BSD
ip addr show              # Linux

# Inspect the local ARP / neighbor cache
arp -a                    # macOS / Linux
ip neigh show             # Linux

# Inspect the local routing table
netstat -rn               # macOS
ip route show             # Linux

# List listening TCP/UDP sockets and bound addresses
lsof -i -P -n | grep LISTEN   # macOS
ss -tulnp                     # Linux

# Capture a live TCP handshake on loopback (localhost)
sudo tcpdump -i lo0 -n 'tcp and port 8000'   # macOS (use -i lo on Linux)
```

---

## 5. References

- **IETF RFC 9293 (STD 7):** *Transmission Control Protocol (TCP)* — [https://datatracker.ietf.org/doc/html/rfc9293](https://datatracker.ietf.org/doc/html/rfc9293)
- **IETF RFC 791:** *Internet Protocol (IPv4)* — [https://datatracker.ietf.org/doc/html/rfc791](https://datatracker.ietf.org/doc/html/rfc791)
- **IETF RFC 8200 (STD 86):** *Internet Protocol, Version 6 (IPv6) Specification* — [https://datatracker.ietf.org/doc/html/rfc8200](https://datatracker.ietf.org/doc/html/rfc8200)
- **IETF RFC 768 (STD 6):** *User Datagram Protocol (UDP)* — [https://datatracker.ietf.org/doc/html/rfc768](https://datatracker.ietf.org/doc/html/rfc768)
- **IETF RFC 826 (STD 37):** *An Ethernet Address Resolution Protocol (ARP)* — [https://datatracker.ietf.org/doc/html/rfc826](https://datatracker.ietf.org/doc/html/rfc826)
- **Wireshark Documentation:** *Wireshark User's Guide* — [https://www.wireshark.org/docs/wsug_html/index](https://www.wireshark.org/docs/wsug_html/index)
