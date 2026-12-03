# 03 — TLS & Cryptographic Transport

Transport Layer Security (**TLS**) is the cryptographic backbone of modern network security. It provides three guarantees over an untrusted network:
1. **Confidentiality** — Passive observers cannot read application data.
2. **Integrity** — Active attackers cannot modify, reorder, or truncate records undetected.
3. **Authentication** — The client cryptographically verifies the server's identity (and with **mTLS**, the server also verifies the client's identity).

---

## 1. Mental Model: TLS 1.2 vs. TLS 1.3

TLS 1.3 (RFC 8446) was a ground-up security and latency redesign of TLS 1.2:

| Feature | TLS 1.2 (RFC 5246) | TLS 1.3 (RFC 8446) |
|---|---|---|
| Full handshake latency | **2-RTT** | **1-RTT** (plus optional 0-RTT early data) |
| Forward Secrecy (PFS) | Optional (RSA key transport lacks PFS!) | **Mandatory** (ephemeral ECDHE / hybrid PQ only) |
| Cipher suite design | Bundles key exchange, auth, bulk cipher, and MAC — many weak combinations exist | Only **AEAD** bulk ciphers (`AES-GCM`, `ChaCha20-Poly1305`); key exchange & signatures negotiated separately |
| Certificate visibility | Sent in **plaintext** during handshake | **Encrypted** right after `ServerHello` |
| Legacy/weak crypto | Still allows CBC, SHA-1, static RSA if misconfigured | Stripped out completely (no RC4, CBC, SHA-1, static RSA, compression, renegotiation) |

> **Current Standards Status:** TLS 1.0 and TLS 1.1 are formally deprecated by **RFC 8996 (BCP 195)**. **RFC 9852 (BCP 195)** mandates that new protocols using TLS must require TLS 1.3. NIST SP 800-52 Rev. 2 disallows TLS 1.0/1.1, and NIST's planned Rev. 3 moves toward TLS 1.3-first with post-quantum support and mandatory AEAD.

### TLS 1.3 1-RTT Handshake Flow

```text
Client                                                    Server
  │                                                         │
  │── ClientHello (supported versions, cipher suites,  ────►│
  │                SNI, ALPN, ephemeral key_share)          │
  │                                                         │
  │◄── ServerHello (chosen cipher, server key_share) ───────│
  │◄── {EncryptedExtensions}                                │  ◄── Handshake traffic
  │◄── {Certificate + CertificateVerify}                    │      is now encrypted
  │◄── {Finished}                                           │
  │                                                         │
  │── {Finished} ──────────────────────────────────────────►│
  │◄══════════ Encrypted Application Data (AEAD) ══════════►│
```

*Note on **0-RTT Early Data**:* Allows sending application data on the very first flight during session resumption, but **is vulnerable to replay attacks**—applications must never allow non-idempotent actions (e.g., payments, state mutations) over 0-RTT without explicit anti-replay controls.

---

## 2. PKI, X.509, Certificate Transparency & mTLS

Encryption without authentication is vulnerable to active Adversary-in-the-Middle (AiTM) attacks. TLS solves identity via **Public Key Infrastructure (PKI)**:

1. **Chain of Trust (RFC 5280):** Your client trusts a small set of **Root CA** certificates in its trust store. The server sends its **leaf (end-entity) certificate** plus any **intermediate CA** certificates. The client verifies:
   - Cryptographic signatures all the way up to a trusted root.
   - Validity window (`notBefore` / `notAfter`).
   - Hostname match against the **SAN (Subject Alternative Name)** extension (not legacy `CN`).
   - Revocation status (CRL / OCSP / OCSP stapling / short-lived certificates).
2. **Certificate Transparency (CT, RFC 9162):** Public, append-only Merkle tree logs where CAs submit issued certificates. Domain owners monitor CT logs to detect unauthorized or misissued certificates (and auditors use CT logs during passive recon).
3. **mTLS (Mutual TLS):** Both server *and* client present X.509 certificates. Widely used in zero-trust service meshes, B2B APIs, and internal microservices to establish cryptographic workload identity.
4. **HSTS (RFC 6797):** `Strict-Transport-Security` instructs browsers to refuse plaintext HTTP connections and block click-through on certificate errors, thwarting SSL-stripping attacks.
5. **SNI & ECH:** Traditionally, the target hostname in `ClientHello` (**SNI**) is sent in plaintext. **Encrypted Client Hello (ECH)** encrypts the ClientHello payload (including SNI) using a public key published in DNS (`HTTPS` record).

### QUIC & HTTP/3 (RFC 9000 / RFC 9001)
QUIC replaces TCP + separate TLS with a **UDP-based, multiplexed, always-encrypted transport** that embeds the TLS 1.3 handshake directly. It eliminates TCP head-of-line blocking, integrates connection migration (surviving Wi-Fi ↔ cellular switches), and encrypts almost all transport metadata (packet numbers, ACKs).

---

## 3. TLS Implementations: `rustls` vs. OpenSSL, BoringSSL & LibreSSL

Not all TLS stacks carry the same risk or performance profile. Historically, C-based TLS libraries suffered severe memory-corruption vulnerabilities (e.g., Heartbleed in OpenSSL).

| Library | Language | Memory Safety | Protocol Scope | Crypto Backend | Benchmarks & Operational Profile |
|---|---|---|---|---|---|
| **`rustls`** | Rust | **Compile-time memory safe** (safe Rust) | **TLS 1.2 & 1.3 only**; refuses SSLv3, TLS 1.0/1.1, RC4, CBC, static RSA, renegotiation | Pluggable `CryptoProvider` (e.g., `aws-lc-rs`, `ring`, custom FIPS providers) | Leads in Prossimo's Q1 2026 benchmarks (14 first-place finishes vs. BoringSSL's 2 and OpenSSL's 0); supports hybrid PQ (`X25519MLKEM768`) and client-side ECH; linear multi-core server scaling |
| **OpenSSL** | C / Assembly | Manual | Broadest legacy + modern support | Built-in (`libcrypto`), FIPS 140-3 validated provider available | Universal C ABI & ecosystem integration; required where legacy TLS/custom hooks or standard FIPS modules are mandated; trails in raw handshake/throughput micro-benchmarks |
| **BoringSSL** | C++ / Assembly | Manual (Google-hardened OpenSSL fork) | Trimmed modern focus | Hand-tuned assembly (`libcrypto`) | Powers Chrome, Android, and Google infra; very fast, but explicitly offers no stable ABI/API guarantees for external consumers |
| **LibreSSL** | C | Manual (OpenBSD OpenSSL fork) | Cleaned-up modern + moderate legacy | Built-in | Smaller, audited C codebase favored by BSD/lean C deployments |

### Architectural Takeaways for Selecting a TLS Stack
- **Default to `rustls`** for new Rust services, high-throughput cloud proxies, and memory-safety-first infrastructure. Its deliberate *non-features* (no automatic downgrade, no weak ciphers, no direct self-signed CA misuse by default) eliminate whole classes of misconfigurations.
- **Expect OpenSSL** (or FIPS-backed `aws-lc-rs` / custom `CryptoProvider` with `rustls`) when encountering strict FIPS 140-3 audit mandates, legacy enterprise appliances, or C-ABI drop-in constraints.

---

## 4. Security & Auditing Angle

### High-Impact TLS Misconfigurations to Audit
- **Deprecated protocols enabled:** SSLv3, TLS 1.0, or TLS 1.1 still accepted.
- **Weak TLS 1.2 cipher suites:** Static RSA key exchange (no forward secrecy), CBC-mode suites (padding oracle risks), RC4, 3DES, or NULL/EXPORT suites.
- **Broken certificate verification in clients:** Code disabling hostname checks or certificate validation (`verify=False`, `InsecureSkipVerify: true`, custom `rustls` dangerous verifier left in production).
- **Expired, self-signed, or incomplete certificate chains:** Missing intermediate certs cause validation failures in non-browser clients (CLI tools, mobile apps, backend SDKs).
- **Missing HSTS or mixed content:** Allows an active attacker on Wi-Fi/LAN to strip HTTPS on the initial HTTP request.
- **TLS termination trust gaps:** Encrypting external traffic to a load balancer while leaving internal east-west traffic unencrypted on a shared network.

---

## 5. Practical Inspection Commands

```bash
# Inspect negotiated TLS version, cipher suite, and certificate chain
openssl s_client -connect example.com:443 -servername example.com -brief </dev/null

# Dump full server certificate details (SANs, issuer, validity dates, key type)
openssl s_client -connect example.com:443 -servername example.com </dev/null 2>/dev/null \
  | openssl x509 -noout -subject -issuer -dates -ext subjectAltName

# Explicitly test whether a server rejects deprecated TLS 1.1 (should fail on hardened hosts)
openssl s_client -connect example.com:443 -servername example.com -tls1_1 </dev/null

# Observe TLS handshake + ALPN + HTTP headers with curl
curl -vI --tlsv1.3 https://example.com 2>&1 | head -n 40
```

---

## 6. References

- **IETF RFC 8446:** *The Transport Layer Security (TLS) Protocol Version 1.3* — [https://datatracker.ietf.org/doc/html/rfc8446](https://datatracker.ietf.org/doc/html/rfc8446)
- **IETF RFC 8996 (BCP 195):** *Deprecating TLS 1.0 and TLS 1.1* — [https://datatracker.ietf.org/doc/html/rfc8996](https://datatracker.ietf.org/doc/html/rfc8996)
- **IETF RFC 9325 (BCP 195):** *Recommendations for Secure Use of TLS and DTLS* — [https://datatracker.ietf.org/doc/html/rfc9325](https://datatracker.ietf.org/doc/html/rfc9325)
- **IETF RFC 9852 (BCP 195):** *New Protocols Using TLS Must Require TLS 1.3* — [https://datatracker.ietf.org/doc/html/rfc9852](https://datatracker.ietf.org/doc/html/rfc9852)
- **IETF RFC 5280:** *Internet X.509 Public Key Infrastructure Certificate and CRL Profile* — [https://datatracker.ietf.org/doc/html/rfc5280](https://datatracker.ietf.org/doc/html/rfc5280)
- **IETF RFC 9162:** *Certificate Transparency Version 2.0* — [https://datatracker.ietf.org/doc/html/rfc9162](https://datatracker.ietf.org/doc/html/rfc9162)
- **IETF RFC 6797:** *HTTP Strict Transport Security (HSTS)* — [https://datatracker.ietf.org/doc/html/rfc6797](https://datatracker.ietf.org/doc/html/rfc6797)
- **IETF RFC 9000 / 9001:** *QUIC Transport* & *Using TLS to Secure QUIC* — [https://datatracker.ietf.org/doc/html/rfc9000](https://datatracker.ietf.org/doc/html/rfc9000) | [https://datatracker.ietf.org/doc/html/rfc9001](https://datatracker.ietf.org/doc/html/rfc9001)
- **NIST SP 800-52 Rev. 2:** *Guidelines for the Selection, Configuration, and Use of TLS Implementations* — [https://csrc.nist.gov/pubs/sp/800/52/r2/final](https://csrc.nist.gov/pubs/sp/800/52/r2/final)
- **OWASP Cheat Sheet Series:** *Transport Layer Security Cheat Sheet* — [https://cheatsheetseries.owasp.org/cheatsheets/Transport_Layer_Security_Cheat_Sheet.html](https://cheatsheetseries.owasp.org/cheatsheets/Transport_Layer_Security_Cheat_Sheet.html)
- **MDN Web Docs:** *Transport Layer Security (TLS) Configuration* — [https://developer.mozilla.org/en-US/docs/Web/Security/Practical_implementation_guides/TLS](https://developer.mozilla.org/en-US/docs/Web/Security/Practical_implementation_guides/TLS)
- **Rustls Official Repository & Feature Manual:** [https://github.com/rustls/rustls/](https://github.com/rustls/rustls/) | [https://docs.rs/rustls/latest/rustls/manual/_04_features/index.html](https://docs.rs/rustls/latest/rustls/manual/_04_features/index.html)
- **Prossimo (ISRG) Benchmarks:** *Q1 2026 Rustls Performance Update* — [https://www.memorysafety.org/blog/26q1-rustls-performance/](https://www.memorysafety.org/blog/26q1-rustls-performance/) | *Rustls Server-Side Performance* — [https://www.memorysafety.org/blog/rustls-server-perf/](https://www.memorysafety.org/blog/rustls-server-perf/)
