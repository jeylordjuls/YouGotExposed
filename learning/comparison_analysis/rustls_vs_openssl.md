# Comparative Analysis: `rustls` (+ `aws-lc-rs` / `ring`) vs. OpenSSL (`libssl` + `libcrypto`)

> **Related module:** For TLS 1.2/1.3 protocol mechanics, X.509 PKI, and QUIC fundamentals, see [03 — TLS & Cryptographic Transport](../network_security/03_tls_and_cryptographic_transport.md).

---

## Scope: Framing an Apples-to-Apples Comparison

OpenSSL and `rustls` do not cover the exact same architectural boundary. Comparing them accurately requires separating the **TLS protocol state machine** from the **underlying cryptographic primitives**:

```text
OpenSSL (Monolithic Toolkit)               Rustls Stack (Modular)
┌──────────────────────────────┐           ┌──────────────────────────────────┐
│  openssl CLI / PKI / CMS     │           │  (Out of scope for rustls)       │
├──────────────────────────────┤           ├──────────────────────────────────┤
│  libssl  (TLS / DTLS)        │  ◄═════►  │  rustls  (TLS 1.2 / 1.3 engine)  │  ◄── Direct comparison
├──────────────────────────────┤           ├──────────────────────────────────┤
│  libcrypto (Primitives,      │  ◄─ ─ ─►  │  CryptoProvider (pluggable):     │
│  X.509, FIPS provider)       │           │   • aws-lc-rs (default, AWS-LC)  │
│                              │           │   • ring (opt-in)                │
│                              │           │  + rustls-webpki / platform cert │
└──────────────────────────────┘           └──────────────────────────────────┘
```

- **OpenSSL** bundles TLS/DTLS (`libssl`), general-purpose cryptographic primitives and X.509 tooling (`libcrypto`), a CLI, and a validated FIPS provider into a single C/Assembly suite.
- **`rustls`** is strictly a **TLS 1.2 and TLS 1.3 protocol engine** written in safe Rust. It delegates low-level cryptographic math to a pluggable `CryptoProvider` (defaulting to `aws-lc-rs`, or optionally `ring`).
- **Key nuance:** Because `aws-lc-rs` wraps **AWS-LC** (a C/Assembly fork of Google's BoringSSL, originally forked from OpenSSL), the practical differences between `rustls` and OpenSSL stem primarily from **protocol-layer memory safety, API ergonomics, concurrency/locking architecture, and strict protocol policy**—not "pure Rust math vs. C math."

---

## Executive Summary Matrix

| Dimension | `rustls` (+ `aws-lc-rs` / `ring`) | OpenSSL (`libssl` + `libcrypto`) |
|---|---|---|
| **Primary Language** | Safe Rust (protocol layer) + C/Asm (`aws-lc-rs` / `ring` crypto) | C + hand-tuned Assembly throughout |
| **Memory Safety (TLS parser & state machine)** | Compile-time enforced by Rust ownership/bounds checking | Manual memory management |
| **Historical CVE Pattern** | Logic, DoS, and protocol edge-case bugs; **no memory-corruption CVEs in `rustls`** | Recurring memory-corruption CVEs (buffer overflows, OOB read/write) **plus** protocol logic bugs |
| **Protocol Support** | TLS 1.2 & TLS 1.3 only (no SSLv3, TLS 1.0/1.1, DTLS, weak ciphers) | Full spectrum (TLS 1.3 down to legacy protocols, DTLS, native QUIC in 3.5+, custom engines/providers) |
| **Post-Quantum (Hybrid KEM)** | `X25519MLKEM768` via `aws-lc-rs` (not supported on `ring`) | Supported & enabled by default since OpenSSL 3.5 (`X25519MLKEM768`, ML-KEM, ML-DSA, SLH-DSA) |
| **Handshake & Throughput (Q1 2026)** | 1st place in **14/16** Prossimo benchmark scenarios; linear multi-core scaling | 3rd place in **12/16** scenarios; higher handshake latency & scaling overhead |
| **FIPS 140-3 Compliance** | Supported via `--features=fips` + `aws-lc-rs` (CMVP **#4816**, active through 2029) | Mature FIPS Providers (CMVP **#4985** for 3.1.2; **#5586** for 3.5.9, active through 2031) |
| **C-ABI / Ecosystem Integration** | Native Rust; C access via `rustls-ffi` and experimental `libssl`-only Nginx shim `rustls-openssl-compat` | Universal C ABI; default system TLS across Linux distros, Python, Node.js, HAProxy, etc. |

---

## 1. CVE History & Vulnerability Classes

The most important security insight from comparing CVE histories is **not** that Rust software has zero bugs—it is that **memory safety eliminates the highest-severity class of vulnerabilities (remote memory disclosure and remote code execution via memory corruption)** while leaving protocol-logic and availability bugs as the primary remaining surface.

### `rustls` Security Advisory History

Tracked via the [RustSec Advisory Database](https://rustsec.org/packages/rustls.html) and [GitHub Security Advisories](https://github.com/rustls/rustls/security/advisories), `rustls` has **zero memory-corruption CVEs** in its Rust TLS implementation. Its documented vulnerabilities fall into DoS, protocol-state edge cases, and secret-redaction mistakes:

| Advisory / CVE | Date | Severity | Class | Summary |
|---|---|---|---|---|
| **CVE-2024-32650** (`RUSTSEC-2024-0336` / `GHSA-6g7w-8wpp-frhj`) | Apr 2024 | High | Availability (DoS) | `ConnectionCommon::complete_io()` could enter an infinite loop on crafted network input |
| **CVE-2024-11738** (`RUSTSEC-2024-0399` / `GHSA-qg5g-gv98-5ffh`) | Nov 2024 | Unrated (RustSec) | Availability (DoS) | Network-reachable panic in `Acceptor::accept()` on fragmented TLS `ClientHello` in `0.23.13–0.23.17` (fixed in `0.23.18`) |
| **RUSTSEC-2026-0285** (`GHSA-2mjx-qc3c-rqvc`) | Sep 2026 | Medium | Protocol Logic | TLS 1.3 handshake messages incorrectly accepted across encryption level boundaries (same RFC 8446 §5.1 bug class as Go's `CVE-2025-61730`) |
| **CVE-2026-123609** (`RUSTSEC-2026-0346`) | Oct 2026 | Medium | Info Disclosure | Derived `Debug` impls on client session values exposed TLS secrets if logged by custom `ClientSessionStore` implementations (fixed in `0.23.46`) |
| **CVE-2026-123611** (`RUSTSEC-2026-0349`) | Oct 2026 | Low | Downgrade Logic | Unauthenticated `ServerHello` could poison per-name key-share hints, downgrading later handshakes from hybrid PQ (`X25519MLKEM768`) to classical X25519 (fixed in `0.23.46`) |
| **RUSTSEC-2026-0348** (`GHSA-h2v8-394m-p7vv`) | Oct 2026 | Low | Resource Exhaustion | Optional (off-by-default) Brotli cert decompression could allocate up to 1 GiB before authentication (fixed in `0.23.46`) |
| **RUSTSEC-2026-0347** (`GHSA-vp88-798v-h67f`) | Oct 2026 | Low | Protocol Logic (ECH) | Buffered app data could be sent to authenticated outer server on ECH rejection in `0.23.44–0.23.45` (fixed in `0.23.46`) |

### OpenSSL Notable CVE History

Tracked via the [OpenSSL Vulnerabilities Index](https://www.openssl-library.org/news/vulnerabilities/), OpenSSL carries a multi-decade history of **both** memory-corruption vulnerabilities (across `libssl` and `libcrypto`) and complex TLS/ASN.1 logic bugs. Severities below reflect OpenSSL's official ratings:

| CVE | Date | OpenSSL Severity | Layer / Class | Summary |
|---|---|---|---|---|
| **CVE-2014-0160** (*Heartbleed*) | Apr 2014 | Critical (pre-policy era; universally rated Critical) | `libssl` — Memory Corruption (OOB Read) | Missing bounds check in TLS Heartbeat extension allowed remote attackers to read up to 64 KB of heap memory per request in `1.0.1–1.0.1f` (fixed in `1.0.1g`) |
| **CVE-2022-3602** & **CVE-2022-3786** | Nov 2022 | High | `libcrypto` (X.509) — Memory Corruption (Stack Overflow) | X.509 email-address Punycode decoding allowed 4-byte (`3602`) and variable-length (`3786`) stack buffer overflows during certificate verification in `3.0.0–3.0.6` (fixed in `3.0.7`) |
| **CVE-2025-9230** | Sep 2025 | Moderate | `libcrypto` (CMS) — Memory Corruption (OOB Read/Write) | Out-of-bounds read and write in RFC 3211 KEK Unwrap during CMS password-based decryption (fixed in `3.0.18`, `3.2.6`, `3.3.5`, `3.4.3`, `3.5.4`) |
| **CVE-2026-28386** | Apr 2026 | Low | `libcrypto` (FIPS 3.6) — Memory Corruption (OOB Read) | Out-of-bounds read in AES-CFB-128 on x86-64 with AVX-512/VAES affecting OpenSSL `3.6` (fixed in `3.6.2`; CFB is not used in TLS/DTLS) |
| **CVE-2026-35190** | Nov 2026 | Low | `libssl` (TLS 1.3) — Memory Corruption (OOB Read) | Out-of-bounds read in TLS 1.3 `ClientHello` key-share processing (`tls_parse_ctos_key_share`) when Suite B cert flags are set (fixed Dec 1, 2026 in `3.5.10`, `4.0.4`, `4.1.1`) |
| **CVE-2026-120665** | Dec 2026 | Moderate | `libssl` — Protocol Logic (ECH) | ECH Server Name Verification Bypass after `HelloRetryRequest` in OpenSSL `4.1.0` (fixed in `4.1.1`) |

### Takeaway from the CVE Comparison
- **Compare `CVE-2026-120665` (OpenSSL) and `RUSTSEC-2026-0347` (`rustls`):** Complex new TLS specifications like Encrypted Client Hello (ECH) produce logic bugs in *every* language.
- **Compare `CVE-2014-0160` / `CVE-2022-3602` / `CVE-2026-35190` against `rustls`:** Untrusted wire parsing (TLS extensions, key-share lists, ASN.1/X.509) written in C repeatedly yields out-of-bounds reads/writes and stack overflows—the exact bug class safe Rust eliminates at compile time.
- **Caveat on the Crypto Boundary:** Because `rustls` invokes C/Assembly inside `aws-lc-rs` or `ring` for cryptographic primitives, memory-safety bugs in the *crypto backend* remain theoretically possible; however, the complex, attacker-facing **TLS parser, framing, and state machine** stay entirely inside safe Rust.

---

## 2. Known Companies, Applications & Migrations

### Production Adopters & Migrations to `rustls`

| Organization / Project | How `rustls` Is Used / Migration Story |
|---|---|
| **FIS** (Global Fintech) | Migrated critical internal Nginx infrastructure from OpenSSL to `rustls` in a few hours of engineering effort using `rustls-openssl-compat`—without modifying or recompiling Nginx (Dec 2024). |
| **ISRG / Let's Encrypt** | Funds `rustls` development through its **Prossimo** memory-safety initiative and announced plans (May 2024) to begin replacing OpenSSL with `rustls` in Let's Encrypt infrastructure. |
| **1Password** | Documented production adopter of `rustls` for memory-safe TLS transport (cited by Prossimo). |
| **Google Fuchsia** | Uses `rustls` inside Fuchsia's networking/TLS stack (cited by Prossimo). |
| **Fly.io** | Uses `rustls` in its edge/cloud networking infrastructure (cited by Prossimo). |
| **Linkerd** (CNCF Service Mesh) | Uses `rustls` in its Rust data-plane proxy (`linkerd2-proxy`) for cluster-wide mTLS, including FIPS 140-3 and post-quantum support in Linkerd 2.19+. |
| **Apache `httpd`** | Ships **`mod_tls`** (powered by `rustls` via `rustls-ffi`) since `httpd 2.4.52` as a memory-safe alternative to OpenSSL's `mod_ssl`—and supports running `mod_tls` and `mod_ssl` side-by-side in the same server instance. |
| **curl** | Supports building with `rustls` (via `rustls-ffi`) as a selectable memory-safe TLS backend alongside OpenSSL and BoringSSL. |
| **Nginx (via `rustls-openssl-compat`)** | Experimental `libssl` compatibility shim (`rustls-libssl-nginx`) targeting Nginx on Ubuntu 22.04/24.04 LTS and Fedora 40 without recompilation (still requires OpenSSL's `libcrypto`). |
| **Rust Networking Ecosystem** | Standard TLS engine for `tokio-rustls`, `hyper`, `reqwest`, `hickory-dns`, `ntpd-rs`, and `quinn` (QUIC). |

### Where OpenSSL Remains the Default Backbone

- **Operating System Defaults:** Default system TLS library (`libssl`/`libcrypto`) across Debian, Ubuntu, RHEL, Fedora, and SUSE—managed centrally via OS security updates and system-wide crypto policies (`update-crypto-policies`).
- **Major Language Runtimes & Databases:** Powers CPython's standard `ssl` module, Node.js (default builds), Ruby, PHP, PostgreSQL, MySQL/MariaDB, and OpenSSH (crypto primitives).
- **Enterprise Infrastructure:** Default TLS backend for Apache `mod_ssl`, standard Nginx packages, HAProxy, enterprise load balancers, and legacy appliances.

---

## 3. Memory Safety & Attack Surface Design

| Aspect | `rustls` | OpenSSL |
|---|---|---|
| **Default Security Posture** | "Secure by default, hard to misuse": refuses SSLv2/v3, TLS 1.0/1.1, RC4, 3DES, CBC-MAC-then-encrypt, static RSA, TLS compression, renegotiation, and automatic downgrade | Permissive & configurable: supports broad historical standards; safe deployment depends heavily on correct runtime configuration and policy |
| **Self-Signed Certificate Pitfall** | Default verifier refuses to treat a trust anchor as both CA and end-entity cert (reducing X.509 path-building risk); disabling auth requires explicitly opting into a `dangerous` API | Allows broad custom verification callbacks and legacy path-building flags that are frequently misconfigured |
| **Global Mutable State** | Minimal (in `0.23`, an optional process-default `CryptoProvider` exists; in the upcoming `0.24`, providers are passed explicitly into `ClientConfig` / `ServerConfig`) | Extensive global initialization, error queues, and provider/engine state |
| **Codebase Complexity** | Compact, focused solely on TLS 1.2/1.3 | Very large C codebase supporting ASN.1, CMS, PKCS#7/12, S/MIME, engines, providers, legacy TLS, and DTLS |

---

## 4. Handshake & Server-Scaling Performance

### Prossimo Q1 2026 Benchmarks (Tested March 2026)

Comparing `rustls 0.23.37` (`aws-lc-rs 1.16.0`), `OpenSSL 3.6.1`, and `BoringSSL` (March 2026 snapshot) across 16 core handshake and bulk-throughput scenarios:

| Library | 1st Place | 2nd Place | 3rd Place |
|---|---|---|---|
| **`rustls`** | **14** | 2 | 0 |
| **BoringSSL** | 2 | 10 | 4 |
| **OpenSSL** | 0 | 4 | **12** |

### Why `rustls` Outperforms OpenSSL on Modern Servers
1. **Multi-Core Scaling & Contention:** OpenSSL 3.x introduced a dynamic provider architecture that added significant locking and dispatch overhead under high concurrency; while OpenSSL improved across 3.x releases, handshake latency still degrades more noticeably as core counts scale. In Prossimo's 80-core ARM server testing, `rustls` scaled nearly linearly with roughly **2x lower core handshake latency** than OpenSSL.
2. **Session Ticket Key Rollover Optimization:** Stateless TLS resumption encrypts session tickets using rotating keys. `rustls` uses an `RwLock` (rather than a contended mutex) for ticket key rotation and defaults to 2 tickets per handshake (matching OpenSSL/BoringSSL), keeping P90/P99 tail latencies tight under heavy load.
3. **Upcoming Full-Duplex "Split Mode" (`rustls 0.24`):** Designed to split an established TLS connection into concurrent sender and receiver objects usable across two threads (matching `tokio`'s full-duplex pattern), potentially doubling single-connection throughput where other TLS libraries remain serialized per connection.

---

## 5. FIPS 140-3 & Regulatory Compliance

A common outdated myth is that `rustls` cannot be used in FIPS-regulated environments. As of 2025–2026, **both stacks have active NIST CMVP FIPS 140-3 validations**, though their operational maturity differs:

| Factor | `rustls` FIPS Mode | OpenSSL FIPS Provider |
|---|---|---|
| **Validated Module** | **AWS-LC Cryptographic Module** (`aws-lc-rs` / `aws-lc-fips-sys`) | **OpenSSL FIPS Provider** (separate validated module loaded by OpenSSL 3.x) |
| **Active NIST CMVP Certificate(s)** | **#4816** (FIPS 140-3 Level 1, active through **Sep 30, 2029**) | **#4985** (OpenSSL 3.1.2, active through **Mar 10, 2030**) and **#5586** (OpenSSL 3.5.9, active through **Nov 12, 2031**) |
| **How It's Enabled** | `rustls = { features = ["fips"] }` + `default_fips_provider()`, verified at runtime with `ClientConfig::fips()` / `ServerConfig::fips()` | Load `fips` provider via `openssl.cnf` or `OSSL_PROVIDER_load(NULL, "fips")`; often pre-integrated in RHEL/Ubuntu Pro FIPS images |
| **Operational Caveats** | Requires `aws-lc-rs` (`ring` is not FIPS validated); adds `cmake` & `go` build dependencies; `rustls-ffi` FIPS mode is still marked **experimental** and requires dynamic linking on macOS/Windows | Widely recognized by government/enterprise auditors out of the box; OS vendors maintain validated packages and system-wide FIPS toggles |

---

## 6. Legacy Interoperability & Protocol Policy

- **Where `rustls` intentionally says "No":** If your infrastructure must communicate with legacy payment terminals, old medical/industrial IoT appliances, or ancient enterprise middleware that only speaks **TLS 1.0/1.1**, static RSA, or discrete-log DH, `rustls` **will refuse the connection** by design.
- **Pragmatic Migration Pattern (Hybrid / Isolated Legacy):** Rather than keeping an entire fleet on OpenSSL because of 1% legacy clients, follow the pattern demonstrated by Apache `httpd` (`mod_tls` + `mod_ssl`) and OWASP's TLS Cheat Sheet:
  - Terminate modern TLS 1.2/1.3 traffic on **`rustls`**.
  - Isolate mandatory end-of-life legacy clients onto a dedicated, tightly segmented endpoint backed by OpenSSL with no access to unrelated sensitive services.

---

## 7. C-ABI, FFI & Drop-in Integration

| Integration Path | Mechanism | Maturity & Trade-offs |
|---|---|---|
| **Native Rust (`rustls`)** | Direct crate dependency (`tokio-rustls`, `hyper-rustls`, `quinn`) | First-class ergonomics, zero FFI boundary overhead, compile-time type safety |
| **C / C++ via `rustls-ffi`** | Official C header/ABI (`cargo capi`) used by `curl` and Apache `mod_tls` | Clean, modern C API with explicit panic boundaries and FIPS APIs; requires adopting `rustls-ffi`'s API rather than existing OpenSSL calls |
| **OpenSSL Shim (`rustls-openssl-compat`)** | Experimental partial reimplementation of OpenSSL 3's `libssl` ABI (still requires `libcrypto`) | Enables zero-recompile Nginx migration on targeted distros (Ubuntu 22.04/24.04, Fedora 40 — as used by FIS) and `curl` on Ubuntu 22.04; does not cover arbitrary OpenSSL consumers |
| **OpenSSL Native C ABI** | Direct dynamic/static linking (`libssl.so`, `libcrypto.so`) | Unmatched ecosystem compatibility across decades of C, C++, Python, Ruby, and enterprise software |

---

## 8. Decision Framework: When to Choose Which

### Choose `rustls` (+ `aws-lc-rs`) when:
- You are building **new cloud-native services, proxies, API gateways, or Rust infrastructure**.
- **Memory safety** in network-facing parsers is a primary security requirement (aligned with CISA/ONCD memory-safety guidance).
- You want **top-tier handshake speed and multi-core server scaling** without legacy configuration footguns.
- You run **Nginx or Apache** on modern TLS 1.2/1.3 traffic and want a low-risk migration path (`rustls-openssl-compat` / `mod_tls`).
- You need modern **hybrid post-quantum key exchange (`X25519MLKEM768`)** or **FIPS 140-3** inside a Rust stack.

### Stick with OpenSSL when:
- You must maintain **drop-in C ABI compatibility** across a large existing C/C++/Python/enterprise stack where rewriting or shimming TLS calls isn't justified.
- You have hard business requirements for **DTLS**, **legacy TLS 1.0/1.1**, or custom **OpenSSL ENGINE/provider hooks**.
- Your compliance team requires **OS-vendor-managed FIPS 140-3 packages** (e.g., RHEL/Ubuntu Pro FIPS mode) with zero custom CMake/Go build-chain changes.
- You need a single toolkit that handles **both** TLS and broad non-TLS cryptography (CMS, S/MIME, PKCS#12, X.509 CA tooling) under one roof.

---

## References

- **Rustls Project & Manuals:**
  - Official Repository — [https://github.com/rustls/rustls/](https://github.com/rustls/rustls/)
  - Protocol Features & Non-Features — [https://docs.rs/rustls/latest/rustls/manual/_04_features/index.html](https://docs.rs/rustls/latest/rustls/manual/_04_features/index.html)
  - FIPS 140-3 Guidance — [https://docs.rs/rustls/latest/rustls/manual/_06_fips/index.html](https://docs.rs/rustls/latest/rustls/manual/_06_fips/index.html)
  - `rustls-ffi` C Bindings — [https://github.com/rustls/rustls-ffi/](https://github.com/rustls/rustls-ffi/)
  - `rustls-openssl-compat` Experimental Shim — [https://github.com/rustls/rustls-openssl-compat](https://github.com/rustls/rustls-openssl-compat)
- **CVE & Security Advisory Databases:**
  - RustSec Advisories for `rustls` — [https://rustsec.org/packages/rustls.html](https://rustsec.org/packages/rustls.html)
  - `rustls` GitHub Security Advisories — [https://github.com/rustls/rustls/security/advisories](https://github.com/rustls/rustls/security/advisories)
  - OpenSSL Vulnerabilities Index — [https://www.openssl-library.org/news/vulnerabilities/](https://www.openssl-library.org/news/vulnerabilities/)
  - OpenSSL 3.5 Series Release Notes (ML-KEM / QUIC / LTS) — [https://www.openssl-library.org/news/openssl-3.5-notes/](https://www.openssl-library.org/news/openssl-3.5-notes/)
  - OpenSSL Heartbleed Advisory (CVE-2014-0160) — [https://www.openssl-library.org/news/secadv/20140407.txt](https://www.openssl-library.org/news/secadv/20140407.txt)
  - OpenSSL X.509 Buffer Overflows (CVE-2022-3602 & CVE-2022-3786) — [https://openssl-library.org/post/2022-11-01-email-address-overflows/](https://openssl-library.org/post/2022-11-01-email-address-overflows/)
  - OpenSSL Advisories for CVE-2026-28386 & CVE-2026-35190 — [https://www.openssl-library.org/news/secadv/20260407.txt](https://www.openssl-library.org/news/secadv/20260407.txt) | [https://www.openssl-library.org/news/secadv/20261117.txt](https://www.openssl-library.org/news/secadv/20261117.txt)
- **Benchmarks & Production Adoption (Prossimo / ISRG):**
  - Q1 2026 Rustls Performance Update — [https://www.memorysafety.org/blog/26q1-rustls-performance/](https://www.memorysafety.org/blog/26q1-rustls-performance/)
  - Rustls Server-Side Performance — [https://www.memorysafety.org/blog/rustls-server-perf/](https://www.memorysafety.org/blog/rustls-server-perf/)
  - Adoption & FIS Nginx Migration — [https://www.memorysafety.org/blog/rustls-adoption-grows/](https://www.memorysafety.org/blog/rustls-adoption-grows/)
  - Rustls OpenSSL & Nginx Compatibility Layer — [https://www.memorysafety.org/blog/rustls-nginx-compatibility-layer/](https://www.memorysafety.org/blog/rustls-nginx-compatibility-layer/)
  - Apache `httpd` `mod_tls` Integration — [https://www.memorysafety.org/blog/memory-safe-httpd/](https://www.memorysafety.org/blog/memory-safe-httpd/)
  - `curl` Memory-Safe TLS Initiative — [https://www.memorysafety.org/initiative/curl/](https://www.memorysafety.org/initiative/curl/)
- **FIPS 140-3 & Compliance:**
  - NIST CMVP Certificate #4816 (AWS-LC Cryptographic Module) — [https://csrc.nist.gov/projects/cryptographic-module-validation-program/certificate/4816](https://csrc.nist.gov/projects/cryptographic-module-validation-program/certificate/4816)
  - OpenSSL 3.1.2 FIPS 140-3 Validation (#4985) — [https://openssl-library.org/post/2025-03-11-fips-140-3/](https://openssl-library.org/post/2025-03-11-fips-140-3/)
  - OpenSSL Validated FIPS Modules & CVEs (#4985, #5586) — [https://openssl-library.org/news/fips-cve/](https://openssl-library.org/news/fips-cve/)
  - Buoyant Enterprise for Linkerd Release Notes (mTLS / FIPS / `rustls`) — [https://docs.buoyant.io/release-notes/buoyant-enterprise-linkerd/](https://docs.buoyant.io/release-notes/buoyant-enterprise-linkerd/)
