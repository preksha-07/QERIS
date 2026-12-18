# QERIS — Scientific Limitations & Experimental Boundaries

**Authoritative Project Blueprint**: QERIS Master Project Implementation + Research Blueprint, Version 1.0  
**Audit Date**: November 29, 2026

In strict alignment with research integrity principles defined in the QERIS Master Blueprint, this document delineates the scientific boundaries, hardware assumptions, and physical limits of the current software implementation.

---

## 1. Physical Radio & OTA Transport Boundaries

* **Emulated vs Over-The-Air Network Transport**:
  * In the current test harness and interactive gateway playground, IoT device traffic and packet fragmentation are emulated within software processes and localhost HTTP/TLS sockets.
  * The current tests **do not establish physical Over-The-Air (OTA) 802.15.4, BLE 5.0, or LoRa radio transport**.
  * Packet loss, link timeouts, and MTU limits are simulated via programmatic fault injection (`fault_injector.py` and token bucket rate limiters) rather than empirical physical RF attenuation.

---

## 2. Bare-Metal Silicon & Hardware Watchdog Operation

* **Hardware Watchdog Timers (WDT)**:
  * The S3 recovery state machine implements timeout and deadlock avoidance algorithms logically.
  * It does not interact with bare-metal silicon watchdog timers (such as ESP32 hardware WDT or hardware reset pins).
* **Side-Channel Analysis (SCA) & Physical Probing**:
  * Cryptographic algorithms (ML-KEM, ML-DSA, X25519) run via standardized libraries (`liboqs` and `cryptography`).
  * The current system does not claim power analysis (DPA/CPA), electromagnetic emanation (EMA), or fault injection resistance on physical silicon.
* **Hardware Secure Elements (HSM/SE)**:
  * Key material (e.g., Ed25519 device authentication private keys) is currently stored in filesystem keyrings or environment files.
  * Integration with hardware Secure Elements (e.g., ATECC608A or TPM 2.0) is not implemented.

---

## 3. Distributed Gateway & Multi-Gateway Replay Protection

* **Single-Gateway State Scope**:
  * Rate limiting (token bucket) and session replay protection are scoped to a single gateway instance via local in-memory dictionaries and SQLite.
  * Distributed multi-gateway synchronization across edge mesh nodes (e.g., synchronized cluster state or distributed Redis/Raft consensus) is outside the single-gateway scope defined in Blueprint Version 1.0.

---

## 4. Container & Runtime Verification Status

* **Docker Daemon Availability**:
  * As audited and reported in `DOCKER_RUNTIME_VERIFICATION.md`, the host environment Docker engine was not running during this session.
  * Containerized deployment was verified through static configuration audit of `Dockerfile` and `docker-compose.yml`, but runtime multi-container networking was not verified in this specific host session.

---

## 5. Scope Boundary Compliance

* **S4 Separation**: S4 components (cloud dashboard analytics, fleet-wide ML telemetry models) remain decoupled as specified and were not integrated.
* **Benchmark Provenance**: UI Reports page clearly identifies evaluation baseline definitions without fabricating synthetic benchmark figures.

---

## 6. Pre-S4 Checkpoint Boundaries (D1 & D3)

* **D1 Client-Side Administrative Credential Scope**:
  * In the single-user local evaluation architecture, administrative API keys configured via Vite (`VITE_ADMIN_API_KEY`) are client-visible. Multi-tenant or enterprise deployments require a backend proxy, session cookie, or OAuth2/OIDC provider; this is documented as out of scope for the current local evaluation prototype.
* **D3 Playground Execution Scope**:
  * The interactive Playground executes genuine ML-KEM-512, ML-KEM-768, X25519, and AES-256-GCM primitives.
  * It operates as an isolated cryptographic evaluation tool and does not execute the full two-phase gateway handshake (DEC-1) or active session table lifecycle. This limitation is accepted and carried into S4.
