# QERIS — Integrated System Test Execution Results

**Execution Date**: November 29, 2026  
**Environment**: Windows 11, Python 3.13.14 (Virtual Environment: `C:\Users\sahan\.vscode\Qeris-1\.venv`), Node.js v24.22.1, npm 11.19.1  
**Command Executed**: `python -m pytest qeris/s1/tests qeris/s2/tests qeris/s3 tests/ -v`

---

## 1. Overall Test Execution Summary

```
============================= test session starts =============================
platform win32 -- Python 3.13.14, pytest-9.2.0, pluggy-1.7.0
rootdir: C:\Users\sahan\.vscode\Qeris-1\QERIS-INTEGRATION
plugins: anyio-4.15.1, subtests-0.14.1

TOTAL TEST RESULTS:
370 PASSED, 15 SUBTESTS PASSED, 0 FAILED, 1 WARNING in 13.90s
```

---

## 2. Test Breakdown by Subsystem

### 2.1 S1 — Cryptography and Device Simulation (126 Tests)
* **KATs & Known Answer Tests**:
  * Pure PQC ML-KEM-512 key generation, encapsulation, decapsulation: **PASSED**
  * Classical X25519 ECDH key generation, shared secret derivation: **PASSED**
  * Hybrid X25519 + ML-KEM-768 key generation, dual encapsulation, combiner KDF: **PASSED**
  * Ed25519 signature generation and verification: **PASSED**
  * ML-DSA-65 (FIPS 204) policy signature generation and verification: **PASSED**
  * AES-256-GCM AEAD authenticated encryption and tampering detection: **PASSED**
* **Device Emulation**:
  * ESP32 RAM constraint enforcement: **PASSED**
  * Canonical transcript hash calculation: **PASSED**

### 2.2 S2 — Gateway, Policy Store, and Cloud Forwarder (91 Tests)
* **Policy Store & Verification**:
  * Canonical JSON serialization and domain separation (`QERIS-POLICY-v1:`): **PASSED**
  * Anti-rollback monotonic versioning (`PolicyVersionRollbackError`): **PASSED**
  * SQLite WAL mode persistence and transactional policy replacement: **PASSED**
  * Untrusted authority rejection: **PASSED**
* **Gateway Service & Readiness**:
  * Invariant I1 sensitivity floor enforcement (untrusted device sensitivity ignored): **PASSED**
  * Invariant I2 hardware constraint evaluation (RAM/MTU checks): **PASSED**
  * Token bucket rate limiting: **PASSED**
  * Fail-secure administrative middleware (HTTP 403 on missing key, HTTP 401 on invalid key): **PASSED**
  * Cloud forwarding client and outage buffer queuing: **PASSED**
  * Structured JSONL audit logging: **PASSED**

### 2.3 S3 — Security State Machine & Recovery Controller (137 Tests)
* **Security State Machine**:
  * Deterministic transition graph across Normal, Degraded, Quarantined, and Recovery states: **PASSED**
  * Non-downgrading security invariants: **PASSED**
* **Failure Taxonomy**:
  * Classification of `SECURITY_FAILURE`, `MTU_FRAGMENTATION`, `LOSS_TIMEOUT`, `CAUSE_UNKNOWN`: **PASSED**
  * Recovery actions (`DISCARD_AND_LOG`, `REFRAGMENT`, `EXTEND_TIMEOUT`, `OBSERVE_AND_WAIT`): **PASSED**
  * Unreachable floor quarantine triggers: **PASSED**

### 2.4 S1 + S2 + S3 Cross-Module Integration Suite (`tests/test_s1_s2_s3_integration.py` — 11 Tests)
| Test Name | Verified Integration Path | Result |
|---|---|---|
| `test_s1_s2_full_kem_handshake_flow` | Authentic ML-KEM-512 / Hybrid KEM exchange through gateway readiness and session creation. | **PASSED** |
| `test_s1_s2_ed25519_device_authentication` | DEC-1 Ed25519 challenge-response handshake over canonical transcript. | **PASSED** |
| `test_s1_s2_flow_downgrade_rejected` | Invariant I1: Device attempting CLASSICAL on CRITICAL flow is rejected with HTTP 403. | **PASSED** |
| `test_unreachable_floor_when_device_lacks_pqc_capability` | Invariant I2: Constrained node unable to support PQC triggers `FLOOR_UNREACHABLE`. | **PASSED** |
| `test_aead_tampering_triggers_s3_security_failure` | AEAD ciphertext modification triggers integrity error, categorized by S3 as `SECURITY_FAILURE`. | **PASSED** |
| `test_replay_attack_rejected_by_rate_limiter` | Rapid replayed ingress triggers rate-limit token bucket exhaustion. | **PASSED** |
| `test_policy_epoch_guard_invalidates_stale_session` | Invariant I8: Session negotiated under epoch $k$ rejected after policy upgrade to epoch $k+1$. | **PASSED** |
| `test_policy_bridge_unifies_s1_signature_with_s2_store` | S1 ML-DSA-65 signed policy verified and installed into S2 SQLite policy store. | **PASSED** |
| `test_untrusted_authority_policy_rejected` | Policy signed by unpinned authority key is rejected with `PolicySignatureError`. | **PASSED** |
| `test_audit_trail_captures_all_events` | Gateway audit logger writes machine-readable records for every ingress decision. | **PASSED** |
| `test_telemetry_decryption_and_forwarding` | End-to-end device encryption, gateway decryption, and forwarding to cloud egress. | **PASSED** |

### 2.5 Repaired UI Endpoints Suite (`tests/test_ui_backend_endpoints.py` — 5 Tests)
| Test Name | Verified Capability | Result |
|---|---|---|
| `test_gateway_status_metrics` | `/api/v1/gateway/status` returns dynamic device and flow counts with authority ID. | **PASSED** |
| `test_check_flow_api_alias` | `/api/v1/check-flow` operates identically to `/check-flow`. | **PASSED** |
| `test_crypto_demo_execution` | `/api/v1/crypto-demo` executes real KEM (Classical, Hybrid, PQC) and AES-256-GCM. | **PASSED** |
| `test_security_events_endpoint` | `/api/v1/admin/security-events` extracts security violations from audit logs. | **PASSED** |
| `test_admin_devices_and_policies` | `/api/v1/admin/devices` and `/api/v1/admin/policy` return enrolled profiles and active policies. | **PASSED** |

---

## 3. Frontend Production Build Verification

```
> ui@0.0.0 build
> tsc -b && vite build

vite v5.4.21 building for production...
transforming...
✓ 2563 modules transformed.
rendering chunks...
computing gzip size...
dist/index.html                   0.65 kB │ gzip:   0.41 kB
dist/assets/index-C6QZ3pVI.css    9.74 kB │ gzip:   2.74 kB
dist/assets/index-BNQxvcKq.js   596.29 kB │ gzip: 176.77 kB
✓ built in 11.21s
```
* **TypeScript Compilation**: 0 errors.
* **Asset Bundling**: Clean production output in `ui/dist/`.
