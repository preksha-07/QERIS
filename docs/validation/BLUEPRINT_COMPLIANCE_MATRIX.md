# QERIS — Master Blueprint Compliance Matrix

**Authoritative Specification**: QERIS Master Project Implementation + Research Blueprint, Version 1.0 (October 30, 2026)  
**Evaluation Scope**: S1 (Crypto/Device), S2 (Gateway/Cloud/Policy), S3 (Security State Machine/Recovery)  
**Audit Date**: November 29, 2026

---

## 1. Architectural Invariants Compliance

| Invariant | Specification Summary | Verification Evidence in Repository | Status |
|---|---|---|---|
| **Invariant I1: Non-Bypassable Security Floor** | Device-reported sensitivity is strictly untrusted. The gateway evaluates requests against authoritative signed policy. Downgrade below the policy floor is unconditionally blocked. | `qeris/s2/gateway_service.py` (`execute_flow_check`) ignores `untrusted_device_sensitivity`. Flow checks evaluate `MODE_RANK[effective_mode] < MODE_RANK[policy.minimum_mode]` and return `decision="REJECT"` / HTTP 403. Verified in `test_flow_downgrade_rejected`. | **COMPLIANT & VERIFIED** |
| **Invariant I2: Hardware-Enforced Feasibility** | The gateway never negotiates a cryptographic profile exceeding an edge device's registered hardware RAM or MTU limits. | `qeris/s2/readiness.py` (`evaluate_readiness`) inspects device RAM and MTU. If `dev.ram_bytes_available < profile.ram_required`, returns `FLOOR_UNREACHABLE`. Verified in `test_unreachable_floor_when_device_lacks_pqc_capability`. | **COMPLIANT & VERIFIED** |
| **Invariant I3: Policy Authority Verification** | Policies are verified against pinned authority public keys using canonical ML-DSA-65 signatures and domain-separated SHA-256 digests. | `qeris/s2/policy_verifier.py` & `policy_bridge.py` perform canonical JSON formatting and cryptographic signature verification against pinned authority keys. Stored in SQLite WAL store. | **COMPLIANT & VERIFIED** |
| **Invariant I4: Decoupled Dual-Leg Transport** | Device-to-Gateway (PQC/Hybrid) and Gateway-to-Cloud (Enterprise TLS) are strictly isolated cryptographic boundaries. | Gateway terminates device session via S1 primitives, decrypts payload, and forwards over distinct HTTPS client (`CloudForwardingClient` in `cloud_client.py`). Cloud database preserves sensitivity tag. | **COMPLIANT & VERIFIED** |
| **Invariant I5: Immutable Audit Logging** | All ingress decisions, policy installs, configuration changes, and state resets are written to append-only JSONL audit logs. | `GatewayAuditLogger` in `qeris/s2/audit_logger.py` logs all events with UUID, timestamp, device_id, flow_id, decision, reason, and baseline_mode. | **COMPLIANT & VERIFIED** |
| **Invariant I6: Anti-Rollback Monotonic Versioning** | Policy updates must have strictly greater version numbers (`new_version > current_version`). Stale or lower versions are rejected. | `PolicyStore.install_policy` verifies `new_doc.policy_version > current.policy_version`. Rejects updates with `PolicyVersionRollbackError`. | **COMPLIANT & VERIFIED** |
| **Invariant I7: Deterministic Failure Recovery** | Failures are classified into deterministic taxonomy classes (`SECURITY_FAILURE`, `MTU_FRAGMENTATION`, `LOSS_TIMEOUT`, `CAUSE_UNKNOWN`). Downgrades are never used as recovery. | `qeris/s3/failure_taxonomy.py` and `qeris/s2/s3_adapter.py` classify exceptions. `SECURITY_FAILURE` triggers `DISCARD_AND_LOG` and never downgrades. | **COMPLIANT & VERIFIED** |
| **Invariant I8: Policy Epoch Transition Safety** | Sessions bound to epoch $k$ are rejected if policy transitions to epoch $k+1$ where the new floor is higher than the session profile. | `SessionManager.is_session_valid_for_flow` checks session epoch against active policy epoch. Mismatched or degraded sessions are invalidated. | **COMPLIANT & VERIFIED** |

---

## 2. Decision Records (DEC-1 through DEC-4) Compliance

| Decision Record | Architecture Requirement | Implementation in System | Status |
|---|---|---|---|
| **DEC-1: Device Authentication** | Ed25519 signature over high-entropy challenge nonce and canonical transcript hash. | `qeris/s2/gateway_service.py` (`POST /api/v1/auth/challenge` and `POST /api/v1/auth/verify`) validates Ed25519 signatures over `QERIS-DEVICE-AUTH-v1\x00` transcript. | **COMPLIANT & VERIFIED** |
| **DEC-2: Multi-Flow Signed Policy Schema** | Policy documents support multi-flow policies with canonical verification bridge to S1 signing. | `qeris/s2/policy_bridge.py` bridges S1 ML-DSA-65 5-field schema to S2 multi-flow document model, preserving canonical digests. | **COMPLIANT & VERIFIED** |
| **DEC-3: PQC & Hybrid Parameters** | Retain pure ML-KEM-512 for constrained PQC and X25519 + ML-KEM-768 for hybrid mode. | `qeris/s1/pqc_kem.py`, `qeris/s1/hybrid_kem.py`, and `qeris/s2/crypto_adapter.py` enforce these exact parameter sets. WIRE_SIZE_MAP reflects 1568 bytes (PQC) and 2336 bytes (Hybrid). | **COMPLIANT & VERIFIED** |
| **DEC-4: Policy Epoch Invalidation** | Atomic epoch increments on policy installation with immediate invalidation of sub-floor active sessions. | `qeris/s2/session_manager.py` increments epoch upon `policy_store` update. Sessions with incompatible security levels are purged. | **COMPLIANT & VERIFIED** |

---

## 3. Scope Boundaries & Negative Constraints

1. **S4 Decoupling**: S4 components (cloud dashboard, cloud ML analytics) were strictly excluded from integration and did not block any S1+S2+S3 gateway capability.
2. **Secrets Protection**: No private keys or production credentials were committed or exposed.
3. **Physical vs Emulated Boundaries**: The project explicitly documents software emulation of network faults (loss, MTU fragmentation) rather than claiming bare-metal physical radio measurements.

---

## 4. Final Pre-S4 Remediation Status

| Item | Defect Summary | Resolution | Checkpoint Compliance |
|---|---|---|---|
| **D1** | Client bundle admin key fallback | Development fallback disabled in production builds (`import.meta.env.PROD`); client-side visibility explicitly documented. | **COMPLIANT** |
| **D2** | Empty state conflation with failure | Replaced silent empty catches with typed `ApiError` and explicit 4-state lifecycle. Failures never display clean state. | **COMPLIANT** |
| **D3** | Playground scope clarity | Prominent banner added explicitly distinguishing isolated primitive execution from integrated gateway session. | **COMPLIANT** |
| **D4** | Unauthenticated `/security-events` route | Removed legacy route; canonical `/api/v1/admin/security-events` protected with fail-secure auth middleware. | **COMPLIANT** |
| **D5** | Policy signature algorithm badge | Dynamic metadata mapping for `sig_alg` (ML-DSA-65) and `signature_verified` implemented. Hardcoded badge removed. | **COMPLIANT** |

