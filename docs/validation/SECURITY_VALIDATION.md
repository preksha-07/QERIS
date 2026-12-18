# QERIS — Security Controls & Cryptographic Invariants Validation

**Authoritative Blueprint**: QERIS Master Project Implementation + Research Blueprint, Version 1.0  
**Scope**: Ingress Authentication, Authorization, Anti-Rollback Policy Verification, AEAD Tamper Resistance  
**Audit Date**: November 29, 2026

---

## 1. Non-Bypassable Security Floor Enforcement (Invariant I1)

### Vulnerability Hypotheses Tested:
1. *Untrusted Device Sensitivity Claim*: Can an attacker or compromised IoT node trick the gateway into applying a weaker security profile by sending `device_reported_sensitivity: "LOW"` on a high-sensitivity or critical flow?
2. *Protocol Downgrade Attack*: Can a device capable of pure PQC (ML-KEM-512) or Hybrid negotiate Classical ECDH on a CRITICAL flow?

### Implementation & Verification Evidence:
* In `qeris/s2/gateway_service.py` (`execute_flow_check`):
  ```python
  # Untrusted device-reported sensitivity is strictly ignored for authorization
  sensitivity = policy.sensitivity
  ```
  The parameter `untrusted_device_sensitivity` is recorded in audit logs for anomaly detection but is discarded during policy authorization.
* In `qeris/s2/readiness.py` (`evaluate_readiness`):
  ```python
  if MODE_RANK[requested_mode] < MODE_RANK[minimum_mode]:
      # Strictly reject: requested mode is below authoritative security floor
      return ReadinessStatus.REJECT_SECURITY_FLOOR_VIOLATION
  ```
* Automated Verification:
  * `test_flow_downgrade_rejected`: A device offering `CLASSICAL` on `emergency_stop` (which requires `HYBRID` or `PQC`) is rejected with HTTP 403 Forbidden and `decision: "REJECT"`.
  * `test_s1_s2_flow_downgrade_rejected`: Verified end-to-end against full S1 crypto.

---

## 2. Fail-Secure Administrative Middleware

### Security Specification:
Administrative routes (`/api/v1/admin/*`) permit configuration mutation, policy installation, device quarantine, and audit log inspection. Access must be fail-secure under all conditions:
1. When no admin key is configured (`admin_api_key = None` or `""`), access must be unconditionally blocked (HTTP 403).
2. When an admin key is configured, requests lacking valid `X-Admin-Key` or `Authorization` headers must be rejected (HTTP 401).

### Implementation & Verification Evidence:
* In `qeris/s2/gateway_service.py` (`admin_auth_middleware`):
  ```python
  if request.url.path.startswith("/api/v1/admin"):
      expected_key = getattr(app.state.config, "admin_api_key", None)
      if not expected_key:
          return Response(
              content='{"detail": "Forbidden: Admin API access is disabled because no admin API key is configured"}',
              status_code=403,
              media_type="application/json",
          )
      admin_hdr = request.headers.get("X-Admin-Key")
      auth_hdr = request.headers.get("Authorization")
      is_authorized = (
          admin_hdr == expected_key or
          auth_hdr == f"Bearer {expected_key}" or
          auth_hdr == expected_key
      )
      if not is_authorized:
          return Response(
              content='{"detail": "Unauthorized: Invalid or missing admin API key"}',
              status_code=401,
              media_type="application/json",
          )
  ```
* Automated Verification:
  * `test_admin_auth_fail_secure_when_key_unset`: Tested both `admin_api_key=None` and `admin_api_key=""`, confirming HTTP 403 Forbidden.
  * `test_admin_auth_authorized_with_correct_key`: Tested valid header, confirming HTTP 200.

---

## 3. Cryptographic Policy Verification & Anti-Rollback (Invariants I3 & I6)

### Security Specification:
* Policy documents must be signed by an authorized root authority using ML-DSA-65 (FIPS 204) or Ed25519.
* Signatures must cover a canonical JSON serialization prefixed with domain separation bytes (`QERIS-POLICY-v1:`).
* Updates must strictly enforce monotonic versioning (`new_version > current_version`). Stale policies or replay attacks must be rejected.

### Implementation & Verification Evidence:
* In `qeris/s2/policy_verifier.py` & `qeris/s2/policy_bridge.py`:
  * Domain separation applied to SHA-256 policy digest.
  * Public key pinned to `DEFAULT_AUTHORITY_ID`.
* In `qeris/s2/policy_store.py`:
  * Rejects versions with `new_version <= current_version` raising `PolicyVersionRollbackError`.
* Automated Verification:
  * `test_untrusted_authority_policy_rejected`: Verified rejection of signatures from unpinned authorities.
  * `test_policy_epoch_guard_invalidates_stale_session`: Verified that old session contexts are purged upon epoch advance.

---

## 4. Device Mutual Authentication (DEC-1)

### Security Specification:
Constrained IoT edge nodes authenticate to the gateway using Ed25519 digital signatures over a high-entropy 32-byte challenge nonce and canonical handshake transcript hash.

### Implementation & Verification Evidence:
* Gateway issues challenge nonce with expiration timestamp.
* Device signs `QERIS-DEVICE-AUTH-v1\x00` || challenge || timestamp || device_id || handshake_id.
* Gateway verifies signature against registered device public key.
* Automated Verification: `test_s1_s2_ed25519_device_authentication`.

---

## 5. AEAD Integrity & Tamper Resistance (Invariant I7)

### Security Specification:
Telemetry envelopes transmitted between IoT device and gateway are encrypted with AES-256-GCM. Any byte-level tampering in transmission must result in authentication tag failure and immediate quarantine classification under S3 `SECURITY_FAILURE`.

### Implementation & Verification Evidence:
* In `qeris/s1/` and `qeris/s2/crypto_adapter.py`: AES-256-GCM authenticated encryption.
* Automated Verification:
  * `test_aead_tampering_triggers_s3_security_failure`: Modified 1 byte in ciphertext. Decryption threw authentication error; S3 integration adapter classified exception as `SECURITY_FAILURE` with `DISCARD_AND_LOG`.

---

## 6. Secrets & Key Material Audit

* **Audit Finding**: No private keys, authority private PEM files, API keys, or cloud credentials are committed into git tracking.
* **Audit Checklist**:
  * `.gitignore` covers `*.key`, `*.pem`, `*.db`, `*.jsonl`, `__pycache__/`, `.env`.
  * Local development authority keys in `qeris/s2/.authority_keys/` are generated ephemerally if not present and are excluded from git.

---

## 7. Pre-S4 Security Hardening (D1 & D4 Remediation)

1. **D1: Development Key Containment**:
   - `qeris-admin-dev-key` is strictly restricted to local dev mode (`import.meta.env.DEV`).
   - Production bundles do not silently fall back to insecure defaults.
   - Client-side visibility of Vite environment variables is explicitly documented.

2. **D4: Unauthenticated Security Events Alias Removal**:
   - The unauthenticated `@app.get("/security-events")` route was removed.
   - The canonical `GET /api/v1/admin/security-events` endpoint strictly enforces `admin_auth_middleware`, returning HTTP 401 when the admin API key is missing or invalid. Verified via automated tests in `tests/test_ui_backend_endpoints.py`.
