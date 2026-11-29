# QERIS — Complete API Inventory & Interface Specification

**System**: QERIS Gateway (`port 8000`) & QERIS Cloud Telemetry Service (`port 8001`)  
**Specification Date**: November 29, 2026  
**Status**: ACTIVE & AUDITED

---

## 1. Gateway Public & Edge Ingress Endpoints (Port 8000)

These endpoints handle IoT device ingress, flow evaluation, mutual authentication, and cryptographic session establishment. No administrative credentials are required.

### 1.1 Flow Authorization
* **Endpoint**: `POST /check-flow` & `POST /api/v1/check-flow`
* **Purpose**: Evaluates whether a device request meets the authoritative security floor specified in the active policy document for the given flow.
* **Authentication**: None (Public Ingress)
* **Request Schema (`CheckFlowRequest`)**:
  ```json
  {
    "device_id": "device_002",
    "flow_id": "emergency_stop",
    "requested_mode": "CLASSICAL",
    "requested_profile": "classical_ecdh_aesgcm",
    "device_reported_sensitivity": "LOW",
    "run_id": null,
    "scenario": null
  }
  ```
* **Security Behavior**: The gateway strictly ignores `device_reported_sensitivity` (Invariant I1). Sensitivity is authoritative and derived solely from the active signed policy.
* **Response Codes**:
  * `200 OK`: When flow request meets or exceeds security floor (`decision: "ALLOW"`).
  * `403 Forbidden`: When requested mode is below authoritative floor (`decision: "REJECT"`) or device hardware cannot reach floor (`decision: "FLOOR_UNREACHABLE"`).
* **Response Schema**:
  ```json
  {
    "decision": "REJECT",
    "effective_mode": "PQC",
    "effective_profile": "pqc_mlkem512_aesgcm",
    "sensitivity": "CRITICAL",
    "minimum_mode": "PQC",
    "policy_version": 1,
    "policy_digest": "e3b0c442...",
    "reason": "Security floor violation: CRITICAL flow requires PQC",
    "s3_verdict": "SECURITY_VIOLATION",
    "recovery_action": "DISCARD_AND_LOG"
  }
  ```

---

### 1.2 Device Authentication (DEC-1 Challenge-Response)
* **Endpoint**: `POST /api/v1/auth/challenge`
* **Purpose**: Generates a high-entropy 32-byte cryptographic challenge nonce for a device.
* **Authentication**: None
* **Request**: `{"device_id": "device_001"}`
* **Response (`200 OK`)**:
  ```json
  {
    "device_id": "device_001",
    "challenge_nonce_hex": "4a7f...",
    "timestamp": 1732867000
  }
  ```

* **Endpoint**: `POST /api/v1/auth/verify`
* **Purpose**: Verifies the Ed25519 signature over canonical transcript (`QERIS-DEVICE-AUTH-v1\x00` + challenge + timestamp + device_id + handshake_id).
* **Authentication**: None
* **Request Schema**:
  ```json
  {
    "device_id": "device_001",
    "handshake_id": "64_char_hex_digest",
    "challenge_nonce_hex": "4a7f...",
    "timestamp": 1732867000,
    "signature_hex": "128_char_hex_sig",
    "public_key_hex": null,
    "flow_id": "emergency_stop"
  }
  ```
* **Response**: `{"status": "AUTHENTICATED", "device_id": "device_001"}` or HTTP 401.

---

### 1.3 Key Encapsulation & Handshake
* **Endpoint**: `POST /api/v1/handshake/initiate`
* **Purpose**: Initiates key exchange for a specified flow and offered cryptographic profiles.
* **Request**: `{"device_id": "...", "flow_id": "...", "client_public_key": "...", "offered_modes": ["PQC"]}`
* **Response (`200 OK`)**:
  ```json
  {
    "status": "INITIATED",
    "flow_id": "flow_01",
    "selected_mode": "PQC",
    "selected_profile": "pqc_mlkem512_aesgcm",
    "policy_version": 1,
    "policy_digest": "..."
  }
  ```

* **Endpoint**: `POST /api/v1/handshake/complete`
* **Purpose**: Finalizes session key derivation, records policy epoch, and registers active session.
* **Request**: `{"device_id": "...", "flow_id": "...", "negotiated_profile": "...", "handshake_id": "..."}`
* **Response**: `{"status": "SESSION_ESTABLISHED", "session_id": "...", "policy_version": 1}`

---

### 1.4 Cryptographic Demo Execution (Interactive Playground)
* **Endpoint**: `POST /crypto-demo` & `POST /api/v1/crypto-demo`
* **Purpose**: Executes real cryptographic primitives (Classical X25519, Hybrid, or ML-KEM-512) and AES-256-GCM encryption/decryption for interactive demonstration.
* **Request**:
  ```json
  {
    "device_id": "device_002",
    "flow_id": "flow_critical_01",
    "requested_mode": "PQC",
    "message": "Telemetry payload sample"
  }
  ```
* **Response (`200 OK`)**:
  ```json
  {
    "status": "SUCCESS",
    "ciphertext_hex": "4c3b2a...",
    "kem_encapsulated_key_hex": "f14ee722...",
    "decrypted_message": "Telemetry payload sample",
    "algorithm": "PQC (ML-KEM-512) + AES-256-GCM",
    "crypto_status": "SECURE"
  }
  ```

---

### 1.5 Telemetry Ingress
* **Endpoint**: `POST /api/v1/telemetry`
* **Purpose**: Ingests encrypted or plain telemetry from devices, validates session context, and enqueues for cloud forwarding.
* **Request**: `{"device_id": "...", "flow_id": "...", "session_id": "...", "payload": {...}}`
* **Response**: `{"status": "ACCEPTED", "cloud_forward": "FORWARDED"}`

---

### 1.6 Health & Operational Status
* **Endpoint**: `GET /health` & `GET /api/v1/gateway/health`
* **Response**: `{"status": "UP", "service": "QERIS Security Gateway", "baseline_mode": "B0_PROPOSED", "policy_installed": true}`

* **Endpoint**: `GET /api/v1/gateway/status`
* **Response**:
  ```json
  {
    "status": "ONLINE",
    "service": "QERIS Security Gateway",
    "baseline_mode": "B0_PROPOSED",
    "config_version": 1,
    "config_digest": "...",
    "policy_installed": true,
    "active_policy_version": 1,
    "active_policy_digest": "...",
    "authority_id": "QERIS-GATEWAY-AUTH-01",
    "active_sessions_count": 0,
    "cloud_queue_size": 0,
    "cloud_dropped_count": 0,
    "registered_devices_count": 4,
    "verified_flows_count": 4
  }
  ```

---

## 2. Administrative Endpoints (Port 8000)

Protected by fail-secure HTTP middleware. Requires valid `X-Admin-Key` or `Authorization: Bearer <key>`.

| Method | Path | Required Header | Description |
|---|---|---|---|
| `GET` | `/api/v1/admin/devices` | `X-Admin-Key` | Lists all enrolled device capability profiles. |
| `GET` | `/api/v1/admin/devices/{id}` | `X-Admin-Key` | Retrieves single device hardware constraints. |
| `POST` | `/api/v1/admin/devices` | `X-Admin-Key` | Registers or updates a device capability profile. |
| `POST` | `/api/v1/admin/devices/{id}/quarantine` | `X-Admin-Key` | Sets quarantine state on a device. |
| `GET` | `/api/v1/admin/policy` | `X-Admin-Key` | Retrieves active signed policy document. |
| `POST` | `/api/v1/admin/policy` | `X-Admin-Key` | Installs new ML-DSA-65 signed policy envelope. |
| `GET` | `/api/v1/admin/policy/history` | `X-Admin-Key` | Policy installation history and version log. |
| `GET` | `/api/v1/admin/audit-logs` | `X-Admin-Key` | Reads immutable structured audit trail. |
| `GET` | `/api/v1/admin/security-events` | `X-Admin-Key` | Filtered security floor violations and rejections. |
| `GET` | `/api/v1/admin/baseline` | `X-Admin-Key` | Gets current comparative evaluation baseline mode. |
| `POST` | `/api/v1/admin/baseline` | `X-Admin-Key` | Sets baseline mode (B0–B7). |
| `GET` | `/api/v1/admin/config` | `X-Admin-Key` | Gets gateway runtime configuration. |
| `POST` | `/api/v1/admin/config` | `X-Admin-Key` | Updates gateway configuration dynamically. |
| `POST` | `/api/v1/admin/reset` | `X-Admin-Key` | Resets rate limits, sessions, and cloud queues. |

---

## 3. Cloud Telemetry Service Endpoints (Port 8001)

| Method | Path | Description |
|---|---|---|
| `GET` | `/api/v1/cloud/health` | Service health status. |
| `POST` | `/api/v1/cloud/ingest` | Ingests forwarded telemetry from gateways. |
| `GET` | `/api/v1/cloud/telemetry` | Retrieves stored telemetry records. |
| `GET` | `/api/v1/cloud/telemetry/{event_id}` | Retrieves single telemetry record. |
| `GET` | `/api/v1/cloud/stats` | Aggregated storage and forwarding statistics. |
| `POST` | `/api/v1/cloud/reset` | Clears stored telemetry records (for experiments). |
