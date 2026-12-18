# QERIS — Independent Read-Only Verification of Integrated UI Repairs

**Authoritative Specification**: QERIS Master Project Implementation + Research Blueprint, Version 1.0 (October 30, 2026)  
**Verification Target**: Integrated UI Repair Checkpoint  
**Repository**: `preksha-07/QERIS`  
**Working Directory**: `C:\Users\sahan\.vscode\Qeris-1\QERIS-INTEGRATION`  
**Repair Branch**: `repair/integrated-ui-runtime-validation`  
**Repair Commit**: `9d1e9effc1cb6540fe47f538232fe9e14146348f`  
**Baseline Commit**: `61239c9702e8da053b221bd8ae75892b41093050`  
**Audit Date**: November 29, 2026  
**Audit Mode**: STRICT READ-ONLY VERIFICATION  

---

## 1. Executive Summary

An independent, rigorous, read-only technical audit was conducted on the QERIS integrated UI repair checkpoint. The investigation evaluated source code, test suites, API contracts, security configurations, build outputs, and runtime evidence to determine whether the claims made in the repair documentation (`INTEGRATION_REPAIR_REPORT.md`) are supported by empirical evidence.

### Summary of Independent Findings:
1. **Git Lineage & Integrity**: The repair branch `repair/integrated-ui-runtime-validation` at commit `9d1e9ef` is cleanly derived from the baseline commit `61239c9`. The working tree is clean. Remote branches `main`, `s1-standalone`, `s2-standalone-complete`, and `s3-standalone` remain completely untouched.
2. **API Endpoint Alignment**: Obsolete UI calls (`/devices`, `/policies`, `/audit-logs`, `/security-events`, `/crypto-demo`) have been correctly remapped to active backend endpoints. Backend route aliases and endpoints were implemented in `qeris/s2/gateway_service.py` to support real post-quantum cryptographic execution and security violation extraction.
3. **Mock Data Removal**: Mock data imports were completely removed from `ui/src/services/api.ts`. Active UI pages no longer import static mock data. However, returning empty arrays (`[]`) on network/authorization errors can cause pages (notably `Security.tsx`) to display positive operational states ("No active security violations recorded") when the backend is actually unreachable or rejecting requests.
4. **Admin Key Security Architecture**: The gateway initializes with a local developer default key (`qeris-admin-dev-key`) if `QERIS_ADMIN_API_KEY` is unset. This key is compiled directly into the production frontend bundle (`ui/dist/assets/index-BNQxvcKq.js`). While acceptable for an isolated, single-user research demonstration, this requires configuration hardening before multi-user or production deployment.
5. **Cryptographic Playground Execution**: `/api/v1/crypto-demo` executes **genuine, authentic post-quantum primitives** (ML-KEM-512, ML-KEM-768, X25519, and AES-256-GCM via `liboqs` and `cryptography`). However, it is an **isolated primitive demonstration** and does not execute the gateway's full 2-phase handshake, device challenge-response authentication (DEC-1), or active session manager context.
6. **Automated Test Claims**: Independently verified. All **370 unit and integration tests passed**, 15 subtests passed, 0 failures, 1 deprecation warning in 13.21s.
7. **Frontend Build**: Independently verified. `npm run build` succeeds in 11.21s with 0 TypeScript errors across 2,563 modules.
8. **Docker Status**: Factually audited. Docker CLI (v29.8.2) is available, but the background daemon is offline. Docker runtime is classified as **NOT VERIFIED AT RUNTIME**.

**Overall Classification**: **VERIFIED WITH LIMITATIONS**

---

## 2. Git Checkpoint & Lineage Verification

| Inspection Property | Audited Value | Verification Evidence |
|---|---|---|
| **Repository Root** | `C:\Users\sahan\.vscode\Qeris-1\QERIS-INTEGRATION` | Verified via Git |
| **Current Branch** | `repair/integrated-ui-runtime-validation` | `git branch` |
| **HEAD Commit Hash** | `9d1e9effc1cb6540fe47f538232fe9e14146348f` | `git rev-parse HEAD` |
| **Commit Message** | `feat(repair): align UI endpoints with backend, eliminate silent mock fallbacks, add endpoint test suite and validation evidence` | `git log -1` |
| **Parent Commit** | `61239c9702e8da053b221bd8ae75892b41093050` | `git log -2 --pretty=fuller` |
| **Baseline Identity** | `feat(integration):wire-s1-s2-s3` | Authoritative integration baseline |
| **Working Tree Cleanliness** | Clean (0 modified, 0 staged, 0 untracked files) | `git status` |
| **Remote Branches Untouched** | `origin/main` (`dd34322`), `origin/s1-standalone` (`aa853e2`), `origin/s2-standalone-complete` (`2f148e9`), `origin/s3-standalone` (`33391cb`) | Verified via `git branch -a -v` |
| **Diff Scope** | 20 files changed (1,441 insertions, 75 deletions) | `git diff --stat 61239c9..9d1e9ef` |

### Diff Boundary Analysis:
The commit modifies only:
* Backend service alignment: `qeris/s2/gateway.py` (+6 lines), `qeris/s2/gateway_service.py` (+90 lines).
* Frontend service alignment: `ui/src/services/api.ts` (+139 / -69 lines), `ui/src/pages/Devices.tsx`, `ui/src/pages/Playground.tsx`, `ui/src/pages/Policies.tsx`.
* New targeted tests: `tests/test_ui_backend_endpoints.py` (+150 lines).
* Validation documentation: 9 files in `docs/validation/`.
* Convenience scripts & config: `start_all.bat`, `start_gateway.bat`, `start_ui.bat`, `ui/.env.example`.

**Crucial Negative Findings**:
* Zero changes to S1 cryptographic implementations (`qeris/s1/*`).
* Zero changes to S3 security state machine or failure taxonomy (`qeris/s3/*`).
* Zero changes to benchmark datasets (`data/*`).
* Zero changes to classical cryptographic primitives (`qeris_classical/*`).

---

## 3. Independent UI API Alignment Verification

Each of the eight UI pages was audited by tracing the UI component, service function, backend route, HTTP method, schemas, data source, and error handling:

### 3.1 Overview (`/`)
* **Component**: `ui/src/pages/Overview.tsx`
* **API Calls**:
  1. `getGatewayStatus()` → `GET /api/v1/gateway/status` (Public)
  2. `getAuditLogs()` → `GET /api/v1/admin/audit-logs` (Requires `X-Admin-Key`)
* **Backend Source**: Dynamic state from `_policy_store`, `_registry`, and `_audit_logger.read_logs()`.
* **Data Flow**:
  * KPI "Active Protected Flows" dynamically reads `status.verified_flows_count` (with fallback `?? 4` if status is null).
  * KPI "Allowed Ingress", "Downgrades Rejected", and "Floor Unreachable" are computed dynamically from `logs.filter(...)`.
  * Recharts pie chart renders distribution of decisions from live audit records.
  * Central architecture visualizer is an explanatory static diagram illustrating Blueprint Invariants I1–I8.
* **Error Handling**: When backend is offline, `status.online` is false; header renders "GATEWAY OFFLINE"; tables display "Awaiting gateway flow checks...".
* **Operational Classification**: **LIVE AND VERIFIED**

---

### 3.2 Live Flow Monitor (`/flows`)
* **Component**: `ui/src/pages/Flows.tsx`
* **API Calls**:
  1. `getGatewayStatus()` → `GET /api/v1/gateway/status`
  2. `getAuditLogs()` → `GET /api/v1/admin/audit-logs` (Requires `X-Admin-Key`)
* **Backend Source**: `_audit_logger.read_logs(limit=limit)` from `gateway_logs.jsonl`.
* **Data Flow**: Populates table with event ID, timestamp, device ID, flow ID, sensitivity tier, minimum required mode, requested mode, decision, and S3 recovery verdict. Clicking a row opens a detailed inspection modal.
* **Error Handling**: Displays "No flows matching filter criteria" if logs are empty or fetch fails.
* **Operational Classification**: **LIVE AND VERIFIED**

---

### 3.3 Network & Devices (`/devices`)
* **Component**: `ui/src/pages/Devices.tsx`
* **API Calls**:
  1. `getGatewayStatus()` → `GET /api/v1/gateway/status`
  2. `getDevices()` → `GET /api/v1/admin/devices` (Requires `X-Admin-Key`)
* **Backend Source**: `_registry.list_devices()` returning `DeviceCapabilityProfile` objects.
* **Data Flow**: Displays hardware class, supported modes (CLASSICAL, HYBRID, PQC), MTU, RAM bytes, and quarantine state. Compatibility matrix computes Invariant I2 compliance dynamically from `device.supported_modes`.
* **Static Element**: Header badge contains static text `4 HETEROGENEOUS NODES`. Table itself is dynamically rendered.
* **Error Handling**: Displays empty state row if no devices are returned or admin key is rejected.
* **Operational Classification**: **LIVE AND VERIFIED**

---

### 3.4 Interactive Playground (`/playground`)
* **Component**: `ui/src/pages/Playground.tsx`
* **API Calls**:
  1. `getDevices()` → `GET /api/v1/admin/devices` (populates device dropdown)
  2. `getPolicies()` → `GET /api/v1/admin/policy` (populates flow dropdown)
  3. `checkFlow()` → `POST /api/v1/check-flow` & `POST /api/v1/check-flow`
  4. `executeCryptoDemo()` → `POST /api/v1/crypto-demo`
* **Backend Source**:
  * Authorization: `execute_flow_check()` in `gateway_service.py`.
  * Crypto: `perform_kem_exchange()` and `establish_session()` in `crypto_adapter.py`.
* **Data Flow**: Evaluates request against active policy floor. If allowed, executes authentic ML-KEM-512 / X25519 / AES-256-GCM and displays real ciphertext hex, handshake ID hex, and decrypted plaintext. If below floor, returns fail-secure `REJECT` (HTTP 403) and denies crypto execution.
* **Operational Classification**: **LIVE / DEMO (Cryptographic Primitive Demonstration)**

---

### 3.5 Authoritative Policies (`/policies`)
* **Component**: `ui/src/pages/Policies.tsx`
* **API Calls**:
  1. `getGatewayStatus()` → `GET /api/v1/gateway/status`
  2. `getPolicies()` → `GET /api/v1/admin/policy` (Requires `X-Admin-Key`)
* **Backend Source**: `_policy_store.get_active_policy()`.
* **Data Flow**: Renders authority ID, active policy version, SHA-256 digest, and flow policies with sensitivity and minimum mode.
* **Static Element**: Subtitle and table badge state `ED25519 VALID`. In reality, the default authority policy is signed with `ML-DSA-65` (FIPS 204). (Minor label discrepancy).
* **Error Handling**: Displays empty table banner if no active policy is installed.
* **Operational Classification**: **LIVE AND VERIFIED**

---

### 3.6 Security & Recovery (`/security`)
* **Component**: `ui/src/pages/Security.tsx`
* **API Calls**:
  1. `getGatewayStatus()` → `GET /api/v1/gateway/status`
  2. `getSecurityEvents()` → `GET /api/v1/admin/security-events` (with fallback to filtered audit logs)
* **Backend Source**: Audit log entries filtered where `decision in ("REJECT", "FLOOR_UNREACHABLE", "BLOCKED", "QUARANTINED")`.
* **Static Elements**: `RECOVERY_TAXONOMY` array (lines 11–47) and Policy Epoch Transition Safety cards (lines 135–185) are static educational UI components representing Blueprint specifications.
* **Live Element**: Security Failure & Enforcement Event Feed table.
* **Error Handling**: If no events exist or fetch fails, renders "No active security violations recorded." (See Section 4 for limitation).
* **Operational Classification**: **PARTIALLY OPERATIONAL (Static Specifications + Live Security Violation Feed)**

---

### 3.7 Cloud & Telemetry Forwarding (`/cloud`)
* **Component**: `ui/src/pages/Cloud.tsx`
* **API Calls**:
  1. `getGatewayStatus()` → `GET /api/v1/gateway/status`
  2. `getCloudStats()` → `GET /api/v1/cloud/stats` (Target: port 8001)
  3. `getCloudRecords()` → `GET /api/v1/cloud/telemetry` (Target: port 8001)
* **Backend Source**: `cloud_app` in `qeris/s2/cloud_service.py` backed by SQLite cloud database.
* **Data Flow**: When cloud service is active, displays queue size, dropped counts, and stored records.
* **Error Handling**: When port 8001 is offline, displays `cloud_healthy: false`, "BUFFERED / OFFLINE", and empty records table without crashing the UI.
* **Operational Classification**: **LIVE (When Port 8001 Active) / UNAVAILABLE (When Offline)**

---

### 3.8 Reports & Research Evaluation (`/reports`)
* **Component**: `ui/src/pages/Reports.tsx`
* **API Calls**: `getGatewayStatus()`
* **Data Flow**: Displays an honest research integrity notice explicitly stating that benchmark numbers derive from controlled automated batch evaluations rather than synthetic frontend values. Tables list frozen baselines B0 through B7.
* **Operational Classification**: **STATIC SPECIFICATION / DEMO (Honest Provenance Preserved)**

---

## 4. Mock Data & Error Fallback Audit

### 4.1 Mock Import Audit
* `ui/src/services/api.ts`: **0 occurrences of mockData**. Verified via regex search.
* `ui/src/pages/*.tsx`: The only occurrence of `mockData` in the entire UI codebase is in `ui/src/pages/Dashboard.tsx` (`import { computeStats } from '../data/mockData';`).
* `ui/src/App.tsx`: `Dashboard.tsx` is **not imported and not mounted** by any router path. All legacy audit routes redirect to `/flows`.

### 4.2 Error Masking Limitation (Defect D2)
In `ui/src/services/api.ts`, catch blocks for `getDevices()`, `getPolicies()`, `getAuditLogs()`, and `getSecurityEvents()` return empty arrays (`[]`) while logging a warning to `console.warn`:
```ts
catch (err) {
  console.warn('Unable to reach /api/v1/admin/security-events:', err);
}
return [];
```

**Consequence for User Experience**:
In `Security.tsx`:
```tsx
{events.length === 0 ? (
  <tr>
    <td colSpan={7}>No active security violations recorded.</td>
  </tr>
) : (...)}
```
When the gateway backend is offline or when an administrative key is rejected (HTTP 401/403), the component receives `[]` and displays:
> **"No active security violations recorded."**

This is an operational limitation: an unauthenticated or offline user is shown a clean bill of health rather than an explicit error alert ("Backend unreachable" or "Authentication failed").

---

## 5. Admin API Key — Critical Security Review

### 5.1 Default Key Behavior
* In `qeris/s2/gateway.py`:
  ```python
  _gw_config = GatewayConfig(
      admin_api_key=os.getenv("QERIS_ADMIN_API_KEY", "qeris-admin-dev-key"),
  )
  app = create_gateway_app(..., config=_gw_config)
  ```
* In `start_gateway.bat`:
  ```cmd
  if not defined QERIS_ADMIN_API_KEY set "QERIS_ADMIN_API_KEY=qeris-admin-dev-key"
  ```
* In `ui/src/services/api.ts`:
  ```ts
  let activeAdminApiKey: string = env?.VITE_ADMIN_API_KEY ?? 'qeris-admin-dev-key';
  ```
* In `ui/.env.example`:
  ```
  VITE_ADMIN_API_KEY=qeris-admin-dev-key
  ```

### 5.2 Key Exposure in Frontend Artifacts (Defect D1)
* **Vite Compilation**: Vite statically replaces `import.meta.env.VITE_*` during `npm run build`.
* **Bundle Inspection**: An independent search of the production bundle revealed:
  ```
  File: C:\Users\sahan\.vscode\Qeris-1\QERIS-INTEGRATION\ui\dist\assets\index-BNQxvcKq.js (Line 241)
  Match: "qeris-admin-dev-key"
  ```
* **Implication**: Any user loading the frontend in a browser can extract `qeris-admin-dev-key` from developer tools or JavaScript files and issue authenticated administrative requests directly to `/api/v1/admin/*`.

### 5.3 Fail-Secure Posture When Key Is Truly Unset
* In `qeris/s2/config.py`:
  ```python
  DEFAULT_ADMIN_API_KEY: Final[Optional[str]] = os.getenv("QERIS_ADMIN_API_KEY", None)
  ```
* When `create_gateway_app()` is instantiated in unit tests with `admin_api_key=None` or `admin_api_key=""`:
  The middleware executes:
  ```python
  if not expected_key:
      return Response(content='{"detail": "Forbidden: Admin API access is disabled because no admin API key is configured"}', status_code=403)
  ```
* Verified by automated test: `test_admin_auth_fail_secure_when_key_unset` passed.

### 5.4 Unauthenticated Alias Route (Defect D4)
In `qeris/s2/gateway_service.py` line 1303:
```python
@app.get("/security-events")
@app.get("/api/v1/admin/security-events")
def get_security_events(limit: int = Query(50, ge=1, le=500)):
```
The middleware check is:
```python
if request.url.path.startswith("/api/v1/admin"):
```
**Finding**: Because `/security-events` does not start with `/api/v1/admin`, requests to `GET /security-events` bypass the admin authentication middleware completely, while requests to `GET /api/v1/admin/security-events` enforce it.

### 5.5 Security Classification
**ACCEPTABLE FOR CONTROLLED LOCAL RESEARCH DEMONSTRATION; NEEDS CONFIGURATION HARDENING FOR MULTI-USER OR PRODUCTION DEPLOYMENT.**

---

## 6. Crypto Playground — Execution vs Gateway Workflow

An independent code trace was performed on `executeCryptoDemo()` in `api.ts` through to `crypto_demo` in `gateway_service.py`:

```
Playground Component (User clicks Execute Simulation)
  │
  ▼
api.ts::executeCryptoDemo()
  ├── 1. POST /api/v1/check-flow ──► Evaluates policy floor (returns ALLOW or REJECT)
  │
  └── 2. If ALLOW: POST /api/v1/crypto-demo
        │
        ▼
gateway_service.py::crypto_demo()
  ├── perform_kem_exchange(mode, device_id, flow_id, sensitivity, policy_version)
  │     ├── CLASSICAL: X25519 keypair generation, ECDH secret derivation
  │     ├── HYBRID: X25519 + ML-KEM-768 keypair, dual encapsulation, combiner KDF
  │     └── PQC: ML-KEM-512 keypair generation, encapsulation, decapsulation
  ├── establish_session(...) ──► Creates GatewayCryptoSession with AES-256-GCM
  ├── crypto_sess.encrypt(message) ──► Produces real ciphertext hex
  └── crypto_sess.decrypt(ciphertext) ──► Decrypts and validates roundtrip
```

### Critical Architectural Distinctions:
| Capability | Present in Playground? | Evidence |
|---|---|---|
| **Authentic ML-KEM-512 / ML-KEM-768 Execution** | **YES** | Invokes `s1_pqc_encapsulate()` / `s1_hybrid_encapsulate()` via `liboqs`. |
| **Authentic X25519 Classical & Hybrid ECDH** | **YES** | Invokes `cryptography.hazmat.primitives.asymmetric.x25519`. |
| **Authentic AES-256-GCM Encryption / Decryption** | **YES** | Invokes `AESGCM(session_key).encrypt()` / `.decrypt()`. |
| **Authoritative Policy Floor Evaluation** | **YES** | Calls `/api/v1/check-flow` prior to execution. |
| **Integrated Two-Phase Handshake** | **NO** | Bypasses `/api/v1/handshake/initiate` and `/api/v1/handshake/complete`. |
| **DEC-1 Device Authentication** | **NO** | Bypasses `/api/v1/auth/challenge` and `/api/v1/auth/verify`. |
| **Session Registry Registration** | **NO** | Does not add session context to `_session_mgr`. |
| **Audit Log Entry for Crypto Execution** | **NO** | `/api/v1/check-flow` logs policy check; `/crypto-demo` does not emit an event. |
| **Real Cloud Telemetry Forwarding** | **NO** | Does not enqueue payload to `_cloud_client` (UI display is simulated). |

**Functional Classification**: **Cryptographic Primitive Demonstration (Isolated Demo Function)**.

---

## 7. Security-Event Endpoint Verification

* **Route**: `@app.get("/security-events")` and `@app.get("/api/v1/admin/security-events")`
* **Data Source**: Read directly from `_audit_logger.read_logs()`.
* **Filtering Logic**:
  ```python
  if dec in ("REJECT", "FLOOR_UNREACHABLE", "BLOCKED", "QUARANTINED", "DOWNGRADE_BLOCKED"):
  ```
* **Evaluation**: The endpoint extracts security violation records directly from the append-only JSONL audit trail. It does not run a separate threat detection engine or maintain a separate event queue; it is an audit-derived violation feed.
* **Verification Status**: Tested and passing in `tests/test_ui_backend_endpoints.py::test_security_events_endpoint`.

---

## 8. Dynamic Gateway Metrics Verification

* **Endpoint**: `GET /api/v1/gateway/status`
* **Source of Metrics**:
  * `registered_devices_count`: Directly evaluates `len(_registry.list_devices())`. Matches device capability profiles loaded in SQLite registry.
  * `verified_flows_count`: Directly evaluates `len(active.policy.policies)`. Matches number of flow policy rules defined in active signed policy document.
  * `authority_id`: Reads `active.policy.authority_id` (e.g. `QERIS-GATEWAY-AUTH-01`).
* **Semantic Analysis**:
  * `verified_flows_count` is **not** an audit count of observed transmissions; it is the **authoritative rule count** in the active policy specification.
  * The UI labels this as "Active Protected Flows" (with footer "100% Policy Bound, Root authority certified"). This is semantically consistent.

---

## 9. Test Claims & Execution Verification

### 9.1 Independent Test Run
* **Command**: `python -m pytest qeris/s1/tests qeris/s2/tests qeris/s3 tests/ -v`
* **Execution Result**:
  ```
  ============= 370 passed, 1 warning, 15 subtests passed in 13.21s =============
  ```
* **Breakdown by Subsystem**:
  * `qeris/s1/tests`: 126 passed.
  * `qeris/s2/tests`: 91 passed.
  * `qeris/s3/tests`: 137 passed.
  * `tests/test_s1_s2_s3_integration.py`: 11 passed.
  * `tests/test_ui_backend_endpoints.py`: 5 passed.
  * **Sum**: 126 + 91 + 137 + 11 + 5 = **370 passed**.
  * **Subtests**: 15 subtests executed via `pytest-subtests` within S1 KAT vector suites.
* **Failures**: 0.
* **Skipped**: 0.
* **Warning**: 1 (`StarletteDeprecationWarning: Using httpx with starlette.testclient is deprecated`).

---

## 10. Frontend Build Verification

* **Command**: `npm run build` in `ui/`
* **Result**:
  ```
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
* **TypeScript Compilation**: Clean build with 0 errors.

---

## 11. Docker Runtime Verification

* **CLI Status**: Docker CLI version 29.8.2 detected.
* **Daemon Status**: Daemon connection to `//./pipe/dockerDesktopLinuxEngine` failed.
* **Classification**: **NOT VERIFIED AT RUNTIME**.
* **Static Config Review**: `Dockerfile` and `docker-compose.yml` are syntactically valid and specify correct service isolation, mutual TLS parameters, and volume mounts.

---

## 12. Master Blueprint Compliance Matrix

| Requirement | Code Location | Test Evidence | Compliance Status |
|---|---|---|---|
| **Invariant I1: Non-Bypassable Floor** | `qeris/s2/gateway_service.py` (`execute_flow_check`) | `test_flow_downgrade_rejected` | **COMPLIANT & VERIFIED** |
| **Invariant I2: Hardware Feasibility** | `qeris/s2/readiness.py` (`evaluate_readiness`) | `test_unreachable_floor_when_device_lacks_pqc_capability` | **COMPLIANT & VERIFIED** |
| **Invariant I3: Authority Verification** | `qeris/s2/policy_verifier.py` & `policy_bridge.py` | `test_untrusted_authority_policy_rejected` | **COMPLIANT & VERIFIED** |
| **Invariant I4: Decoupled Dual-Leg** | `qeris/s2/cloud_client.py` & `cloud_service.py` | `test_accepted_telemetry_reaches_cloud` | **COMPLIANT & VERIFIED** |
| **Invariant I5: Immutable Audit Logging** | `qeris/s2/audit_logger.py` | `test_audit_trail_captures_all_events` | **COMPLIANT & VERIFIED** |
| **Invariant I6: Anti-Rollback Versioning** | `qeris/s2/policy_store.py` | `test_anti_rollback_rejects_lower_version` | **COMPLIANT & VERIFIED** |
| **Invariant I7: Deterministic Recovery** | `qeris/s3/failure_taxonomy.py` | `test_aead_tampering_triggers_s3_security_failure` | **COMPLIANT & VERIFIED** |
| **Invariant I8: Policy Epoch Safety** | `qeris/s2/session_manager.py` | `test_policy_epoch_guard_invalidates_stale_session` | **COMPLIANT & VERIFIED** |
| **DEC-1: Device Authentication** | `gateway_service.py` (`/auth/challenge`, `/auth/verify`) | `test_s1_s2_ed25519_device_authentication` | **COMPLIANT & VERIFIED** |
| **DEC-2: Multi-Flow Signed Policy** | `policy_bridge.py` | `test_policy_bridge_unifies_s1_signature_with_s2_store` | **COMPLIANT & VERIFIED** |
| **DEC-3: PQC & Hybrid Parameters** | `pqc_kem.py`, `hybrid_kem.py`, `crypto_adapter.py` | `test_crypto_demo_execution` | **COMPLIANT & VERIFIED** |
| **DEC-4: Atomic Epoch Invalidation** | `session_manager.py` | `test_session_epoch_dec4.py` | **COMPLIANT & VERIFIED** |

---

## 13. Categorized Defect & Observation Log

### P1 — High (Security Architecture)
* **Defect D1: Client-Side Admin Key Embedding**
  * *Location*: `ui/src/services/api.ts` & `ui/dist/assets/index-BNQxvcKq.js`
  * *Finding*: The administrative API key `qeris-admin-dev-key` is bundled into the client JavaScript bundle.
  * *Remediation*: Acceptable for local research testbed demonstration. For multi-user or production deployment, replace with session-based cookie authentication or a dedicated administrative reverse proxy.

### P2 — Medium (Operational Transparency & Integration Scope)
* **Defect D2: Failure Masking in Empty State Feeds**
  * *Location*: `ui/src/services/api.ts` & `ui/src/pages/Security.tsx`
  * *Finding*: Returning `[]` on fetch failure causes `Security.tsx` to render "No active security violations recorded" when the backend is offline or unauthorized.
  * *Remediation*: Propagate explicit error states (`isError: true`, `errorMessage`) to page components so network and authentication errors display alert banners.
* **Defect D3: Playground Execution Conflation**
  * *Location*: `ui/src/pages/Playground.tsx` & `qeris/s2/gateway_service.py`
  * *Finding*: The playground executes authentic cryptographic primitives but bypasses the gateway's real 2-phase handshake, device authentication, and session manager context.
  * *Remediation*: Maintain clear UI documentation indicating that the playground executes an isolated cryptographic primitive verification rather than an active multi-step gateway session.

### P3 — Low (Consistency & UI Polish)
* **Defect D4: Unauthenticated `/security-events` Route Alias**
  * *Location*: `qeris/s2/gateway_service.py` line 1303
  * *Finding*: `GET /security-events` is accessible without an admin API key, while `GET /api/v1/admin/security-events` enforces it.
  * *Remediation*: Protect all security event endpoints under `/api/v1/admin/`.
* **Defect D5: Hardcoded "ED25519 VALID" Label on Policy Page**
  * *Location*: `ui/src/pages/Policies.tsx`
  * *Finding*: UI badge displays `ED25519 VALID` even though the authoritative policy signature is `ML-DSA-65`.
  * *Remediation*: Update badge to read `ML-DSA-65 VALID` or bind dynamically to `policy.sig_alg`.

---

## 14. Final Checkpoint Classification

### Verdict: **VERIFIED WITH LIMITATIONS**

**Justification**:
1. All reported backend endpoint alignments and route repairs are implemented and functional.
2. Silent mock data imports were successfully eliminated from the service layer.
3. All 370 unit and integration tests execute cleanly and pass without errors.
4. The React/TypeScript production build compiles with 0 errors.
5. Invariants I1 through I8 and Decision Records DEC-1 through DEC-4 are fully supported by code and test evidence.
6. The limitations identified (client-side admin key exposure, empty array failure masking in security event feeds, isolated demo execution in the playground, and offline Docker daemon) are clearly documented and categorized with actionable remediation paths.
