# QERIS — UI to Backend Integration Mapping & Audit

**Repository**: `preksha-07/QERIS`  
**Frontend Directory**: `ui/` (React 18 + TypeScript + Vite)  
**Backend Framework**: FastAPI (`qeris.s2.gateway` on `:8000`, `qeris.s2.cloud_service` on `:8001`)  
**Audit Date**: November 29, 2026

---

## 1. Global Network & Authentication Architecture

* **Gateway Base URL**: Configured via `VITE_API_BASE_URL` (defaults to `http://localhost:8000`).
* **Cloud Base URL**: Configured via `VITE_CLOUD_URL` (defaults to `http://localhost:8001`).
* **Admin Authentication**: Admin endpoints require the `X-Admin-Key` header. Configured via `VITE_ADMIN_API_KEY` (defaults to `qeris-admin-dev-key` for local developer evaluation).
* **Vite Reverse Proxy** (`ui/vite.config.ts`):
  * `/api/v1` proxies to `http://localhost:8000`
  * `/api/v1/cloud` proxies to `http://localhost:8001`

---

## 2. Page-by-Page Integration Matrix

### 2.1 Overview Page (`/`)
* **Component**: `ui/src/pages/Overview.tsx`
* **Operational Status**: **LIVE**
* **API Calls**:
  * `getGatewayStatus()` → `GET /api/v1/gateway/status`
  * `getAuditLogs()` → `GET /api/v1/admin/audit-logs`
* **Rendered Data**:
  * Gateway status banner (Online/Offline, active baseline mode, policy epoch).
  * KPI metric: Active Protected Flows (dynamically reads `status.verified_flows_count`).
  * KPI metric: Ingress Decisions (counts `ALLOW` vs `REJECT` vs `FLOOR_UNREACHABLE` from live audit logs).
  * Recharts pie chart showing live decision distribution.
* **Empty/Offline Handling**: If gateway is unreachable, displays "Gateway Offline" header badge and zeroed metric counts.

---

### 2.2 Live Flow Monitor (`/flows`)
* **Component**: `ui/src/pages/Flows.tsx`
* **Operational Status**: **LIVE**
* **API Calls**:
  * `getGatewayStatus()` → `GET /api/v1/gateway/status`
  * `getAuditLogs()` → `GET /api/v1/admin/audit-logs`
* **Rendered Data**:
  * Real-time stream of audit records with event ID, timestamp, device ID, flow ID, sensitivity, minimum floor mode, requested mode, and decision badge.
  * Search bar filtering by flow, device, or reason.
  * Interactive modal displaying complete structured JSON audit record and S3 recovery metadata.
* **Empty/Offline Handling**: Displays "No flows matching filter criteria" or "No audit logs recorded yet".

---

### 2.3 Network & Devices (`/devices`)
* **Component**: `ui/src/pages/Devices.tsx`
* **Operational Status**: **LIVE**
* **API Calls**:
  * `getGatewayStatus()` → `GET /api/v1/gateway/status`
  * `getDevices()` → `GET /api/v1/admin/devices`
* **Rendered Data**:
  * Table of enrolled edge nodes (`device_001`, `device_002`, `device_003`, etc.).
  * Hardware constraint evaluation: RAM bytes, MTU packet size, and supported security profiles (CLASSICAL, HYBRID, PQC).
  * Invariant I2 Feasibility Matrix cross-referencing node RAM/MTU limits against security profiles.
* **Empty/Offline Handling**: Renders informative table row stating no devices are registered or gateway admin API is unreachable.

---

### 2.4 Interactive Gateway Playground (`/playground`)
* **Component**: `ui/src/pages/Playground.tsx`
* **Operational Status**: **LIVE / DEMO**
* **API Calls**:
  * `getDevices()` → `GET /api/v1/admin/devices` (populates device dropdown)
  * `getPolicies()` → `GET /api/v1/admin/policy` (populates flow dropdown)
  * `checkFlow()` → `POST /api/v1/check-flow` (evaluates policy floor)
  * `executeCryptoDemo()` → `POST /api/v1/crypto-demo` (executes authentic crypto)
* **Rendered Data**:
  * Interactive form allowing the user to select ingress device, flow ID, requested mode, and test payload.
  * Real cryptographic output: authentic ciphertext hex, KEM encapsulated key hex (handshake ID), and AES-256-GCM decrypted verification.
* **Empty/Offline Handling**: Displays clear error alert if gateway returns unexpected HTTP status or is unreachable.

---

### 2.5 Authoritative Policies (`/policies`)
* **Component**: `ui/src/pages/Policies.tsx`
* **Operational Status**: **LIVE**
* **API Calls**:
  * `getGatewayStatus()` → `GET /api/v1/gateway/status`
  * `getPolicies()` → `GET /api/v1/admin/policy`
* **Rendered Data**:
  * Authority certificate card showing root authority ID (`QERIS-GATEWAY-AUTH-01`), policy version epoch, and SHA-256 policy digest.
  * Flow policy rules table displaying flow ID, sensitivity tier, minimum security floor, approved cryptographic profiles, and signature verification indicator.
* **Empty/Offline Handling**: Renders message if no active policy is installed.

---

### 2.6 Security & Adaptive Recovery (`/security`)
* **Component**: `ui/src/pages/Security.tsx`
* **Operational Status**: **LIVE / PARTIAL**
* **API Calls**:
  * `getGatewayStatus()` → `GET /api/v1/gateway/status`
  * `getSecurityEvents()` → `GET /api/v1/admin/security-events` (with fallback to filtered audit logs)
* **Rendered Data**:
  * Failure taxonomy cards displaying S3 failure classes (`SECURITY_FAILURE`, `MTU_FRAGMENTATION`, `LOSS_TIMEOUT`, `CAUSE_UNKNOWN`).
  * Policy epoch transition safety workflow (DEC-4 / Invariant I8).
  * Filtered table of live security violations and downgrade block events.
* **Empty/Offline Handling**: Displays "No active security violations recorded" when system operates strictly within floors.

---

### 2.7 Cloud & Telemetry Forwarding (`/cloud`)
* **Component**: `ui/src/pages/Cloud.tsx`
* **Operational Status**: **LIVE** (When Cloud service on port 8001 is running)
* **API Calls**:
  * `getGatewayStatus()` → `GET /api/v1/gateway/status`
  * `getCloudStats()` → `GET /api/v1/cloud/stats` (on :8001)
  * `getCloudRecords()` → `GET /api/v1/cloud/telemetry` (on :8001)
* **Rendered Data**:
  * Dual-leg network isolation architecture banner (Leg 1: Device-Gateway vs Leg 2: Gateway-Cloud).
  * Egress queue status, forwarded records count, and outage buffer metrics.
  * Recent stored telemetry records in SQLite cloud database.
* **Empty/Offline Handling**: Displays "Cloud Offline" state gracefully if port 8001 is inactive, without affecting Gateway UI operation.

---

### 2.8 Reports & Research Evaluation (`/reports`)
* **Component**: `ui/src/pages/Reports.tsx`
* **Operational Status**: **DEMO / SPECIFICATION**
* **API Calls**:
  * `getGatewayStatus()` → `GET /api/v1/gateway/status`
* **Rendered Data**:
  * Research evaluation notice explaining that formal benchmark numbers derive from controlled automated evaluation rather than synthetic frontend values.
  * Architectural baselines table defining B0 through B7 as specified in the Blueprint.
* **Empty/Offline Handling**: Purely static specification table; displays status header.

---

## 3. Mock Data Audit & Removal of Silent Fallbacks

In the previous revision, `ui/src/services/api.ts` imported `mockDevices`, `mockPolicies`, `mockAuditLogs`, and `mockSecurityEvents` from `ui/src/data/mockData.ts`. Whenever an API call encountered an error or a 404, it silently returned the mock array.

### Remediation Applied:
1. **Removed all mock data imports** from `ui/src/services/api.ts`.
2. **Explicit empty list returns**: On network failure or HTTP errors, `getDevices()`, `getPolicies()`, `getAuditLogs()`, and `getSecurityEvents()` return empty arrays (`[]`).
3. **Console Logging**: Warning messages are logged indicating the exact endpoint that failed and whether an admin API key issue was detected (HTTP 401/403).
4. **Empty State UI**: All page components render informative empty-state banners informing the operator of the backend status.
