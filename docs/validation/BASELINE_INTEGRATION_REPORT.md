# QERIS — Comprehensive Integration Baseline Audit Report

**Authoritative Specification**: QERIS Master Project Implementation + Research Blueprint, Version 1.0 (October 30, 2026)  
**Audit Target**: S4 Integration, Hardware Sensor Pipeline, Telemetry Inspection, Docker Deployment  
**Repository Location**: `C:\Users\sahan\.vscode\Qeris-1\QERIS-INTEGRATION`  
**Audit Date**: November 29, 2026  
**Status**: AUDITED & BASELINED — PREPARATION FOR FINAL END-TO-END INTEGRATION  

---

## 1. Repository Structure & Subsystem Inventory

The audited workspace contains a fully unified multi-tier codebase comprising Python backend modules, React/TypeScript frontend, and benchmarking data structures:

```
QERIS-INTEGRATION/
├── conftest.py                  # Root pytest fixtures
├── Dockerfile                   # Python 3.11-slim container definition
├── docker-compose.yml           # Multi-service composition (gateway, cloud)
├── requirements.txt             # Core Python runtime dependencies
├── data/                        # Benchmark datasets and raw logs
├── docs/                        # Specifications, validation reports, and evidence
│   └── validation/              # Formal audit records and compliance matrices
├── qeris/                       # Core Python packages
│   ├── s1/                      # Cryptographic adapters (ML-KEM, ML-DSA, X25519, AES-GCM)
│   ├── s2/                      # Security Gateway, capability registry, policy engine, cloud forwarder
│   ├── s3/                      # State machine, failure recovery taxonomy, invariant checks
│   └── s4/                      # Data science, experiment matrix, statistical analysis, runner
├── tests/                       # Automated pytest test suites
└── ui/                          # React + TypeScript + Vite administrative dashboard
    ├── src/
    │   ├── components/          # Reusable UI widgets (Header, Sidebar, Background)
    │   ├── pages/               # Functional view controllers (Overview, Flows, Devices, etc.)
    │   ├── services/            # API client layer (api.ts)
    │   └── types/               # Authoritative TypeScript domain definitions (qeris.ts)
    └── package.json             # Frontend dependency manifest
```

---

## 2. Existing S1, S2, S3, and S4 Modules

| Subsystem | Primary Python Modules | Architectural Responsibility |
|---|---|---|
| **S1 (Cryptography)** | `pqc_kem.py`, `pqc_sig.py`, `hybrid_kem.py`, `crypto_engine.py`, `aead.py` | Implements FIPS 203 ML-KEM-512/768, FIPS 204 ML-DSA-65, classical X25519 ECDH, and AES-256-GCM authenticated encryption. |
| **S2 (Gateway & Cloud)** | `gateway_service.py`, `gateway.py`, `policy_store.py`, `capability_registry.py`, `cloud_client.py`, `cloud_service.py` | Enforces non-bypassable policy floors, manages session contexts, implements rate-limiting, and forwards telemetry to cloud over TLS. |
| **S3 (Recovery Logic)** | `state_machine.py`, `failure_taxonomy.py`, `s3_adapter.py`, `recovery_actions.py` | Classifies failures (`SECURITY_FAILURE`, `MTU_FRAGMENTATION`, `LOSS_TIMEOUT`, `CAUSE_UNKNOWN`), enforces invariant bounds, prevents silent downgrades. |
| **S4 (Data Science)** | `experiment_matrix.py`, `experiment_runner.py`, `baseline_engine.py`, `fault_injection.py`, `analysis.py`, `generate_figures.py`, `generate_tables.py` | Generates factorial experiment matrices, executes multi-cell benchmarks, computes Wilson intervals and confusion matrices, produces figures and tables. |

---

## 3. Existing API Endpoints Inventory

### Public Endpoints:
- `GET /health` & `GET /api/v1/gateway/health` — Gateway service health indicator.
- `GET /api/v1/gateway/status` — Operational gateway telemetry, policy digests, active session counts.
- `POST /check-flow` & `POST /api/v1/check-flow` — Core ingress flow authorization against signed policy floor.
- `POST /crypto-demo` & `POST /api/v1/crypto-demo` — Isolated post-quantum cryptographic primitive verification.
- `POST /api/v1/telemetry` — Protected device telemetry ingress (application-level AEAD or plaintext).

### Admin Endpoints (Protected by `admin_auth_middleware` via `X-Admin-Key`):
- `GET /api/v1/admin/devices` & `POST /api/v1/admin/devices` — Device capability registry inspection and enrollment.
- `GET /api/v1/admin/devices/{id}` & `POST /api/v1/admin/devices/{id}/quarantine` — Device quarantine controls.
- `GET /api/v1/admin/policy` & `POST /api/v1/admin/policy` — Signed policy envelope inspection and installation.
- `GET /api/v1/admin/policy/history` — Anti-rollback policy version audit trail.
- `GET /api/v1/admin/audit-logs` — Immutable append-only structured audit logs.
- `GET /api/v1/admin/security-events` — Filtered security violations and blocked downgrade feed.
- `GET /api/v1/admin/baseline` & `POST /api/v1/admin/baseline` — S4 baseline mode configuration (B0–B7).
- `GET /api/v1/admin/config` & `POST /api/v1/admin/config` — Gateway runtime parameters.
- `POST /api/v1/admin/reset` — State reset for experimental benchmarks.

### Cloud Service Endpoints (`:8001`):
- `GET /api/v1/cloud/health` — Cloud service health.
- `POST /api/v1/cloud/telemetry` — Cloud telemetry ingress endpoint (TLS-protected).
- `GET /api/v1/cloud/telemetry` — Stored cloud telemetry records.
- `GET /api/v1/cloud/stats` — Cloud queue and sensitivity distribution statistics.

---

## 4. Existing Frontend Pages & API Connections

| Page | URL Route | API Calls | Status |
|---|---|---|---|
| **Overview** | `/` | `getGatewayStatus()`, `getAuditLogs()` | Live |
| **Live Flow Monitor** | `/flows` | `getGatewayStatus()`, `getAuditLogs()` | Live (Inspect action requires telemetry payload extension) |
| **Network & Devices** | `/devices` | `getGatewayStatus()`, `getDevices()` | Live |
| **Interactive Playground** | `/playground` | `getGatewayStatus()`, `getDevices()`, `getPolicies()`, `executeCryptoDemo()` | Live (Clearly labeled as isolated primitive demo) |
| **Authoritative Policies** | `/policies` | `getGatewayStatus()`, `getPolicies()` | Live |
| **Security & Recovery** | `/security` | `getGatewayStatus()`, `getSecurityEvents()` | Live |
| **Cloud & Telemetry** | `/cloud` | `getGatewayStatus()`, `getCloudStats()`, `getCloudRecords()` | Live |
| **Reports & Evaluation** | `/reports` | `getGatewayStatus()` | Static specification; needs live S4 analytics integration |

---

## 5. Existing Docker Configuration & Identified Conflicts

1. **Volume Mount Directory Conflict**:
   - `docker-compose.yml` mounts `cloud-data:/app/qeris/s2` and `gateway-data:/app/qeris/s2`.
   - **Conflict**: `/app/qeris/s2` is the Python source package directory! Overwriting it with a Docker volume risks obscuring application source code or causing import failures.
   - **Resolution Plan**: Redirect persistent volume mounts to dedicated `/app/data/gateway` and `/app/data/cloud` directories.
2. **Missing Frontend Container**:
   - The current `docker-compose.yml` only defines `qeris-gateway` and `qeris-cloud`.
   - **Resolution Plan**: Provide a dedicated Docker configuration for `ui/` (`qeris-ui`) with production build and Nginx/static serving.

---

## 6. Hardware & Firmware Configuration Discrepancy

- **S4 Reference Document Testbed**: Specifies ESP32 + MQ-2, Arduino Uno + MPU-6050, ESP32 + MQ-135.
- **Actual Available Demonstration Hardware**:
  1. **Board 1**: Arduino Uno + MQ-2 gas/smoke sensor.
     - Requested Mode: **HYBRID** (Level 2)
  2. **Board 2**: ESP32 DevKit V1 + MQ-135 air-quality sensor.
     - Requested Mode: **CLASSICAL** (Level 1)
  3. **Intermediate Bridge**: PC/Raspberry Pi Python bridge receiving microcontroller serial/network messages, packaging them into canonical QERIS envelopes, and forwarding them over HTTP to the gateway.
- **Documentation Action**: The discrepancy is explicitly recorded. The actual 2-board hardware configuration is the primary target while maintaining full logical compatibility with the S4 reference matrix.

---

## 7. Missing Components & Integration Plan

1. **Phase 1**: S4 FastAPI endpoints (`/api/v1/admin/s4/*`) and UI analytics in `Reports.tsx`.
2. **Phase 2**: Arduino Uno firmware (`.ino`), ESP32 DevKit V1 firmware (`.ino`), and Python sensor bridge (`sensor_bridge.py`).
3. **Phase 3**: Telemetry ingress pipeline hardening (`TelemetrySubmitRequest.payload` optional when encrypted envelope provided).
4. **Phase 4**: Backend telemetry inspection endpoint (`GET /api/v1/admin/telemetry/{event_id}/inspect`) and enhanced Live Flow Monitor inspect modal.
5. **Phase 5**: Docker volume path correction and `qeris-ui` service definition.
6. **Critical Requirement**: Backend device configuration updates assigning ESP32 to CLASSICAL and Arduino to HYBRID, validating requested modes against registered profiles.
