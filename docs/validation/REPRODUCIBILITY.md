# QERIS — Complete System Reproducibility & Deployment Guide

This document provides step-by-step instructions to replicate, build, test, and run the integrated QERIS Post-Quantum Gateway and User Interface from source.

---

## 1. Prerequisites & Environment Requirements

* **Operating System**: Windows 10/11, Ubuntu 22.04 LTS, or macOS 13+
* **Python Runtime**: Python 3.10 – 3.13 (Python 3.13.14 verified)
* **Node.js Runtime**: Node.js v18+ (Node.js v24.22.1 & npm 11.19.1 verified)
* **Cryptographic Dependencies**:
  * `liboqs` & `liboqs-python` (for Post-Quantum ML-KEM-512, ML-KEM-768, and ML-DSA-65)
  * `cryptography` (for Classical X25519, Ed25519, and AES-256-GCM)

---

## 2. Repository Setup & Dependency Installation

1. **Clone and Checkout Repair Branch**:
   ```bash
   git clone https://github.com/preksha-07/QERIS.git QERIS-INTEGRATION
   cd QERIS-INTEGRATION
   git checkout repair/integrated-ui-runtime-validation
   ```

2. **Python Virtual Environment**:
   ```bash
   python -m venv .venv
   # Windows:
   .venv\Scripts\activate
   # Linux / macOS:
   source .venv/bin/activate

   pip install -r requirements.txt
   ```

3. **Frontend Dependencies**:
   ```bash
   cd ui
   npm install
   cd ..
   ```

---

## 3. Automated Test Verification

Execute the complete test suite (unit tests, integration tests, and UI endpoint tests):
```bash
python -m pytest qeris/s1/tests qeris/s2/tests qeris/s3 tests/ -v
```
Expected output:
```
370 passed, 15 subtests passed, 0 failed in ~14s
```

Test UI bundle build:
```bash
cd ui
npm run build
cd ..
```
Expected output:
```
✓ built in ~11s
```

---

## 4. Running the Integrated System Locally

### Option A: Using Convenience Scripts (Windows)
To start both the Gateway Backend and the UI Dashboard simultaneously:
```cmd
start_all.bat
```
This automatically launches:
* **Gateway Backend**: `http://localhost:8000` (Title: QERIS Gateway Backend)
* **UI Dashboard**: `http://localhost:5173` (Title: QERIS UI Dashboard)
* Opens default browser to `http://localhost:5173`.

---

### Option B: Manual Process Execution

#### Terminal 1 — Start Cloud Telemetry Service (Optional, Port 8001):
```bash
python -m uvicorn qeris.s2.cloud_service:app --host 0.0.0.0 --port 8001
```

#### Terminal 2 — Start Gateway Backend (Port 8000):
```bash
# Set admin key for live administration (matches UI default):
set QERIS_ADMIN_API_KEY=qeris-admin-dev-key
# (On Linux/macOS: export QERIS_ADMIN_API_KEY=qeris-admin-dev-key)

python -m uvicorn qeris.s2.gateway:app --host 0.0.0.0 --port 8000 --reload
```

Verify Gateway Health:
```bash
curl http://localhost:8000/health
# Response: {"status":"UP","service":"QERIS Security Gateway","baseline_mode":"full_gateway","policy_installed":true}
```

Verify Gateway Status & Metrics:
```bash
curl http://localhost:8000/api/v1/gateway/status
# Response: {"status":"ONLINE", ... "registered_devices_count":4, "verified_flows_count":4}
```

#### Terminal 3 — Start React UI Dashboard (Port 5173):
```bash
cd ui
npm run dev
```
Navigate your browser to `http://localhost:5173`.

---

## 5. UI Operational Walkthrough

1. **Overview Dashboard** (`/`):
   * Inspect live status badge (shows "ONLINE", active baseline `B0_PROPOSED`, and policy version).
   * Observe KPI metric counts matching backend state.
2. **Network & Devices** (`/devices`):
   * Review 4 enrolled heterogeneous devices (`device_001` [ESP32], `device_002` [Gateway], `device_003` [Constrained], `dev_esp32_constrained_01`).
   * Observe RAM limits, MTU byte limits, and supported modes.
3. **Authoritative Policies** (`/policies`):
   * Review active ML-DSA-65 signed policy rules for `temperature_01`, `patient_telemetry`, `emergency_stop`, `flow_critical_01`.
4. **Interactive Playground** (`/playground`):
   * Select device `device_002` and flow `flow_critical_01`.
   * Request mode `PQC`.
   * Click **Execute Simulation**.
   * Observe live cryptographic execution returning authentic ciphertext hex, handshake ID hex, and decrypted verification.
   * Try selecting `CLASSICAL` on `flow_critical_01`: observe immediate fail-secure rejection (`REJECT: Security floor violation`).
5. **Live Flow Monitor** (`/flows`):
   * Verify that the simulation requests appear immediately in the real-time audit log stream.
