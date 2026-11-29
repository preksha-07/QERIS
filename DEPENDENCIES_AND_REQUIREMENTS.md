# QERIS S4: Dependencies and Requirements Specification

**Project:** Sensitivity-Aware and Failure-Resilient Post-Quantum Migration Gateway for Heterogeneous IoT Edge-Cloud Systems (QERIS)  
**Role:** Student 4 — Data Science, Statistics, Evaluation & UI Lead  
**Target Submission:** GitHub Repository Artifact

---

## 📑 Table of Contents
1. [Software & Python Requirements](#1-software--python-requirements)
2. [Python Virtual Environment Setup](#2-python-virtual-environment-setup)
3. [Core Dependencies Breakdown](#3-core-dependencies-breakdown)
4. [Hardware Equipment & Pinout Specifications](#4-hardware-equipment--pinout-specifications)
5. [Frontend & UI Libraries](#5-frontend--ui-libraries)
6. [Embedded Firmware Requirements](#6-embedded-firmware-requirements)
7. [Verification & Sanity Checks](#7-verification--sanity-checks)

---

## 1. Software & Python Requirements

### 1.1 Host Operating System
- **macOS:** macOS 12 (Monterey), 13 (Ventura), 14 (Sonoma), or 15 (Sequoia)
- **Linux:** Ubuntu 20.04 / 22.04 / 24.04 LTS, Debian 11/12, Fedora 38+
- **Windows:** Windows 10/11 (PowerShell or Windows Subsystem for Linux — WSL2 recommended)

### 1.2 Python Runtime
- **Required:** Python `3.9` or higher (tested and validated on **Python 3.11.4**)
- **Package Manager:** `pip` version 22.0+

---

## 2. Python Virtual Environment Setup

To keep dependencies isolated, it is strongly recommended to use a Python virtual environment:

### macOS / Linux
```bash
# 1. Clone repository
git clone <YOUR_REPO_URL>
cd qeris

# 2. Create virtual environment
python3 -m venv venv

# 3. Activate virtual environment
source venv/bin/activate

# 4. Upgrade pip and install dependencies
pip install --upgrade pip
pip install -r requirements.txt
```

### Windows (PowerShell)
```powershell
# 1. Create virtual environment
python -m venv venv

# 2. Activate virtual environment
.\venv\Scripts\Activate.ps1

# 3. Upgrade pip and install dependencies
python -m pip install --upgrade pip
pip install -r requirements.txt
```

---

## 3. Core Dependencies Breakdown

### 3.1 Production & Server Dependencies (`requirements.txt`)

| Package | Minimum Version | Purpose in QERIS S4 |
|---|---|---|
| **`fastapi`** | `>=0.100.0` | High-performance asynchronous REST API framework for telemetry routing, spike injection, and live dashboard state |
| **`uvicorn[standard]`** | `>=0.20.0` | Production ASGI web server powering the standalone and gateway endpoints |
| **`pydantic`** | `>=2.0.0` | Data validation, request payload schemas, and serialization |
| **`pyyaml`** | `>=6.0.0` | Parsing experimental matrix configs (`matrix.yaml`), baseline configs, and attack manifests |
| **`jsonschema`** | `>=4.17.0` | Validating canonical audit log events against `logs/schema.json` (Blueprint §6, §15) |
| **`requests`** | `>=2.28.0` | HTTP client for automated test harnesses and cross-node communication |

### 3.2 Optional Cryptographic Acceleration (S1 Integration)
| Package | Version | Purpose |
|---|---|---|
| **`cryptography`** | `>=43.0.0` | Standard classical primitives (AES-128-GCM, ECDH P-256, SHA-256) |
| **`liboqs-python`** | `==0.16.0.1` | Native Open Quantum Safe library bindings for NIST ML-KEM-512 and ML-DSA-44/65 (Note: S4 standalone includes pure-Python simulated emulation if native C-bindings are not installed) |

### 3.3 Development & Automated Testing
| Package | Minimum Version | Purpose |
|---|---|---|
| **`pytest`** | `>=7.0.0` | Unit and integration test runner (54 automated test cases) |
| **`pytest-cov`** | `>=4.0.0` | Test coverage reporting |

### 3.4 Built-in Standard Library Modules Used (No external install required)
- **`sqlite3`**: Persistent telemetry, security alert, and audit trail database (`sensor_telemetry.db`).
- **`json`**: Structured event serialization, payload handling.
- **`math` & `random`**: Gaussian sensor simulation and synthetic physics-based signal generation.
- **`pathlib`**: Cross-platform file path resolution.
- **`tempfile`**: Isolated temporary test databases for self-tests.
- **`argparse`**: CLI execution flags (`--port`, `--test`, `--host`).

---

## 4. Hardware Equipment & Pinout Specifications

The multi-board testbed evaluates three microcontrollers in an encryption hierarchy:  
`CLASSICAL (Level 1) < HYBRID (Level 2) < PQC (Level 3)`

```
┌─────────────────────────────────────────────────────────────────────────────┐
│                       QERIS HETEROGENEOUS TESTBED                           │
├───────────────────────┬─────────────────────────────┬───────────────────────┤
│ Node 1: ESP32         │ Node 2: Arduino Uno Rev3    │ Node 3: ESP32         │
│ Level 1 (CLASSICAL)   │ Level 2 (HYBRID)            │ Level 3 (PQC)         │
│ AES-128 / ECDH (240B) │ X25519 + ML-KEM-512 (1150B) │ ML-KEM-512 (1820B)    │
│ 520 KB SRAM           │ 2 KB SRAM (Constrained)     │ 520 KB SRAM           │
├───────────────────────┼─────────────────────────────┼───────────────────────┤
│ MQ-2 Gas & Smoke      │ MPU-6050 Gyroscope & IMU    │ MQ-135 Air Quality    │
│ Pin: GPIO 35 (A0)     │ Pin: I2C (SDA A4 / SCL A5)  │ Pin: GPIO 34 (A0)     │
└───────────────────────┴─────────────────────────────┴───────────────────────┘
```

### 4.1 Physical Hardware Bill of Materials (BOM)
1. **1× Arduino Uno Rev3** (ATmega328P 8-bit AVR @ 16 MHz, 2 KB SRAM, 32 KB Flash)
2. **2× ESP32 DevKit V1** (Xtensa 32-bit Dual-Core @ 240 MHz, 520 KB SRAM, 4 MB Flash)
3. **1× MQ-2 Sensor** (Flammable Gas, LPG, Methane, Smoke)
4. **1× MQ-135 Sensor** (Air Quality, CO2, Benzene, Alcohol, Ammonia)
5. **1× MPU-6050 Module** (6-Axis Gyroscope + Accelerometer, I2C address `0x68`)
6. **Connecting Accessories:**
   - Solderless breadboards
   - Dupont jumper wires (Male-to-Male, Male-to-Female)
   - USB Type-A to Micro-USB cables (for ESP32 boards)
   - USB Type-A to Type-B cable (for Arduino Uno)

### 4.2 Exact Wiring & Pinout Guide

#### 1. ESP32 Classical (Node 1 — Level 1):
- **Sensor:** MQ-2 Flammable Gas Sensor
- **VCC:** 3.3V / 5V (VIN)
- **GND:** GND
- **A0 (Analog Out):** **`GPIO 35`** (ADC1_CH7)

#### 2. Arduino Uno Hybrid (Node 2 — Level 2):
- **Sensor:** MPU-6050 6-Axis Motion & Gyroscope
- **VCC:** 5V (Pin 5V)
- **GND:** GND
- **SDA (I2C Data):** **`Pin A4`**
- **SCL (I2C Clock):** **`Pin A5`**

#### 3. ESP32 PQC (Node 3 — Level 3):
- **Sensor:** MQ-135 Air Quality Sensor
- **VCC:** 3.3V / 5V (VIN)
- **GND:** GND
- **A0 (Analog Out):** **`GPIO 34`** (ADC1_CH6)

---

## 5. Frontend & UI Libraries

The analytics user interface is embedded directly inside [`s4/ui/index.html`](s4/ui/index.html) and [`s4_standalone.py`](s4_standalone.py).  
It is **zero-build** (no `npm`, `webpack`, or Node.js required) and loads from trusted CDNs:

- **Chart.js 4.4.1 (UMD Bundle):**
  - URL: `https://cdn.jsdelivr.net/npm/chart.js@4.4.1/dist/chart.umd.min.js`
  - Purpose: Real-time multi-stream time series, cryptographic wire overhead bars, policy decision distribution, and SRAM footprint charts.
- **Google Fonts:**
  - `Inter` (300, 400, 500, 600, 700, 800) for clean dashboard typography.
  - `JetBrains Mono` (400, 500, 700) for telemetry units, hex fingerprints, and code logs.

---

## 6. Embedded Firmware Requirements

- **Arduino IDE:** Version 2.0+ (or Arduino CLI)
- **Included Libraries:**
  - `<Wire.h>` (Standard I2C communication library included with Arduino AVR Boards core)
- **Baud Rate:** `115200 baud` (8-N-1 serial configuration)
- **Firmware Location:** [`arduino_uno_sensors.ino`](arduino_uno_sensors.ino)

---

## 7. Verification & Sanity Checks

Verify your environment before pushing or presenting:

```bash
# 1. Run all 54 unit and integration tests
python3 -m pytest s4/test_s4.py s4/test_sensor_hub.py

# 2. Run standalone multi-board verification self-test
python3 s4_standalone.py --test

# 3. Regenerate all 6 figures, 4 tables, and dashboard
./analysis/make_all.sh

# 4. Launch live UI server
python3 s4_standalone.py --port 8080
# Open http://localhost:8080 in your browser
```
