# QERIS S4: Multi-Board Post-Quantum IoT Testbed

[![Python](https://img.shields.io/badge/Python-3.9%2B-blue.svg)](https://www.python.org/)
[![FastAPI](https://img.shields.io/badge/FastAPI-0.100%2B-009688.svg)](https://fastapi.tiangolo.com/)
[![License: MIT](https://img.shields.io/badge/License-MIT-yellow.svg)](https://opensource.org/licenses/MIT)

**Author:** Student 4 (Data Science, Statistics, Evaluation & UI Lead)  
**Project:** Sensitivity-Aware and Failure-Resilient Post-Quantum Migration Gateway (QERIS)

---

## 🎯 Heterogeneous Multi-Board Architecture

The testbed simulates and evaluates three physical microcontrollers, each assigned a dedicated tier in the cryptographic hierarchy:

```
        CLASSICAL (Level 1)   <   HYBRID (Level 2)   <   PQC (Level 3 - Highest)
        [ESP32 Node 1]           [Arduino Uno]           [ESP32 Node 2]
        AES-128 / ECDH P-256     X25519 + ML-KEM-512     NIST ML-KEM-512 (Kyber)
```

Each board is connected to its dedicated hardware sensor with calibrated pinouts:
- **`ESP32_CLASSICAL` (Level 1 - Classical Profile)**:
  - **Flammable Gas Sensor (MQ-2)**: Connected to **`GPIO 35 (A0)`** (ADC1_CH7)
- **`ARDUINO_UNO_HYBRID` (Level 2 - Hybrid Profile)**:
  - **Gyroscope & Motion IMU (MPU-6050)**: Connected via **`I2C 0x68 (SDA Pin A4 / SCL Pin A5)`**
- **`ESP32_PQC` (Level 3 - PQC Profile)**:
  - **Air Quality Sensor (MQ-135)**: Connected to **`GPIO 34 (A0)`** (ADC1_CH6)

---

## 📋 Hardware Matrix & Sensitivity Elevation Rules

| Board ID | Hardware Platform | Mode & Overhead | Encryption Level | Sensor Attached | Interface Pin | Normal Behavior | Out-of-Range Behavior |
|---|---|---|---|---|---|---|---|
| **`ESP32_CLASSICAL`** | ESP32 DevKit (Node 1) | CLASSICAL (240 B) | **Level 1 (Lowest)** | MQ-2 Gas Sensor | **GPIO 35 (A0)** | **ALLOWED** (Level 1) | **REJECTED** (Needs Lv 3 PQC, Board is Lv 1) |
| **`ARDUINO_UNO_HYBRID`** | Arduino Uno Rev3 (2KB RAM) | HYBRID (1,150 B) | **Level 2 (Mid)** | MPU-6050 Gyroscope/IMU | **I2C SDA A4 / SCL A5** | **ALLOWED** (Level 2) | **REJECTED** (Needs Lv 3 PQC, Board is Lv 2) |
| **`ESP32_PQC`** | ESP32 DevKit (Node 2) | PQC (1,820 B) | **Level 3 (Highest)** | MQ-135 Air Quality | **GPIO 34 (A0)** | **ALLOWED** (Level 3) | **ALLOWED** (Board satisfies Level 3) |

---

## ⚠️ The Out-of-Range Security Rule

When any sensor reading exceeds its safety threshold (hazard gas leak, toxic air spike, seismic shock):
* The data **immediately elevates sensitivity** and attempts to acquire the **highest encryption level (PQC Level 3)** to safeguard life-safety alarms against quantum adversaries.
* If the board is configured with a **lower encryption level** (`ESP32_CLASSICAL` at Level 1 or `ARDUINO_UNO_HYBRID` at Level 2), the gateway blocks transmission and issues this error:

```text
⚠️ DATA OUT-OF-RANGE & SECURITY VIOLATION: Sensor 'MQ2_CLASSICAL' on board 'ESP32_CLASSICAL' 
recorded an OUT-OF-RANGE reading (450.00 PPM > threshold 350.00 PPM)! 
This critical hazard data is trying to get the highest encryption level (PQC Level 3), 
but it is NOT able to because its board is set to a lower level (CLASSICAL Level 1). 
Transmission REJECTED because board encryption (CLASSICAL) is lower than required floor (PQC)!
```

---

## 🚀 Quickstart

### 1. Run Automated Self-Tests
```bash
python3 s4_standalone.py --test
```

### 2. Launch Multi-Board Dashboard
```bash
python3 s4_standalone.py --port 8080
```
Open **`http://localhost:8080`** in your browser to view:
* Multi-board live telemetry streams.
* Interactive out-of-range hazard injection buttons.
* Real-time policy decision doughnut and cryptographic memory charts.
* Chronological SQLite audit log.
