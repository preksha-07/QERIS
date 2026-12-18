# QERIS Intermediate Sensor Bridge Setup Guide

## Purpose
The intermediate sensor bridge (`firmware/bridge/sensor_bridge.py`) connects microcontrollers transmitting over serial or local networks to the QERIS Post-Quantum Gateway.

## Architecture
```
[Microcontroller (Uno / ESP32)]
              | (UART / Serial 115200 baud)
              v
[Intermediate Sensor Bridge (Python)]
  1. Serial frame parsing & canonical validation
  2. QERIS session management (POST /api/v1/handshake/*)
  3. AEAD encapsulation (AES-256-GCM wire envelope)
              | (HTTP/JSON POST /api/v1/telemetry)
              v
[QERIS S2 Gateway (0.0.0.0:8000)]
  1. DEC-4 Policy Epoch Validation
  2. AEAD Decryption & Integrity Verification
  3. Audit Logging & Bounded Deep Inspection Cache
              | (HTTPS / TLS 1.3)
              v
[QERIS S2 Cloud Telemetry Service (:8001)]
```

## Running the Bridge
```powershell
python firmware/bridge/sensor_bridge.py
```
