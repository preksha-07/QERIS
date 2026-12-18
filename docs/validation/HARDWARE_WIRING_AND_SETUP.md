# QERIS S4 Hardware Integration: Arduino Uno & ESP32 Firmware Guide

## 1. Architectural Overview & Component Responsibilities

In accordance with the QERIS Master Architecture for heterogeneous edge devices:

| Node | Hardware Platform | Sensor | Security Mode | Security Level | Primary Cryptographic Transport | Ingestion Method |
| :--- | :--- | :--- | :--- | :--- | :--- | :--- |
| **Node 1** | Arduino Uno R3 (ATmega328P) | MQ-2 Smoke/Gas | **HYBRID** | Level 2 | X25519 + ML-KEM-768 + AES-256-GCM (Bridge Offload) | Serial (UART) 115200 baud |
| **Node 2** | ESP32 DevKit V1 (32-bit LX6) | MQ-135 Air Quality | **CLASSICAL** | Level 1 | ECDH P-256 + AES-256-GCM (Gateway Handshake) | Wi-Fi HTTP POST (:8080/ingest) / Serial |

### Cryptographic Boundary & Authority
- **Microcontrollers (Uno & ESP32)**: Perform physical analog sampling, digital filtering, fault detection, and canonical JSON serialization. They do **not** dictate security policy.
- **Intermediate Sensor Bridge (`firmware/bridge/sensor_bridge.py`)**: Manages anti-replay monotonic sequence enforcement, negotiates QERIS sessions (`POST /api/v1/handshake/*`), encapsulates payloads into authenticated AEAD wire envelopes (`encrypted_envelope_hex`), and routes data to the gateway.
- **QERIS Gateway (`qeris/s2/gateway.py`)**: Enforces registered capability profiles. Rejects any attempt by `esp32_mq135_01` to use PQC with HTTP 403 `mode_unsupported_by_device`.

---

## 2. Hardware Wiring & Electrical Safety

```
+-----------------------------------------------------------------------------------+
|                        NODE 1: ARDUINO UNO R3 + MQ-2                              |
+-----------------------------------------------------------------------------------+
|   MQ-2 Pin   |  Arduino Uno Pin  | Notes                                          |
|--------------+-------------------+------------------------------------------------|
|   VCC        |  5V               | Powered from Arduino 5V rail (800mA heater)    |
|   GND        |  GND              | Common Ground                                  |
|   AOUT       |  A0               | Direct 0-5V analog voltage input (10-bit ADC)  |
|   DOUT       |  NC               | Not connected (analog thresholding in code)    |
+-----------------------------------------------------------------------------------+

+-----------------------------------------------------------------------------------+
|                   NODE 2: ESP32 DEVKIT V1 + MQ-135 (SAFETY CRITICAL)              |
+-----------------------------------------------------------------------------------+
|   MQ-135 Pin |  ESP32 Pin        | Circuit / Notes                                |
|--------------+-------------------+------------------------------------------------|
|   VCC        |  VIN (5V)         | Powered from USB 5V rail                       |
|   GND        |  GND              | Common Ground                                  |
|   AOUT       |  GPIO 34 (ADC1_6) | MUST PASS THROUGH VOLTAGE DIVIDER (see below)  |
+-----------------------------------------------------------------------------------+
```

### Critical Voltage Divider Circuit (ESP32 Safety)
The MQ-135 sensor output swings from **0V to 5V**, but ESP32 GPIOs tolerate a **maximum of 3.3V**. Connecting 5V directly to GPIO 34 will permanently destroy the ESP32 ADC.

```
MQ-135 AOUT (0 - 5.0 V)
         |
      [ R1: 20 kΩ ]
         |
         +------> Tap to ESP32 GPIO 34 (ADC1_CHANNEL_6, 0 - 1.67 V max)
         |
      [ R2: 10 kΩ ]
         |
        GND
```

Scaling formula:
$$V_{\text{pin}} = V_{\text{sensor}} \times \frac{10\,\text{k}\Omega}{20\,\text{k}\Omega + 10\,\text{k}\Omega} = 0.3333 \times V_{\text{sensor}} \le 1.67\text{ V}$$
The ESP32 firmware configures `ADC_11db` attenuation and multiplies measured voltage by $3.0$ to reconstruct the original sensor voltage.

---

## 3. Arduino IDE Board & Library Settings

### Arduino Uno R3:
- **Board**: `Arduino Uno` (under Arduino AVR Boards)
- **Port**: Select the COM port corresponding to your Uno (e.g., `COM3`)
- **Required Libraries**: Standard Arduino core only (no external dependencies required).
- **Firmware Path**: [`firmware/arduino_uno_mq2/arduino_uno_mq2.ino`](file:///C:/Users/sahan/.vscode/Qeris-1/QERIS-INTEGRATION/firmware/arduino_uno_mq2/arduino_uno_mq2.ino)

### ESP32 DevKit V1:
- **Board**: `DOIT ESP32 DEVKIT V1` (or `ESP32 Dev Module`)
- **Upload Speed**: `115200` or `921600`
- **CPU Frequency**: `240MHz`
- **Flash Frequency**: `80MHz`
- **Core Debug Level**: `None`
- **Required Libraries**: Standard ESP32 Arduino Core (`WiFi.h`, `HTTPClient.h`).
- **Configuration**: Edit `WIFI_SSID`, `WIFI_PASS`, and `BRIDGE_INGRESS_URL` (IP address of the machine running the sensor bridge) in:
  [`firmware/esp32_mq135/esp32_mq135.ino`](file:///C:/Users/sahan/.vscode/Qeris-1/QERIS-INTEGRATION/firmware/esp32_mq135/esp32_mq135.ino)

---

## 4. Running the Complete System

### Step 1: Start QERIS Backend & Dashboard
```powershell
.\start_all.bat
```
- Gateway: `http://localhost:8000`
- Dashboard: `http://localhost:5173`

### Step 2: Start Intermediate Sensor Bridge
In a separate terminal:
```powershell
cd C:\Users\sahan\.vscode\Qeris-1\QERIS-INTEGRATION
..\.venv\Scripts\Activate.ps1

# Option A: Ingest from Arduino on Serial COM3 and listen for ESP32 Wi-Fi on port 8080:
python firmware/bridge/sensor_bridge.py --serial-port COM3 --ingress-port 8080

# Option B: Run self-test demo simulation:
python firmware/bridge/sensor_bridge.py --demo
```

### Step 3: Observe Live Telemetry in UI Dashboard
1. Open `http://localhost:5173` in your browser.
2. Navigate to **Live Flow Monitor** (`Flows.tsx`).
3. Click **Inspect** on any incoming event to open the 4-section inspector:
   - **Section A**: Sensor readings, raw ADC, and canonical JSON.
   - **Section B**: Authenticated encrypted envelope with reveal/hide toggle.
   - **Section C**: Gateway policy decision & S3 state machine verification.
   - **Section D**: Cloud forwarding status and TLS transport cipher.
