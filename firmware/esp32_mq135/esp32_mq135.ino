/*
 * ==============================================================================
 * QERIS IoT Testbed Node 2: ESP32 DevKit V1 + MQ-135 Air Quality Sensor
 * ==============================================================================
 * Project: QERIS (Post-Quantum Migration Gateway for Heterogeneous IoT)
 * Hardware: ESP32 DevKit V1 (Xtensa Dual-Core 32-bit LX6, 320 KB SRAM, 4 MB Flash)
 * Sensor: MQ-135 Air Quality (Hazardous Gas / NH3 / NOx / Alcohol / Benzene / CO2)
 * Assigned Security Classification: CLASSICAL (Level 1)
 * Intended Cryptographic Mode: ECDH P-256 + AES-GCM (managed by QERIS pipeline)
 *
 * CRITICAL ELECTRICAL SAFETY WARNING:
 *   MQ-135 requires 5V to power its onboard heating element. The analog output
 *   ranges from 0V to 5V. Connecting 5V directly to ESP32 pins PERMANENTLY DAMAGES
 *   the ESP32 microcontroller (absolute maximum pin voltage is 3.6V).
 *
 * Voltage Divider Circuit:
 *   MQ-135 AOUT -> [ R1: 20k ohm ] -> Tap Point -> [ R2: 10k ohm ] -> GND
 *   Tap Point connects to ESP32 GPIO 34 (ADC1_CH6, input only).
 *   Voltage Scaling Ratio: 10 / (20 + 10) = 0.3333
 *   Max input to GPIO 34 at 5V output: 5.0 * 0.3333 = 1.67 V (Well within 3.3V safe margin).
 *
 * Communication:
 *   - Wi-Fi connectivity (HTTP POST) with non-blocking exponential reconnect.
 *   - Fallback/Mirror over USB-UART Serial (115200 baud).
 *   - Transmits to Intermediate Bridge HTTP endpoint or directly to Gateway.
 *
 * Security Compliance:
 *   - Device ID is strictly "esp32_mq135_01" (registered as CLASSICAL Level 1).
 *   - Gateway rejects any PQC request for this device profile with HTTP 403.
 *   - No hardcoded production secrets in source code.
 * ==============================================================================
 */

#include <Arduino.h>
#include <WiFi.h>
#include <HTTPClient.h>
#include <Preferences.h>

// --- Hardware & Calibration Pinout ---
#define SENSOR_PIN              34      // ADC1_CHANNEL_6 (Input-only pin on ESP32)
#define DEVICE_ID               "esp32_mq135_01"
#define FLOW_ID                 "temperature_01" // Standard Level 1 flow in QERIS policy
#define SENSOR_TYPE             "MQ-135"
#define BAUDRATE                115200

// Voltage divider ratio: (R1 + R2) / R2 = (20k + 10k) / 10k = 3.0
// Real sensor voltage = measured_adc_voltage * VOLTAGE_DIVIDER_FACTOR
const float VOLTAGE_DIVIDER_FACTOR = 3.0f;

// --- Configurable Network Settings ---
// Replace with your local Wi-Fi network credentials
const char* WIFI_SSID           = "Galaxy A14";
const char* WIFI_PASS           = "AbCdXyZ@1";

// Target ingestion endpoint (Intermediate Sensor Bridge or QERIS Gateway)
// Default points to Intermediate Sensor Bridge HTTP ingress port 8080:
const char* BRIDGE_INGRESS_URL  = "http:// 10.102.149.206:8080/ingest";

// Timing & Sampling
const unsigned long SAMPLING_INTERVAL_MS = 2000;    // 0.5 Hz reporting
const unsigned long WARMUP_DURATION_MS   = 30000;   // 30s initial preheat
const unsigned long WIFI_RETRY_INTERVAL  = 5000;    // Reconnect check period
const uint8_t       OVERSAMPLING_SAMPLES = 24;      // ESP32 ADC noise reduction samples

// Fault Detection Thresholds (12-bit ADC: 0 - 4095)
const int ADC_FAULT_DISCONNECTED = 15;
const int ADC_FAULT_SATURATED    = 4080;

// --- State Variables ---
unsigned long lastSampleTimeMs   = 0;
unsigned long lastWifiRetryMs    = 0;
unsigned long bootEpoch          = 1;
unsigned long sequenceNumber     = 0;
bool          isWarmedUp         = false;

/**
 * Filtered ADC conversion on ESP32 with multi-sample oversampling.
 */
int readAveragedADC(uint8_t pin, uint8_t samples) {
  long sum = 0;
  for (uint8_t i = 0; i < samples; i++) {
    sum += analogRead(pin);
    delayMicroseconds(200);
  }
  return (int)(sum / samples);
}

/**
 * Non-blocking Wi-Fi maintenance.
 */
void maintainWiFi() {
  if (WiFi.status() == WL_CONNECTED) {
    return;
  }
  unsigned long now = millis();
  if (now - lastWifiRetryMs >= WIFI_RETRY_INTERVAL) {
    lastWifiRetryMs = now;
    Serial.println(F("[WIFI] Reconnecting to Wi-Fi..."));
    WiFi.disconnect();
    WiFi.begin(WIFI_SSID, WIFI_PASS);
  }
}

void setup() {
  Serial.begin(BAUDRATE);
  delay(500);

  // Configure ESP32 ADC: 12-bit resolution (0-4095), 11dB attenuation (up to ~3.3V)
  analogReadResolution(12);
  analogSetPinAttenuation(SENSOR_PIN, ADC_11db);
  pinMode(SENSOR_PIN, INPUT);

  Preferences prefs;
  prefs.begin("qeris_seq", false);
  uint32_t epoch = prefs.getUInt("boot_epoch", 0) + 1;
  prefs.putUInt("boot_epoch", epoch);
  prefs.end();
  bootEpoch = epoch;
  sequenceNumber = bootEpoch * 100UL;

  Serial.println(F("{\"system\":\"QERIS_NODE\",\"status\":\"BOOT\",\"device_id\":\"" DEVICE_ID "\",\"mode\":\"CLASSICAL_LEVEL_1\"}"));

  // Start Wi-Fi connection
  WiFi.mode(WIFI_STA);
  WiFi.begin(WIFI_SSID, WIFI_PASS);
  Serial.print(F("[WIFI] Connecting to "));
  Serial.println(WIFI_SSID);
}

void loop() {
  unsigned long currentMillis = millis();

  // Non-blocking warm-up check
  if (!isWarmedUp && (currentMillis >= WARMUP_DURATION_MS)) {
    isWarmedUp = true;
  }

  // Non-blocking Wi-Fi keeper
  maintainWiFi();

  // Periodic sensor acquisition
  if (currentMillis - lastSampleTimeMs >= SAMPLING_INTERVAL_MS) {
    lastSampleTimeMs = currentMillis;
    sequenceNumber++;

    int rawADC = readAveragedADC(SENSOR_PIN, OVERSAMPLING_SAMPLES);
    // Pin voltage (0 - 3.3V)
    float pinVoltage = (float)rawADC * (3.3f / 4095.0f);
    // Reconstructed sensor output voltage before the divider
    float sensorVoltage = pinVoltage * VOLTAGE_DIVIDER_FACTOR;

    // Sensor sanity check
    const char* sensorStatus = "NOMINAL";
    if (rawADC <= ADC_FAULT_DISCONNECTED) {
      sensorStatus = "DISCONNECTED_OR_LOW";
    } else if (rawADC >= ADC_FAULT_SATURATED) {
      sensorStatus = "SATURATED_OR_SHORT";
    } else if (!isWarmedUp) {
      sensorStatus = "WARMING_UP";
    }

    // Build canonical JSON payload
    char jsonBuffer[384];
    snprintf(
      jsonBuffer,
      sizeof(jsonBuffer),
      "{\"device_id\":\"%s\",\"flow_id\":\"%s\",\"sensor_type\":\"%s\",\"raw_adc\":%d,\"voltage\":%.3f,\"pin_voltage\":%.3f,\"unit\":\"V\",\"boot_epoch\":%lu,\"sequence\":%lu,\"timestamp_ms\":%lu,\"status\":\"%s\",\"warmed_up\":%s}",
      DEVICE_ID,
      FLOW_ID,
      SENSOR_TYPE,
      rawADC,
      sensorVoltage,
      pinVoltage,
      bootEpoch,
      sequenceNumber,
      currentMillis,
      sensorStatus,
      isWarmedUp ? "true" : "false"
    );

    // 1. Output to Serial (for local monitoring and bridge serial ingress)
    Serial.println(jsonBuffer);

    // 2. Dispatch over Wi-Fi if connected
    if (WiFi.status() == WL_CONNECTED) {
      HTTPClient http;
      http.begin(BRIDGE_INGRESS_URL);
      http.addHeader("Content-Type", "application/json");
      http.setTimeout(2500); // Bounded 2.5s network timeout

      int httpResponseCode = http.POST(jsonBuffer);
      if (httpResponseCode > 0) {
        Serial.printf("[WIFI] Ingress dispatch HTTP %d\n", httpResponseCode);
      } else {
        Serial.printf("[WIFI] Ingress dispatch failed: %s\n", http.errorToString(httpResponseCode).c_str());
      }
      http.end();
    }
  }
}
