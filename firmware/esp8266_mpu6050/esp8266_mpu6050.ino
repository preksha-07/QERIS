/*
 * ==============================================================================
 * QERIS IoT Testbed Node 3: NodeMCU ESP8266 (ESP-12E/12F) + MPU6050 IMU
 * ==============================================================================
 * Project: QERIS (Post-Quantum Migration Gateway for Heterogeneous IoT)
 * Hardware: NodeMCU v2/v3 ESP8266 (ESP-12E/ESP-12F, 80/160 MHz, CP2102 USB-UART)
 * Sensor: MPU6050 6-Axis Accelerometer + Gyroscope (I2C Address 0x68)
 *
 * Registered QERIS Identity & Role:
 *   - Device ID:          dev_esp32_constrained_01
 *   - Bridge Ingress Flow: flow_critical_01
 *   - Assigned Role:      PQC (Level 3)
 *   - Negotiated Profile: PQC_MLKEM512_AESGCM
 *   (Note: All ML-KEM, Ed25519, HKDF, and AES-GCM QMSG operations execute on the
 *    host QERIS Sensor Bridge and Gateway — NOT on the MPU6050 or ESP8266.)
 *
 * Hardware Connections (NodeMCU D-pin labels, 3.3V logic):
 *   MPU6050 VCC -> 3V3
 *   MPU6050 GND -> GND
 *   MPU6050 SDA -> D2 (GPIO4)
 *   MPU6050 SCL -> D1 (GPIO5)
 *   MPU6050 AD0 -> GND  (selects I2C address 0x68)
 *   MPU6050 INT / XDA / XCL -> Not connected
 *
 * Telemetry Representation Note:
 *   - The host bridge parser requires `raw_adc` (0-4095) and `voltage`.
 *   - For the digital I2C MPU6050, `raw_adc` carries a normalized 0-4095
 *     filtered motion index (NOT a physical analog ADC measurement).
 *   - `voltage` is fixed at 0.000 (motion values are never misrepresented as V).
 *   - Actual `ax, ay, az` (m/s^2), `gx, gy, gz` (deg/s), `accel_mag`,
 *     `gyro_mag`, and `motion_class` are included in the JSON payload.
 * ==============================================================================
 */

#include <Arduino.h>
#include <Wire.h>
#include <EEPROM.h>
#include <ESP8266WiFi.h>
#include <ESP8266HTTPClient.h>
#include <WiFiClient.h>
#include <Adafruit_MPU6050.h>
#include <Adafruit_Sensor.h>
#include <math.h>

// ==============================================================================
// USER CONFIGURATION SECTION — Update before uploading
// ==============================================================================
const char* WIFI_SSID            = "Galaxy A14";
const char* WIFI_PASS            = "AbCdXyZ@1";
const char* BRIDGE_HOST_IP       = "192.168.1.25";   // Computer Wi-Fi IPv4 address
const uint16_t BRIDGE_HTTP_PORT  = 8080;

#define DEVICE_ID                "dev_esp32_constrained_01"
#define FLOW_ID                  "flow_critical_01"
#define SENSOR_TYPE              "MPU6050"
#define BAUDRATE                 115200

const unsigned long SAMPLING_INTERVAL_MS = 2000;      // 0.5 Hz reporting
const unsigned long WARMUP_DURATION_MS   = 5000;      // 5s initial filter settle
const unsigned long WIFI_RETRY_INTERVAL  = 5000;      // Wi-Fi reconnect interval
const uint8_t       AVG_SAMPLES          = 8;         // Multi-sample averaging count
const uint8_t       HTTP_MAX_RETRIES     = 2;         // Bounded HTTP retry attempts
const unsigned long HTTP_RETRY_DELAY_MS  = 300;       // Delay between HTTP retries

// Configurable Gyroscope Magnitude Classification Thresholds (deg/s) & Hysteresis
const float GYRO_LOW_TO_MED_DEG_S    = 30.0f;
const float GYRO_MED_TO_HIGH_DEG_S   = 120.0f;
const float GYRO_HYSTERESIS_DEG_S    = 3.0f;
const float MOTION_INDEX_MAX_DEG_S   = 250.0f;        // Maps 0-250 deg/s -> 0-4095 index

// ==============================================================================
// State Variables
// ==============================================================================
Adafruit_MPU6050 mpu;
bool          mpuInitialized     = false;
bool          isWarmedUp         = false;
bool          filterInitialized  = false;
unsigned long lastSampleTimeMs   = 0;
unsigned long lastWifiRetryMs    = 0;
unsigned long sequenceNumber     = 1800;

float         filteredGyroMag    = 0.0f;
float         filteredAccelMag   = 0.0f;
const char*   currentMotionClass = "LOW";

const float   RAD_TO_DEG_FACTOR  = 57.2957795f;
const uint8_t MPU6050_I2C_ADDR   = 0x68;
const uint32_t SEQ_EEPROM_MAGIC  = 0x51455231UL;

// ==============================================================================
// Helpers
// ==============================================================================

unsigned long initMonotonicSequenceBase() {
  EEPROM.begin(16);
  uint32_t magic = 0;
  uint32_t base = 1000;
  EEPROM.get(0, magic);
  EEPROM.get(4, base);
  if (magic != SEQ_EEPROM_MAGIC || base < 1000 || base > 100000000UL) {
    base = 1000;
  } else {
    base += 100;
  }
  EEPROM.put(0, SEQ_EEPROM_MAGIC);
  EEPROM.put(4, base);
  EEPROM.commit();
  return (unsigned long)base;
}

uint8_t readMpuRegister(uint8_t reg) {
  Wire.beginTransmission(MPU6050_I2C_ADDR);
  Wire.write(reg);
  if (Wire.endTransmission(false) != 0) {
    return 0xFF;
  }
  Wire.requestFrom((uint8_t)MPU6050_I2C_ADDR, (uint8_t)1);
  return Wire.available() ? Wire.read() : 0xFF;
}

void writeMpuRegister(uint8_t reg, uint8_t val) {
  Wire.beginTransmission(MPU6050_I2C_ADDR);
  Wire.write(reg);
  Wire.write(val);
  Wire.endTransmission();
}

bool readMpuRawFallback(float &axOut, float &ayOut, float &azOut, float &gxOut, float &gyOut, float &gzOut) {
  Wire.beginTransmission(MPU6050_I2C_ADDR);
  Wire.write(0x3B);  // ACCEL_XOUT_H
  if (Wire.endTransmission(false) != 0) {
    return false;
  }
  uint8_t count = Wire.requestFrom((uint8_t)MPU6050_I2C_ADDR, (uint8_t)14);
  if (count < 14) {
    return false;
  }
  int16_t rawAx = (int16_t)((Wire.read() << 8) | Wire.read());
  int16_t rawAy = (int16_t)((Wire.read() << 8) | Wire.read());
  int16_t rawAz = (int16_t)((Wire.read() << 8) | Wire.read());
  Wire.read(); Wire.read(); // TEMP_OUT
  int16_t rawGx = (int16_t)((Wire.read() << 8) | Wire.read());
  int16_t rawGy = (int16_t)((Wire.read() << 8) | Wire.read());
  int16_t rawGz = (int16_t)((Wire.read() << 8) | Wire.read());

  // Scale for +-8G (4096 LSB/g -> m/s^2) and +-500 deg/s (65.5 LSB/(deg/s))
  axOut = ((float)rawAx / 4096.0f) * 9.80665f;
  ayOut = ((float)rawAy / 4096.0f) * 9.80665f;
  azOut = ((float)rawAz / 4096.0f) * 9.80665f;
  gxOut = (float)rawGx / 65.5f;
  gyOut = (float)rawGy / 65.5f;
  gzOut = (float)rawGz / 65.5f;

  return !(rawAx == 0 && rawAy == 0 && rawAz == 0 && rawGx == 0 && rawGy == 0 && rawGz == 0);
}

bool checkMpuPresent() {
  Wire.beginTransmission(MPU6050_I2C_ADDR);
  return (Wire.endTransmission() == 0);
}

bool initMpuSensor() {
  if (!checkMpuPresent()) {
    Serial.println(F("[MPU6050 ERROR] Sensor not detected at I2C address 0x68 (check D2=SDA, D1=SCL, 3V3, GND, AD0=GND)."));
    return false;
  }
  uint8_t whoAmI = readMpuRegister(0x75);
  writeMpuRegister(0x6B, 0x00);  // Explicitly wake MPU6050 (clear SLEEP bit in PWR_MGMT_1)
  delay(50);

  if (!mpu.begin(MPU6050_I2C_ADDR, &Wire)) {
    Serial.printf("[MPU6050 WARN] Adafruit_MPU6050::begin failed (WHO_AM_I=0x%02X); using direct I2C register config.\n", whoAmI);
    writeMpuRegister(0x6B, 0x00);  // Wake
    writeMpuRegister(0x1C, 0x10);  // ACCEL_CONFIG: +-8G
    writeMpuRegister(0x1B, 0x08);  // GYRO_CONFIG: +-500 deg/s
    writeMpuRegister(0x1A, 0x04);  // DLPF: ~21Hz
    return true;
  }
  mpu.enableSleep(false);
  mpu.setAccelerometerRange(MPU6050_RANGE_8_G);
  mpu.setGyroRange(MPU6050_RANGE_500_DEG);
  mpu.setFilterBandwidth(MPU6050_BAND_21_HZ);
  Serial.printf("[MPU6050] Initialized at 0x68 (WHO_AM_I=0x%02X, PWR_MGMT_1=0x%02X, Accel +-8G, Gyro +-500 deg/s).\n",
                whoAmI, readMpuRegister(0x6B));
  return true;
}


void maintainWiFi() {
  if (WiFi.status() == WL_CONNECTED) {
    return;
  }

  unsigned long now = millis();

  if (now - lastWifiRetryMs >= WIFI_RETRY_INTERVAL) {
    lastWifiRetryMs = now;

    Serial.println(F("[WIFI] Connection lost. Retrying..."));

    WiFi.begin(WIFI_SSID, WIFI_PASS);

    Serial.print(F("[WIFI] Status: "));
    Serial.println(WiFi.status());
  }
}


const char* updateMotionClassWithHysteresis(float gyroMagDegS, bool sensorOk) {
  if (!sensorOk) {
    return "CRITICAL";
  }
  if (strcmp(currentMotionClass, "LOW") == 0) {
    if (gyroMagDegS > GYRO_MED_TO_HIGH_DEG_S) {
      currentMotionClass = "HIGH";
    } else if (gyroMagDegS > GYRO_LOW_TO_MED_DEG_S) {
      currentMotionClass = "MEDIUM";
    }
  } else if (strcmp(currentMotionClass, "MEDIUM") == 0) {
    if (gyroMagDegS > GYRO_MED_TO_HIGH_DEG_S) {
      currentMotionClass = "HIGH";
    } else if (gyroMagDegS < (GYRO_LOW_TO_MED_DEG_S - GYRO_HYSTERESIS_DEG_S)) {
      currentMotionClass = "LOW";
    }
  } else { // HIGH
    if (gyroMagDegS < (GYRO_LOW_TO_MED_DEG_S - GYRO_HYSTERESIS_DEG_S)) {
      currentMotionClass = "LOW";
    } else if (gyroMagDegS < (GYRO_MED_TO_HIGH_DEG_S - GYRO_HYSTERESIS_DEG_S)) {
      currentMotionClass = "MEDIUM";
    }
  }
  return currentMotionClass;
}

int postJsonWithRetry(const char* payload) {
  if (WiFi.status() != WL_CONNECTED) {
    return -1;
  }
  char url[128];
  snprintf(url, sizeof(url), "http://%s:%u/ingest", BRIDGE_HOST_IP, BRIDGE_HTTP_PORT);

  int lastCode = -1;
  Serial.print(F("[NET] ESP IP: "));
Serial.println(WiFi.localIP());

Serial.print(F("[NET] Gateway: "));
Serial.println(WiFi.gatewayIP());

Serial.print(F("[NET] Bridge IP: "));
Serial.println(BRIDGE_HOST_IP);

WiFiClient diagnosticClient;
Serial.print(F("[TCP] Testing bridge port 8080: "));

if (diagnosticClient.connect(BRIDGE_HOST_IP, BRIDGE_HTTP_PORT)) {
    Serial.println(F("CONNECTED"));
    diagnosticClient.stop();
} else {
    Serial.println(F("FAILED"));
}
  for (uint8_t attempt = 0; attempt <= HTTP_MAX_RETRIES; attempt++) {
    WiFiClient client;
    HTTPClient http;
    http.setTimeout(5000);
    if (http.begin(client, url)) {
      http.addHeader("Content-Type", "application/json");
      lastCode = http.POST((const uint8_t*)payload, strlen(payload));
      if (lastCode < 0) {
        Serial.printf("[HTTP ERROR] attempt=%u code=%d (%s) url=%s\n",
                      attempt + 1, lastCode, http.errorToString(lastCode).c_str(), url);
      }
      http.end();
      if (lastCode >= 200 && lastCode < 300) {
        return lastCode;
      }
      // Do not retry 4xx validation/security rejections with the same payload
      if (lastCode >= 400 && lastCode < 500) {
        return lastCode;
      }
    } else {
      Serial.printf("[HTTP ERROR] http.begin() failed for %s\n", url);
    }
    if (attempt < HTTP_MAX_RETRIES) {
      delay(HTTP_RETRY_DELAY_MS);
    }
  }
  return lastCode;
}

// ==============================================================================
// Setup & Main Loop
// ==============================================================================

void setup() {
  Serial.begin(BAUDRATE);
  delay(500);

  // Initialize I2C on NodeMCU D2 (GPIO4 = SDA) and D1 (GPIO5 = SCL)
  Wire.begin(D2, D1);
  Wire.setClock(100000);
  sequenceNumber = initMonotonicSequenceBase();
  mpuInitialized = initMpuSensor();

  Serial.println(F("{\"system\":\"QERIS_NODE\",\"status\":\"BOOT\",\"device_id\":\"" DEVICE_ID "\",\"mode\":\"PQC_LEVEL_3\"}"));

  WiFi.mode(WIFI_STA);
  WiFi.begin(WIFI_SSID, WIFI_PASS);
  Serial.print(F("[WIFI] Connecting to "));
  Serial.println(WIFI_SSID);

  unsigned long waitStart = millis();
  while (WiFi.status() != WL_CONNECTED && (millis() - waitStart) < 8000) {
    delay(250);
    Serial.print('.');
  }
  Serial.println();
  if (WiFi.status() == WL_CONNECTED) {
    Serial.print(F("[WIFI] Connected. Assigned IP: "));
    Serial.println(WiFi.localIP());
  } else {
    Serial.println(F("[WIFI] Initial connection pending; will retry in loop."));
  }
}

void loop() {
  unsigned long currentMillis = millis();

  if (!isWarmedUp && currentMillis >= WARMUP_DURATION_MS) {
    isWarmedUp = true;
  }

  maintainWiFi();

  if (currentMillis - lastSampleTimeMs >= SAMPLING_INTERVAL_MS) {
    lastSampleTimeMs = currentMillis;
    sequenceNumber++;

    // Re-verify I2C presence; attempt recovery if previously disconnected
    bool sensorOk = checkMpuPresent();
    if (sensorOk && !mpuInitialized) {
      mpuInitialized = initMpuSensor();
    }
    if (!sensorOk) {
      mpuInitialized = false;
    }

    float ax = 0.0f, ay = 0.0f, az = 0.0f;
    float gx = 0.0f, gy = 0.0f, gz = 0.0f;
    float accelMag = 0.0f;
    float gyroMag = 0.0f;
    const char* sensorStatus = "DISCONNECTED_OR_FAULT";

    if (mpuInitialized && sensorOk) {
      float sumAx = 0.0f, sumAy = 0.0f, sumAz = 0.0f;
      float sumGx = 0.0f, sumGy = 0.0f, sumGz = 0.0f;
      uint8_t validReads = 0;
      for (uint8_t i = 0; i < AVG_SAMPLES; i++) {
        sensors_event_t a, g, temp;
        bool ok = mpu.getEvent(&a, &g, &temp);
        float sAx = a.acceleration.x;
        float sAy = a.acceleration.y;
        float sAz = a.acceleration.z;
        float sGx = g.gyro.x * RAD_TO_DEG_FACTOR;
        float sGy = g.gyro.y * RAD_TO_DEG_FACTOR;
        float sGz = g.gyro.z * RAD_TO_DEG_FACTOR;

        if (!ok || (sAx == 0.0f && sAy == 0.0f && sAz == 0.0f && sGx == 0.0f && sGy == 0.0f && sGz == 0.0f)) {
          ok = readMpuRawFallback(sAx, sAy, sAz, sGx, sGy, sGz);
        }
        if (ok) {
          sumAx += sAx;
          sumAy += sAy;
          sumAz += sAz;
          sumGx += sGx;
          sumGy += sGy;
          sumGz += sGz;
          validReads++;
        }
        delay(5);
      }

      if (validReads == 0) {
        sensorOk = false;
        sensorStatus = "I2C_READ_FAILED";
      } else {
        ax = sumAx / validReads;
        ay = sumAy / validReads;
        az = sumAz / validReads;
        gx = sumGx / validReads;
        gy = sumGy / validReads;
        gz = sumGz / validReads;

        if (isnan(ax) || isnan(ay) || isnan(az) || isnan(gx) || isnan(gy) || isnan(gz)) {
          sensorOk = false;
          sensorStatus = "INVALID_READING";
        } else {
          accelMag = sqrtf(ax * ax + ay * ay + az * az);
          gyroMag  = sqrtf(gx * gx + gy * gy + gz * gz);

          if (!filterInitialized) {
            filteredAccelMag = accelMag;
            filteredGyroMag  = gyroMag;
            filterInitialized = true;
          } else {
            filteredAccelMag = 0.7f * filteredAccelMag + 0.3f * accelMag;
            filteredGyroMag  = 0.7f * filteredGyroMag  + 0.3f * gyroMag;
          }

          sensorStatus = isWarmedUp ? "NOMINAL" : "WARMING_UP";
        }
      }
    }

    const char* motionClass = updateMotionClassWithHysteresis(filteredGyroMag, sensorOk);

    // Normalized 0-4095 motion index for bridge raw_adc field (NOT a physical ADC voltage)
    float clamped = filteredGyroMag;
    if (clamped < 0.0f) clamped = 0.0f;
    if (clamped > MOTION_INDEX_MAX_DEG_S) clamped = MOTION_INDEX_MAX_DEG_S;
    int normalizedMotionIndex = sensorOk ? (int)lroundf((clamped / MOTION_INDEX_MAX_DEG_S) * 4095.0f) : 4095;

    char jsonBuffer[640];
    int written = snprintf(
      jsonBuffer,
      sizeof(jsonBuffer),
      "{\"device_id\":\"%s\",\"flow_id\":\"%s\",\"sensor_type\":\"%s\","
      "\"raw_adc\":%d,\"voltage\":0.000,\"unit\":\"deg/s\","
      "\"ax\":%.3f,\"ay\":%.3f,\"az\":%.3f,"
      "\"gx\":%.3f,\"gy\":%.3f,\"gz\":%.3f,"
      "\"accel_mag\":%.3f,\"gyro_mag\":%.3f,"
      "\"motion_index\":%d,\"motion_class\":\"%s\","
      "\"raw_adc_meaning\":\"normalized_motion_index_0_4095\","
      "\"sequence\":%lu,\"timestamp_ms\":%lu,\"status\":\"%s\",\"warmed_up\":%s}",
      DEVICE_ID,
      FLOW_ID,
      SENSOR_TYPE,
      normalizedMotionIndex,
      ax, ay, az,
      gx, gy, gz,
      filteredAccelMag,
      filteredGyroMag,
      normalizedMotionIndex,
      motionClass,
      sequenceNumber,
      currentMillis,
      sensorStatus,
      isWarmedUp ? "true" : "false"
    );

    if (written <= 0 || written >= (int)sizeof(jsonBuffer)) {
      Serial.println(F("[ERROR] JSON buffer overflow prevented; skipping frame."));
      return;
    }

    int httpCode = postJsonWithRetry(jsonBuffer);

    Serial.printf(
      "[QERIS] dev=%s flow=%s wifi=%s mpu=%s a=(%.2f,%.2f,%.2f) g=(%.2f,%.2f,%.2f) "
      "gyro_mag=%.2f idx=%d class=%s http=%d\n",
      DEVICE_ID,
      FLOW_ID,
      (WiFi.status() == WL_CONNECTED) ? "CONNECTED" : "DISCONNECTED",
      mpuInitialized ? "OK" : "ERR",
      ax, ay, az,
      gx, gy, gz,
      filteredGyroMag,
      normalizedMotionIndex,
      motionClass,
      httpCode
    );
    Serial.println(jsonBuffer);
  }
}
