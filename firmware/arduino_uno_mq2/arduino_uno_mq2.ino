/*
 * ==============================================================================
 * QERIS IoT Testbed Node 1: Arduino Uno R3 + Dual MQ-2 & MQ-135 Gas Sensors
 * ==============================================================================
 * Project: QERIS (Post-Quantum Migration Gateway for Heterogeneous IoT)
 * Hardware: Arduino Uno R3 (ATmega328P - 8-bit AVR, 16 MHz, 2 KB SRAM, 32 KB Flash)
 * Sensors:
 *   - MQ-2 Gas & Smoke Analog Output (Logical Device: arduino_mq2_01, HYBRID)
 *   - MQ-135 Air-Quality Analog Output (Logical Device: esp32_mq135_01, CLASSICAL)
 *
 * Cryptographic Architecture Note:
 *   Due to ATmega328P strict 2 KB SRAM limitations, ML-KEM and hybrid
 *   cryptography are NOT computed on this 8-bit MCU.
 *   The Arduino transmits separate structured newline-delimited JSON records
 *   for each logical sensor device over a single USB UART/Serial connection
 *   to the trusted Intermediate QERIS Sensor Bridge. The bridge performs
 *   independent session negotiation, key exchange, and authenticated
 *   AES-GCM encryption per logical device before gateway dispatch.
 *
 * Pin Connections:
 *   MQ-2   VCC  -> Arduino 5V    | MQ-135 VCC  -> Arduino 5V
 *   MQ-2   GND  -> Arduino GND   | MQ-135 GND  -> Arduino GND
 *   MQ-2   AOUT -> Arduino A0    | MQ-135 AOUT -> Arduino A1
 *
 * Features:
 *   - Configurable warm-up time (20s non-blocking software counter).
 *   - Moving average digital filtering (oversampling 16 reads + dummy mux settle).
 *   - Fault detection (ADC <= 5: disconnected/grounded; ADC >= 1018: saturated/shorted).
 *   - EEPROM-persisted boot_epoch and independent per-sensor monotonic sequence numbers.
 * ==============================================================================
 */

#include <Arduino.h>
#include <EEPROM.h>

#define SEQ_EEPROM_ADDR     0
#define SEQ_EEPROM_MAGIC    0x51455232UL  // "QER2"

// --- Configuration Constants ---
#define MQ2_SENSOR_PIN      A0
#define MQ2_DEVICE_ID       "arduino_mq2_01"
#define MQ2_FLOW_ID         "patient_telemetry"
#define MQ2_SENSOR_TYPE     "MQ-2"

#define MQ135_SENSOR_PIN    A1
#define MQ135_DEVICE_ID     "esp32_mq135_01"
#define MQ135_FLOW_ID       "temperature_01"
#define MQ135_SENSOR_TYPE   "MQ-135"

#define BAUDRATE            115200

// Timing & Sampling
const unsigned long SAMPLING_INTERVAL_MS = 2000;    // 0.5 Hz reporting rate
const unsigned long WARMUP_DURATION_MS   = 20000;   // 20s initial stabilization
const uint8_t       OVERSAMPLING_SAMPLES = 16;      // Number of ADC samples averaged

// Fault Thresholds (10-bit ADC: 0 - 1023)
const int ADC_FAULT_DISCONNECTED = 5;
const int ADC_FAULT_SATURATED    = 1018;

// --- State Variables ---
unsigned long lastSampleTimeMs    = 0;
unsigned long bootEpoch           = 1;
unsigned long mq2SequenceNumber   = 0;
unsigned long mq135SequenceNumber = 0;
bool          isWarmedUp          = false;

void initMonotonicSequenceBase() {
  uint32_t magic = 0;
  uint32_t epoch = 0;
  EEPROM.get(SEQ_EEPROM_ADDR, magic);
  EEPROM.get(SEQ_EEPROM_ADDR + sizeof(uint32_t), epoch);
  if (magic != SEQ_EEPROM_MAGIC || epoch > 1000000UL) {
    epoch = 1;
  } else {
    epoch += 1;
  }
  EEPROM.put(SEQ_EEPROM_ADDR, (uint32_t)SEQ_EEPROM_MAGIC);
  EEPROM.put(SEQ_EEPROM_ADDR + sizeof(uint32_t), epoch);
  bootEpoch = epoch;
  mq2SequenceNumber = bootEpoch * 100UL;
  mq135SequenceNumber = bootEpoch * 100UL;
}

/**
 * Perform multi-sample burst reading and averaging to suppress high-frequency analog noise.
 * Includes a dummy read after switching analog multiplexer channels to prevent crosstalk.
 */
int readAveragedADC(uint8_t pin, uint8_t samples) {
  (void)analogRead(pin);
  delayMicroseconds(250);
  long sum = 0;
  for (uint8_t i = 0; i < samples; i++) {
    sum += analogRead(pin);
    delayMicroseconds(250); // Short settle time between successive ADC conversions
  }
  return (int)(sum / samples);
}

const char* evaluateSensorStatus(int rawADC, bool warmedUp) {
  if (rawADC <= ADC_FAULT_DISCONNECTED) {
    return "DISCONNECTED_OR_LOW";
  }
  if (rawADC >= ADC_FAULT_SATURATED) {
    return "SATURATED_OR_SHORT";
  }
  if (!warmedUp) {
    return "WARMING_UP";
  }
  return "NOMINAL";
}

void emitTelemetryJson(
  const __FlashStringHelper* deviceId,
  const __FlashStringHelper* flowId,
  const __FlashStringHelper* sensorType,
  int rawADC,
  float voltage,
  unsigned long sequenceNumber,
  unsigned long currentMillis,
  const char* sensorStatus,
  bool warmedUp
) {
  Serial.print(F("{\"device_id\":\""));
  Serial.print(deviceId);
  Serial.print(F("\",\"flow_id\":\""));
  Serial.print(flowId);
  Serial.print(F("\",\"sensor_type\":\""));
  Serial.print(sensorType);
  Serial.print(F("\",\"raw_adc\":"));
  Serial.print(rawADC);
  Serial.print(F(",\"voltage\":"));
  Serial.print(voltage, 3);
  Serial.print(F(",\"unit\":\"V\",\"boot_epoch\":"));
  Serial.print(bootEpoch);
  Serial.print(F(",\"sequence\":"));
  Serial.print(sequenceNumber);
  Serial.print(F(",\"timestamp_ms\":"));
  Serial.print(currentMillis);
  Serial.print(F(",\"status\":\""));
  Serial.print(sensorStatus);
  Serial.print(F("\",\"warmed_up\":"));
  Serial.print(warmedUp ? F("true") : F("false"));
  Serial.println(F("}"));
}

void setup() {
  Serial.begin(BAUDRATE);
  while (!Serial && millis() < 3000) {
    ; // Wait up to 3s for native USB connection on boards like Leonardo/Micro if applicable
  }

  pinMode(MQ2_SENSOR_PIN, INPUT);
  pinMode(MQ135_SENSOR_PIN, INPUT);
  initMonotonicSequenceBase();

  // Initial boot banners on Serial for both logical devices
  Serial.println(F("{\"system\":\"QERIS_NODE\",\"status\":\"BOOT\",\"device_id\":\"" MQ2_DEVICE_ID "\",\"mode\":\"HYBRID_LEVEL_2\"}"));
  Serial.println(F("{\"system\":\"QERIS_NODE\",\"status\":\"BOOT\",\"device_id\":\"" MQ135_DEVICE_ID "\",\"mode\":\"CLASSICAL_LEVEL_1\"}"));
}

void loop() {
  unsigned long currentMillis = millis();

  // Evaluate warm-up status
  if (!isWarmedUp && (currentMillis >= WARMUP_DURATION_MS)) {
    isWarmedUp = true;
  }

  // Periodic sensor reading interval for both MQ-2 and MQ-135
  if (currentMillis - lastSampleTimeMs >= SAMPLING_INTERVAL_MS) {
    lastSampleTimeMs = currentMillis;

    // 1. Acquire and emit MQ-2 (Logical device: arduino_mq2_01, HYBRID)
    mq2SequenceNumber++;
    int mq2RawADC = readAveragedADC(MQ2_SENSOR_PIN, OVERSAMPLING_SAMPLES);
    float mq2Voltage = (float)mq2RawADC * (5.0f / 1023.0f);
    const char* mq2Status = evaluateSensorStatus(mq2RawADC, isWarmedUp);
    emitTelemetryJson(
      F(MQ2_DEVICE_ID),
      F(MQ2_FLOW_ID),
      F(MQ2_SENSOR_TYPE),
      mq2RawADC,
      mq2Voltage,
      mq2SequenceNumber,
      currentMillis,
      mq2Status,
      isWarmedUp
    );

    // 2. Acquire and emit MQ-135 (Logical device: esp32_mq135_01, CLASSICAL)
    mq135SequenceNumber++;
    int mq135RawADC = readAveragedADC(MQ135_SENSOR_PIN, OVERSAMPLING_SAMPLES);
    float mq135Voltage = (float)mq135RawADC * (5.0f / 1023.0f);
    const char* mq135Status = evaluateSensorStatus(mq135RawADC, isWarmedUp);
    emitTelemetryJson(
      F(MQ135_DEVICE_ID),
      F(MQ135_FLOW_ID),
      F(MQ135_SENSOR_TYPE),
      mq135RawADC,
      mq135Voltage,
      mq135SequenceNumber,
      currentMillis,
      mq135Status,
      isWarmedUp
    );
  }
}
