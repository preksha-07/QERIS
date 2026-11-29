/*
 * ============================================================================
 * QERIS Project - Hardware Node Firmware
 * Target Microcontroller: Arduino Uno (ATmega328P @ 16 MHz, 2 KB SRAM)
 * Sensors Connected:
 *   1. MQ-2 Flammable Gas & Smoke Sensor  -> Analog Pin A0
 *   2. MQ-135 Air Quality Sensor          -> Analog Pin A1
 *   3. MPU-6050 6-Axis Motion & Gyroscope -> I2C (SDA -> A4, SCL -> A5)
 *
 * Transmits real-time structured JSON telemetry packets over Serial (115200 baud).
 * Monitored by QERIS S4 Gateway with Post-Quantum Policy & Bandwidth Enforcement.
 * ============================================================================
 */

#include <Wire.h>

// --- Pin Definitions ---
const int PIN_MQ2   = A0;  // MQ2 Analog In
const int PIN_MQ135 = A1;  // MQ135 Analog In
const int MPU_ADDR  = 0x68; // MPU-6050 I2C Address

// --- Constants & Calibration ---
const float RL_VALUE_MQ2   = 5.0;  // Load resistance on MQ2 board in kOhms
const float RL_VALUE_MQ135 = 10.0; // Load resistance on MQ135 board in kOhms
const float VCC_VOLTAGE    = 5.0;  // 5V Arduino Uno supply

// Packet sequence counter
unsigned long packet_sequence = 0;

// Function to measure actual remaining free SRAM on the ATmega328P
int getFreeRam() {
  extern int __heap_start, *__brkval;
  int v;
  return (int) &v - (__brkval == 0 ? (int) &__heap_start : (int) __brkval);
}

void setup() {
  // Initialize Serial at high speed for minimum latency
  Serial.begin(115200);
  while (!Serial) {
    ; // Wait for serial port to connect (needed for native USB)
  }

  // Initialize I2C communication for MPU-6050
  Wire.begin();
  Wire.beginTransmission(MPU_ADDR);
  Wire.write(0x6B); // PWR_MGMT_1 register
  Wire.write(0);    // Wake up MPU-6050 (clear sleep bit)
  Wire.endTransmission(true);

  // Configure analog pins
  pinMode(PIN_MQ2, INPUT);
  pinMode(PIN_MQ135, INPUT);

  // Send boot notification packet
  Serial.println(F("{\"event\":\"BOOT\",\"node\":\"ARDUINO_UNO_NODE_01\",\"mcu\":\"ATmega328P\",\"sram_total\":2048,\"status\":\"READY\"}"));
  delay(1000);
}

void loop() {
  packet_sequence++;
  unsigned long now = millis();

  // --- 1. Read MQ-2 Sensor (Smoke / Flammable Gas) ---
  int raw_mq2 = analogRead(PIN_MQ2);
  float v_mq2 = (raw_mq2 / 1023.0) * VCC_VOLTAGE;
  // Approximation formula for MQ2 Smoke PPM
  float mq2_ppm = (v_mq2 > 0.1) ? (pow(10, ((log10(v_mq2) - 0.45) / -0.38)) * 100.0) : 50.0;
  if (mq2_ppm < 50.0) mq2_ppm = 50.0 + (raw_mq2 * 0.2);

  // --- 2. Read MQ-135 Sensor (Air Quality / CO2 / Toxic Gases) ---
  int raw_mq135 = analogRead(PIN_MQ135);
  float v_mq135 = (raw_mq135 / 1023.0) * VCC_VOLTAGE;
  // Approximation formula for MQ135 Air Quality / CO2 PPM
  float mq135_ppm = (v_mq135 > 0.1) ? (pow(10, ((log10(v_mq135) - 0.38) / -0.32)) * 50.0) : 35.0;
  if (mq135_ppm < 30.0) mq135_ppm = 30.0 + (raw_mq135 * 0.15);

  // --- 3. Read MPU-6050 (Accelerometer, Gyroscope & Temperature) ---
  Wire.beginTransmission(MPU_ADDR);
  Wire.write(0x3B); // Starting register for accelerometer readings (ACCEL_XOUT_H)
  Wire.endTransmission(false);
  Wire.requestFrom(MPU_ADDR, 14, true); // Request 14 bytes

  int16_t AcX = 0, AcY = 0, AcZ = 0, Tmp = 0, GyX = 0, GyY = 0, GyZ = 0;
  if (Wire.available() >= 14) {
    AcX = Wire.read() << 8 | Wire.read();
    AcY = Wire.read() << 8 | Wire.read();
    AcZ = Wire.read() << 8 | Wire.read();
    Tmp = Wire.read() << 8 | Wire.read();
    GyX = Wire.read() << 8 | Wire.read();
    GyY = Wire.read() << 8 | Wire.read();
    GyZ = Wire.read() << 8 | Wire.read();
  }

  // Convert raw 16-bit counts to physical units
  // Accelerometer default range: +/- 2g (sensitivity 16384 LSB/g)
  float ax = AcX / 16384.0;
  float ay = AcY / 16384.0;
  float az = AcZ / 16384.0;

  // Temperature formula: T (degC) = (RAW / 340.0) + 36.53
  float temp_c = (Tmp / 340.0) + 36.53;

  // Gyroscope default range: +/- 250 deg/s (sensitivity 131 LSB/(deg/s))
  float gx = GyX / 131.0;
  float gy = GyY / 131.0;
  float gz = GyZ / 131.0;

  // Compute total vibration magnitude
  float total_g = sqrt(ax * ax + ay * ay + az * az);

  // Read instantaneous free SRAM
  int free_ram = getFreeRam();

  // --- 4. Transmit Structured JSON Telemetry Packet ---
  Serial.print(F("{\"node\":\"ARDUINO_UNO_NODE_01\",\"seq\":"));
  Serial.print(packet_sequence);
  Serial.print(F(",\"uptime_ms\":"));
  Serial.print(now);
  Serial.print(F(",\"sram_free\":"));
  Serial.print(free_ram);
  
  // MQ2 Gas payload
  Serial.print(F(",\"mq2\":{\"raw\":"));
  Serial.print(raw_mq2);
  Serial.print(F(",\"ppm\":"));
  Serial.print(mq2_ppm, 1);
  Serial.print(F("}"));

  // MQ135 Air Quality payload
  Serial.print(F(",\"mq135\":{\"raw\":"));
  Serial.print(raw_mq135);
  Serial.print(F(",\"ppm\":"));
  Serial.print(mq135_ppm, 1);
  Serial.print(F("}"));

  // MPU6050 Motion payload
  Serial.print(F(",\"mpu6050\":{\"ax\":"));
  Serial.print(ax, 2);
  Serial.print(F(",\"ay\":"));
  Serial.print(ay, 2);
  Serial.print(F(",\"az\":"));
  Serial.print(az, 2);
  Serial.print(F(",\"total_g\":"));
  Serial.print(total_g, 2);
  Serial.print(F(",\"gx\":"));
  Serial.print(gx, 1);
  Serial.print(F(",\"gy\":"));
  Serial.print(gy, 1);
  Serial.print(F(",\"gz\":"));
  Serial.print(gz, 1);
  Serial.print(F(",\"temp\":"));
  Serial.print(temp_c, 1);
  Serial.print(F("}"));

  Serial.println(F("}"));

  // Transmission interval (e.g. 500ms = 2 Hz sampling rate)
  delay(500);
}
