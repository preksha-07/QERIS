"""
================================================================================
QERIS S4: Multi-Board Post-Quantum IoT Testbed (Standalone Hub)
================================================================================
Author: Student 4 (Data Science, Statistics, Evaluation & UI Lead)
Project: Sensitivity-Aware and Failure-Resilient Post-Quantum Migration Gateway

Hardware Stack:
- Board 1: ESP32 Node 1 -> Dedicated to CLASSICAL encryption (Level 1)
- Board 2: Arduino Uno  -> Dedicated to HYBRID encryption (Level 2, 2KB SRAM)
- Board 3: ESP32 Node 2 -> Dedicated to PQC encryption (Level 3, ML-KEM-512)

Each board has 3 sensors connected:
  1. MQ-2 Flammable Gas / Smoke Sensor (Pin A0 / GPIO 34)
  2. MQ-135 Air Quality Sensor (Pin A1 / GPIO 35)
  3. MPU-6050 6-Axis Motion IMU (I2C 0x68)
Total: 9 sensor streams across 3 heterogeneous boards.

Encryption Hierarchy:
  CLASSICAL (Level 1) < HYBRID (Level 2) < PQC (Level 3)

Out-of-Range Security Rule:
If any sensor reading goes out of range (gas leak, toxic spike, motion shock),
it immediately elevates sensitivity and tries to get the highest encryption level (PQC Level 3).
If the board is set to a lower level (Classical or Hybrid), transmission is REJECTED with
an explicit error message stating that the data is trying to get the highest encryption level
and is not able to because its board is set to a lower level.

Usage:
    python3 s4_standalone.py                # Runs the multi-board UI on port 8080
    python3 s4_standalone.py --port 8000     # Custom port
    python3 s4_standalone.py --test          # Runs automated self-tests
    python3 s4_standalone.py --export-ino    # Exports the Arduino Uno sketch
================================================================================
"""
from __future__ import annotations

import argparse
import json
import math
import os
import random
import sqlite3
import sys
import tempfile
import time
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Dict, List, Optional, Tuple

try:
    import uvicorn
    from fastapi import FastAPI, HTTPException, Query, Request
    from fastapi.middleware.cors import CORSMiddleware
    from fastapi.responses import HTMLResponse, JSONResponse
    from pydantic import BaseModel
except ImportError:
    print("[!] FastAPI and Uvicorn are required. Install via: pip install fastapi uvicorn")
    sys.exit(1)


ENCRYPTION_ORDER: Dict[str, int] = {
    "CLASSICAL": 1,
    "HYBRID": 2,
    "PQC": 3,
}

LEVEL_TO_MODE = {1: "CLASSICAL", 2: "HYBRID", 3: "PQC"}

CRYPTO_WIRE_OVERHEAD = {
    "CLASSICAL": 240,
    "HYBRID": 1150,
    "PQC": 1820,
}

DEFAULT_DB_FILE = Path(__file__).resolve().parent / "sensor_telemetry.db"


# ==============================================================================
# 1. Multi-Board SQLite Database & Storage Manager
# ==============================================================================
class StandaloneSensorDatabase:
    """SQLite persistence for 3 boards and 9 sensor streams."""

    def __init__(self, db_path: Optional[Path | str] = None):
        self.db_path = Path(db_path) if db_path else DEFAULT_DB_FILE
        self.db_path.parent.mkdir(parents=True, exist_ok=True)
        self.init_db()

    def get_connection(self) -> sqlite3.Connection:
        conn = sqlite3.connect(str(self.db_path))
        conn.row_factory = sqlite3.Row
        conn.execute("PRAGMA foreign_keys = ON;")
        return conn

    def init_db(self) -> None:
        with self.get_connection() as conn:
            cursor = conn.cursor()
            # Check schema compatibility and recreate if outdated
            try:
                cursor.execute('SELECT assigned_mode FROM hardware_nodes LIMIT 1')
            except sqlite3.OperationalError:
                cursor.execute('DROP TABLE IF EXISTS hardware_nodes')
                cursor.execute('DROP TABLE IF EXISTS sensors')
                cursor.execute('DROP TABLE IF EXISTS telemetry_records')
                cursor.execute('DROP TABLE IF EXISTS security_alerts')
            cursor.execute("""
                CREATE TABLE IF NOT EXISTS hardware_nodes (
                    device_id TEXT PRIMARY KEY,
                    board_name TEXT NOT NULL,
                    mcu TEXT NOT NULL,
                    clock_speed_mhz REAL NOT NULL,
                    sram_bytes INTEGER NOT NULL,
                    assigned_mode TEXT NOT NULL,
                    encryption_level INTEGER NOT NULL,
                    is_connected INTEGER DEFAULT 1,
                    created_at TEXT NOT NULL
                );
            """)
            cursor.execute("""
                CREATE TABLE IF NOT EXISTS sensors (
                    sensor_id TEXT PRIMARY KEY,
                    name TEXT NOT NULL,
                    sensor_type TEXT NOT NULL,
                    device_id TEXT NOT NULL,
                    pin_interface TEXT NOT NULL,
                    primary_metric TEXT NOT NULL,
                    unit TEXT NOT NULL,
                    normal_threshold REAL NOT NULL,
                    flow_id TEXT NOT NULL,
                    status TEXT NOT NULL,
                    FOREIGN KEY (device_id) REFERENCES hardware_nodes(device_id)
                );
            """)
            cursor.execute("""
                CREATE TABLE IF NOT EXISTS telemetry_records (
                    id INTEGER PRIMARY KEY AUTOINCREMENT,
                    timestamp TEXT NOT NULL,
                    sensor_id TEXT NOT NULL,
                    device_id TEXT NOT NULL,
                    metric_name TEXT NOT NULL,
                    primary_val REAL NOT NULL,
                    is_out_of_range INTEGER NOT NULL,
                    required_level INTEGER NOT NULL,
                    board_level INTEGER NOT NULL,
                    raw_data_json TEXT NOT NULL,
                    encryption_mode TEXT NOT NULL,
                    wire_overhead_bytes INTEGER NOT NULL,
                    latency_ms REAL NOT NULL,
                    status TEXT NOT NULL,
                    FOREIGN KEY (sensor_id) REFERENCES sensors(sensor_id),
                    FOREIGN KEY (device_id) REFERENCES hardware_nodes(device_id)
                );
            """)
            cursor.execute("""
                CREATE TABLE IF NOT EXISTS security_alerts (
                    id INTEGER PRIMARY KEY AUTOINCREMENT,
                    timestamp TEXT NOT NULL,
                    sensor_id TEXT NOT NULL,
                    device_id TEXT NOT NULL,
                    alert_type TEXT NOT NULL,
                    metric_val REAL NOT NULL,
                    required_mode TEXT NOT NULL,
                    board_mode TEXT NOT NULL,
                    error_message TEXT NOT NULL,
                    details_json TEXT NOT NULL,
                    FOREIGN KEY (sensor_id) REFERENCES sensors(sensor_id)
                );
            """)
            cursor.execute("CREATE INDEX IF NOT EXISTS idx_telemetry_sensor_ts ON telemetry_records(sensor_id, timestamp);")
            cursor.execute("CREATE INDEX IF NOT EXISTS idx_telemetry_device ON telemetry_records(device_id);")

            cursor.execute("SELECT COUNT(*) FROM hardware_nodes")
            if cursor.fetchone()[0] == 0:
                self._seed_heterogeneous_testbed(cursor)
            else:
                # Synchronize to physical hardware specification:
                # Level 1 ESP32 has MQ-2 (GPIO 35), Arduino has MPU-6050 (I2C A4/A5), Level 3 ESP32 has MQ-135 (GPIO 34)
                cursor.execute("""
                    DELETE FROM telemetry_records 
                    WHERE sensor_id NOT IN ('MQ2_CLASSICAL', 'MPU6050_HYBRID', 'MQ135_PQC');
                """)
                cursor.execute("""
                    DELETE FROM security_alerts 
                    WHERE sensor_id NOT IN ('MQ2_CLASSICAL', 'MPU6050_HYBRID', 'MQ135_PQC');
                """)
                cursor.execute("""
                    DELETE FROM sensors 
                    WHERE sensor_id NOT IN ('MQ2_CLASSICAL', 'MPU6050_HYBRID', 'MQ135_PQC');
                """)
                cursor.execute("""
                    UPDATE sensors SET 
                        device_id = 'ESP32_CLASSICAL',
                        pin_interface = 'GPIO 35 (A0)',
                        name = 'MQ-2 Gas Sensor (CLASSICAL ESP32)',
                        sensor_type = 'GAS_FLAMMABLE',
                        primary_metric = 'smoke_ppm',
                        unit = 'PPM',
                        normal_threshold = 350.0
                    WHERE sensor_id = 'MQ2_CLASSICAL';
                """)
                cursor.execute("""
                    UPDATE sensors SET 
                        device_id = 'ARDUINO_UNO_HYBRID',
                        pin_interface = 'I2C 0x68 (SDA A4 / SCL A5)',
                        name = 'MPU-6050 Gyroscope & Motion IMU (HYBRID Arduino)',
                        sensor_type = 'GYROSCOPE_6DOF',
                        primary_metric = 'vibration_g',
                        unit = 'g',
                        normal_threshold = 1.40
                    WHERE sensor_id = 'MPU6050_HYBRID';
                """)
                cursor.execute("""
                    UPDATE sensors SET 
                        device_id = 'ESP32_PQC',
                        pin_interface = 'GPIO 34 (A0)',
                        name = 'MQ-135 Air Quality Sensor (PQC ESP32)',
                        sensor_type = 'AIR_QUALITY',
                        primary_metric = 'aqi_ppm',
                        unit = 'PPM',
                        normal_threshold = 180.0
                    WHERE sensor_id = 'MQ135_PQC';
                """)
                cursor.execute("SELECT COUNT(*) FROM sensors WHERE sensor_id = 'MQ135_PQC'")
                if cursor.fetchone()[0] == 0:
                    cursor.execute("""
                        INSERT OR REPLACE INTO sensors VALUES (
                            'MQ135_PQC', 'MQ-135 Air Quality Sensor (PQC ESP32)', 'AIR_QUALITY',
                            'ESP32_PQC', 'GPIO 34 (A0)', 'aqi_ppm', 'PPM', 180.0, 'flow_air_pqc', 'ACTIVE'
                        );
                    """)
                cursor.execute("SELECT COUNT(*) FROM sensors")
                if cursor.fetchone()[0] < 3:
                    cursor.execute("DELETE FROM sensors;")
                    cursor.execute("DELETE FROM hardware_nodes;")
                    self._seed_heterogeneous_testbed(cursor)
            conn.commit()

    def _seed_heterogeneous_testbed(self, cursor: sqlite3.Cursor) -> None:
        now = datetime.now(timezone.utc).isoformat()
        cursor.execute("""
            INSERT INTO hardware_nodes VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)
        """, ("ESP32_CLASSICAL", "ESP32 DevKit V1 (Node 1)", "Xtensa Dual-Core 32-bit", 240.0, 520000, "CLASSICAL", 1, 1, now))
        cursor.execute("""
            INSERT INTO hardware_nodes VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)
        """, ("ARDUINO_UNO_HYBRID", "Arduino Uno Rev3", "ATmega328P 8-bit AVR", 16.0, 2048, "HYBRID", 2, 1, now))
        cursor.execute("""
            INSERT INTO hardware_nodes VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)
        """, ("ESP32_PQC", "ESP32 DevKit V1 (Node 2)", "Xtensa Dual-Core 32-bit", 240.0, 520000, "PQC", 3, 1, now))

        sensor_configs = [
            ("MQ2_CLASSICAL", "MQ-2 Gas Sensor (CLASSICAL ESP32)", "GAS_FLAMMABLE", "ESP32_CLASSICAL", "GPIO 35 (A0)", "smoke_ppm", "PPM", 350.0, "flow_gas_classical"),
            ("MPU6050_HYBRID", "MPU-6050 Gyroscope & Motion IMU (HYBRID Arduino)", "GYROSCOPE_6DOF", "ARDUINO_UNO_HYBRID", "I2C 0x68 (SDA A4 / SCL A5)", "vibration_g", "g", 1.40, "flow_gyro_hybrid"),
            ("MQ135_PQC", "MQ-135 Air Quality Sensor (PQC ESP32)", "AIR_QUALITY", "ESP32_PQC", "GPIO 34 (A0)", "aqi_ppm", "PPM", 180.0, "flow_air_pqc"),
        ]
        for s_id, s_name, s_type, dev_id, pin, metric, unit, thresh, flow in sensor_configs:
            cursor.execute("""
                INSERT INTO sensors VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
            """, (s_id, s_name, s_type, dev_id, pin, metric, unit, thresh, flow, "ACTIVE"))

    def insert_telemetry(self, sensor_id: str, device_id: str, metric_name: str, primary_val: float, is_out_of_range: bool, required_level: int, board_level: int, raw_data: Dict[str, Any], encryption_mode: str, wire_overhead_bytes: int, latency_ms: float, status: str, timestamp: Optional[str] = None) -> int:
        ts = timestamp or datetime.now(timezone.utc).isoformat()
        with self.get_connection() as conn:
            cursor = conn.cursor()
            cursor.execute("""
                INSERT INTO telemetry_records (
                    timestamp, sensor_id, device_id, metric_name, primary_val,
                    is_out_of_range, required_level, board_level, raw_data_json,
                    encryption_mode, wire_overhead_bytes, latency_ms, status
                ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
            """, (
                ts, sensor_id, device_id, metric_name, primary_val,
                1 if is_out_of_range else 0, required_level, board_level,
                json.dumps(raw_data), encryption_mode, wire_overhead_bytes,
                latency_ms, status
            ))
            conn.commit()
            return cursor.lastrowid

    def insert_alert(self, sensor_id: str, device_id: str, alert_type: str, metric_val: float, required_mode: str, board_mode: str, error_message: str, details: Dict[str, Any], timestamp: Optional[str] = None) -> int:
        ts = timestamp or datetime.now(timezone.utc).isoformat()
        with self.get_connection() as conn:
            cursor = conn.cursor()
            cursor.execute("""
                INSERT INTO security_alerts (
                    timestamp, sensor_id, device_id, alert_type, metric_val,
                    required_mode, board_mode, error_message, details_json
                ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)
            """, (
                ts, sensor_id, device_id, alert_type, metric_val,
                required_mode, board_mode, error_message, json.dumps(details)
            ))
            conn.commit()
            return cursor.lastrowid

    def get_boards(self) -> List[Dict[str, Any]]:
        with self.get_connection() as conn:
            cursor = conn.cursor()
            cursor.execute("SELECT * FROM hardware_nodes ORDER BY encryption_level ASC")
            return [dict(r) for r in cursor.fetchall()]

    def get_sensors(self, device_id: Optional[str] = None) -> List[Dict[str, Any]]:
        with self.get_connection() as conn:
            cursor = conn.cursor()
            if device_id:
                cursor.execute("""
                    SELECT s.*, h.board_name, h.mcu, h.assigned_mode, h.encryption_level
                    FROM sensors s JOIN hardware_nodes h ON s.device_id = h.device_id
                    WHERE s.device_id = ?
                """, (device_id,))
            else:
                cursor.execute("""
                    SELECT s.*, h.board_name, h.mcu, h.assigned_mode, h.encryption_level
                    FROM sensors s JOIN hardware_nodes h ON s.device_id = h.device_id
                    ORDER BY h.encryption_level ASC, s.sensor_id ASC
                """)
            return [dict(r) for r in cursor.fetchall()]

    def get_sensor(self, sensor_id: str) -> Optional[Dict[str, Any]]:
        with self.get_connection() as conn:
            cursor = conn.cursor()
            cursor.execute("""
                SELECT s.*, h.board_name, h.mcu, h.assigned_mode, h.encryption_level
                FROM sensors s JOIN hardware_nodes h ON s.device_id = h.device_id
                WHERE s.sensor_id = ?
            """, (sensor_id,))
            row = cursor.fetchone()
            return dict(row) if row else None

    def get_recent_telemetry(self, limit: int = 50, device_id: Optional[str] = None) -> List[Dict[str, Any]]:
        with self.get_connection() as conn:
            cursor = conn.cursor()
            if device_id:
                cursor.execute("SELECT * FROM telemetry_records WHERE device_id = ? ORDER BY id DESC LIMIT ?", (device_id, limit))
            else:
                cursor.execute("SELECT * FROM telemetry_records ORDER BY id DESC LIMIT ?", (limit,))
            rows = cursor.fetchall()
            out = []
            for r in rows:
                d = dict(r)
                try: d["raw_data"] = json.loads(d["raw_data_json"])
                except Exception: d["raw_data"] = {}
                out.append(d)
            return out

    def get_recent_alerts(self, limit: int = 20) -> List[Dict[str, Any]]:
        with self.get_connection() as conn:
            cursor = conn.cursor()
            cursor.execute("SELECT * FROM security_alerts ORDER BY id DESC LIMIT ?", (limit,))
            rows = cursor.fetchall()
            out = []
            for r in rows:
                d = dict(r)
                try: d["details"] = json.loads(d["details_json"])
                except Exception: d["details"] = {}
                out.append(d)
            return out

    def get_dashboard_metrics(self) -> Dict[str, Any]:
        with self.get_connection() as conn:
            cursor = conn.cursor()
            cursor.execute("SELECT COUNT(*) FROM telemetry_records")
            total = cursor.fetchone()[0]
            cursor.execute("SELECT COUNT(*) FROM telemetry_records WHERE status = 'SUCCESS'")
            success = cursor.fetchone()[0]
            cursor.execute("SELECT COUNT(*) FROM security_alerts")
            alerts = cursor.fetchone()[0]

            latest = {}
            for s in self.get_sensors():
                sid = s["sensor_id"]
                cursor.execute("SELECT * FROM telemetry_records WHERE sensor_id = ? ORDER BY id DESC LIMIT 1", (sid,))
                row = cursor.fetchone()
                if row:
                    d = dict(row)
                    try: d["raw_data"] = json.loads(d["raw_data_json"])
                    except Exception: d["raw_data"] = {}
                    latest[sid] = d

            cursor.execute("""
                SELECT device_id, COUNT(*) as total,
                       SUM(CASE WHEN status = 'SUCCESS' THEN 1 ELSE 0 END) as allowed,
                       SUM(CASE WHEN status != 'SUCCESS' THEN 1 ELSE 0 END) as rejected
                FROM telemetry_records
                GROUP BY device_id
            """)
            board_stats = {r["device_id"]: dict(r) for r in cursor.fetchall()}

            return {
                "total_readings": total,
                "successful_readings": success,
                "success_rate": (success / total * 100) if total > 0 else 100.0,
                "total_alerts": alerts,
                "latest_readings": latest,
                "board_stats": board_stats,
            }

    def clear_data(self) -> None:
        with self.get_connection() as conn:
            cursor = conn.cursor()
            cursor.execute("DELETE FROM telemetry_records;")
            cursor.execute("DELETE FROM security_alerts;")
            conn.commit()


# ==============================================================================
# 2. Multi-Board Telemetry Engine & Sensitivity Policy Verifier
# ==============================================================================
class StandaloneSensorEngine:
    """Generates physical sensor readings and evaluates out-of-range encryption levels."""

    def __init__(self, db: StandaloneSensorDatabase):
        self.db = db
        self._step_counter = 0
        self._anomaly_flags: Dict[str, bool] = {}

    def trigger_anomaly(self, sensor_id: str) -> None:
        self._anomaly_flags[sensor_id] = True

    def clear_anomaly(self, sensor_id: str) -> None:
        self._anomaly_flags[sensor_id] = False

    def evaluate_out_of_range_policy(self, sensor_id: str, board_id: str, board_mode: str, board_level: int, metric_name: str, primary_val: float, unit: str, threshold: float) -> Tuple[bool, bool, int, str, str]:
        is_out_of_range = primary_val > threshold

        if is_out_of_range:
            required_level = 3
            required_mode = "PQC"

            if board_level < required_level:
                err_msg = (
                    f"DATA OUT-OF-RANGE & SECURITY VIOLATION: Sensor '{sensor_id}' on board '{board_id}' "
                    f"recorded an OUT-OF-RANGE reading ({primary_val:.2f} {unit} > threshold {threshold:.2f} {unit})! "
                    f"This critical hazard data is trying to get the highest encryption level ({required_mode} Level 3), "
                    f"but it is NOT able to because its board is set to a lower level ({board_mode} Level {board_level}). "
                    f"Transmission REJECTED because board encryption ({board_mode}) is lower than required floor ({required_mode})!"
                )
                return False, True, required_level, "REJECTED_BOARD_LEVEL_TOO_LOW", err_msg
            else:
                return True, True, required_level, "SUCCESS", "Out-of-range data protected with highest PQC encryption."
        else:
            return True, False, board_level, "SUCCESS", f"Normal in-range telemetry encrypted via {board_mode}."

    def generate_sensor_sample(self, sensor_id: str) -> Dict[str, Any]:
        self._step_counter += 1
        t = self._step_counter * 0.25
        sensor = self.db.get_sensor(sensor_id)
        if not sensor: raise ValueError(f"Sensor {sensor_id} not found")

        thresh = sensor["normal_threshold"]
        is_spike = self._anomaly_flags.get(sensor_id, False)

        if "smoke" in sensor["primary_metric"] or "MQ2" in sensor_id:
            val = (420.0 + random.uniform(50.0, 380.0)) if is_spike else max(50.0, 190.0 + 35.0 * math.sin(t * 0.3) + random.uniform(-10.0, 10.0))
            return {
                "sensor_id": sensor_id, "metric_name": "smoke_ppm", "primary_val": round(val, 2),
                "unit": "PPM", "threshold": thresh,
                "raw_data": {"smoke_ppm": round(val, 2), "hazard": "DANGER" if val > thresh else "NORMAL"}
            }
        elif "aqi" in sensor["primary_metric"] or "MQ135" in sensor_id:
            val = (220.0 + random.uniform(30.0, 180.0)) if is_spike else max(30.0, 85.0 + 20.0 * math.cos(t * 0.25) + random.uniform(-8.0, 8.0))
            return {
                "sensor_id": sensor_id, "metric_name": "aqi_ppm", "primary_val": round(val, 2),
                "unit": "PPM", "threshold": thresh,
                "raw_data": {"aqi_ppm": round(val, 2), "air_category": "Good" if val < 100 else ("Moderate" if val <= thresh else "Hazardous")}
            }
        elif "vibration" in sensor["primary_metric"] or "MPU6050" in sensor_id or "gyro" in sensor["primary_metric"].lower():
            if is_spike:
                ax, ay, az = 0.9 + random.uniform(-0.3, 0.3), -0.8 + random.uniform(-0.2, 0.2), 1.7 + random.uniform(-0.4, 0.4)
                gx, gy, gz = random.uniform(180.0, 320.0), random.uniform(150.0, 300.0), random.uniform(200.0, 350.0)
            else:
                ax, ay, az = 0.02 + 0.06 * math.sin(t * 0.8), -0.01 + 0.05 * math.cos(t * 0.8), 0.98 + 0.03 * math.sin(t * 0.4)
                gx, gy, gz = 2.5 * math.sin(t * 1.2), -1.8 * math.cos(t * 1.1), 3.2 * math.sin(t * 0.9)
            tot_g = math.sqrt(ax * ax + ay * ay + az * az)
            gyro_dps = math.sqrt(gx * gx + gy * gy + gz * gz)
            return {
                "sensor_id": sensor_id, "metric_name": "vibration_g", "primary_val": round(tot_g, 3),
                "unit": "g", "threshold": thresh,
                "raw_data": {
                    "total_g": round(tot_g, 3), "gyro_rate_dps": round(gyro_dps, 2),
                    "gx_dps": round(gx, 2), "gy_dps": round(gy, 2), "gz_dps": round(gz, 2),
                    "shock": "CRITICAL" if tot_g > thresh else "NORMAL"
                }
            }
        raise ValueError(f"Unknown sensor: {sensor_id}")

    def process_telemetry_reading(self, sensor_id: str, custom_reading: Optional[Dict[str, Any]] = None) -> Dict[str, Any]:
        sensor = self.db.get_sensor(sensor_id)
        if not sensor: raise ValueError(f"Sensor {sensor_id} not found.")

        sample = custom_reading or self.generate_sensor_sample(sensor_id)
        val = sample["primary_val"]
        thresh = sample.get("threshold", sensor["normal_threshold"])
        unit = sample["unit"]
        dev_id = sensor["device_id"]
        b_mode = sensor["assigned_mode"]
        b_level = sensor["encryption_level"]

        is_allowed, is_oor, req_lvl, status, err_msg = self.evaluate_out_of_range_policy(
            sensor_id, dev_id, b_mode, b_level, sample["metric_name"], val, unit, thresh
        )
        wire_bytes = CRYPTO_WIRE_OVERHEAD.get(b_mode, 240)
        lat = round({"CLASSICAL": 18.5, "HYBRID": 44.0, "PQC": 110.0}.get(b_mode, 20.0) + random.uniform(-2.0, 3.5), 2)

        rec_id = self.db.insert_telemetry(
            sensor_id, dev_id, sample["metric_name"], val, is_oor, req_lvl, b_level,
            sample["raw_data"], b_mode, wire_bytes, lat, status
        )

        alert_id = None
        if not is_allowed:
            alert_id = self.db.insert_alert(
                sensor_id, dev_id, "OUT_OF_RANGE_ENCRYPTION_VIOLATION", val,
                "PQC", b_mode, err_msg, {"threshold": thresh, "unit": unit}
            )

        return {
            "record_id": rec_id, "sensor_id": sensor_id, "primary_val": val,
            "unit": unit, "is_out_of_range": is_oor, "board_mode": b_mode,
            "board_level": b_level, "required_level": req_lvl, "wire_overhead_bytes": wire_bytes,
            "latency_ms": lat, "status": status, "is_allowed": is_allowed,
            "error_message": err_msg if not is_allowed else None, "alert_id": alert_id
        }

    def seed_initial_telemetry(self, cycles: int = 2) -> None:
        for _ in range(cycles):
            for s in self.db.get_sensors():
                self.process_telemetry_reading(s["sensor_id"])


# ==============================================================================
# 3. Embedded Interactive HTML UI & Firmware
# ==============================================================================

ARDUINO_SKETCH = "/*\n * ============================================================================\n * QERIS Project - Hardware Node Firmware\n * Target Microcontroller: Arduino Uno (ATmega328P @ 16 MHz, 2 KB SRAM)\n * Sensors Connected:\n *   1. MQ-2 Flammable Gas & Smoke Sensor  -> Analog Pin A0\n *   2. MQ-135 Air Quality Sensor          -> Analog Pin A1\n *   3. MPU-6050 6-Axis Motion & Gyroscope -> I2C (SDA -> A4, SCL -> A5)\n *\n * Transmits real-time structured JSON telemetry packets over Serial (115200 baud).\n * Monitored by QERIS S4 Gateway with Post-Quantum Policy & Bandwidth Enforcement.\n * ============================================================================\n */\n\n#include <Wire.h>\n\n// --- Pin Definitions ---\nconst int PIN_MQ2   = A0;  // MQ2 Analog In\nconst int PIN_MQ135 = A1;  // MQ135 Analog In\nconst int MPU_ADDR  = 0x68; // MPU-6050 I2C Address\n\n// --- Constants & Calibration ---\nconst float RL_VALUE_MQ2   = 5.0;  // Load resistance on MQ2 board in kOhms\nconst float RL_VALUE_MQ135 = 10.0; // Load resistance on MQ135 board in kOhms\nconst float VCC_VOLTAGE    = 5.0;  // 5V Arduino Uno supply\n\n// Packet sequence counter\nunsigned long packet_sequence = 0;\n\n// Function to measure actual remaining free SRAM on the ATmega328P\nint getFreeRam() {\n  extern int __heap_start, *__brkval;\n  int v;\n  return (int) &v - (__brkval == 0 ? (int) &__heap_start : (int) __brkval);\n}\n\nvoid setup() {\n  // Initialize Serial at high speed for minimum latency\n  Serial.begin(115200);\n  while (!Serial) {\n    ; // Wait for serial port to connect (needed for native USB)\n  }\n\n  // Initialize I2C communication for MPU-6050\n  Wire.begin();\n  Wire.beginTransmission(MPU_ADDR);\n  Wire.write(0x6B); // PWR_MGMT_1 register\n  Wire.write(0);    // Wake up MPU-6050 (clear sleep bit)\n  Wire.endTransmission(true);\n\n  // Configure analog pins\n  pinMode(PIN_MQ2, INPUT);\n  pinMode(PIN_MQ135, INPUT);\n\n  // Send boot notification packet\n  Serial.println(F(\"{\\\"event\\\":\\\"BOOT\\\",\\\"node\\\":\\\"ARDUINO_UNO_NODE_01\\\",\\\"mcu\\\":\\\"ATmega328P\\\",\\\"sram_total\\\":2048,\\\"status\\\":\\\"READY\\\"}\"));\n  delay(1000);\n}\n\nvoid loop() {\n  packet_sequence++;\n  unsigned long now = millis();\n\n  // --- 1. Read MQ-2 Sensor (Smoke / Flammable Gas) ---\n  int raw_mq2 = analogRead(PIN_MQ2);\n  float v_mq2 = (raw_mq2 / 1023.0) * VCC_VOLTAGE;\n  // Approximation formula for MQ2 Smoke PPM\n  float mq2_ppm = (v_mq2 > 0.1) ? (pow(10, ((log10(v_mq2) - 0.45) / -0.38)) * 100.0) : 50.0;\n  if (mq2_ppm < 50.0) mq2_ppm = 50.0 + (raw_mq2 * 0.2);\n\n  // --- 2. Read MQ-135 Sensor (Air Quality / CO2 / Toxic Gases) ---\n  int raw_mq135 = analogRead(PIN_MQ135);\n  float v_mq135 = (raw_mq135 / 1023.0) * VCC_VOLTAGE;\n  // Approximation formula for MQ135 Air Quality / CO2 PPM\n  float mq135_ppm = (v_mq135 > 0.1) ? (pow(10, ((log10(v_mq135) - 0.38) / -0.32)) * 50.0) : 35.0;\n  if (mq135_ppm < 30.0) mq135_ppm = 30.0 + (raw_mq135 * 0.15);\n\n  // --- 3. Read MPU-6050 (Accelerometer, Gyroscope & Temperature) ---\n  Wire.beginTransmission(MPU_ADDR);\n  Wire.write(0x3B); // Starting register for accelerometer readings (ACCEL_XOUT_H)\n  Wire.endTransmission(false);\n  Wire.requestFrom(MPU_ADDR, 14, true); // Request 14 bytes\n\n  int16_t AcX = 0, AcY = 0, AcZ = 0, Tmp = 0, GyX = 0, GyY = 0, GyZ = 0;\n  if (Wire.available() >= 14) {\n    AcX = Wire.read() << 8 | Wire.read();\n    AcY = Wire.read() << 8 | Wire.read();\n    AcZ = Wire.read() << 8 | Wire.read();\n    Tmp = Wire.read() << 8 | Wire.read();\n    GyX = Wire.read() << 8 | Wire.read();\n    GyY = Wire.read() << 8 | Wire.read();\n    GyZ = Wire.read() << 8 | Wire.read();\n  }\n\n  // Convert raw 16-bit counts to physical units\n  // Accelerometer default range: +/- 2g (sensitivity 16384 LSB/g)\n  float ax = AcX / 16384.0;\n  float ay = AcY / 16384.0;\n  float az = AcZ / 16384.0;\n\n  // Temperature formula: T (degC) = (RAW / 340.0) + 36.53\n  float temp_c = (Tmp / 340.0) + 36.53;\n\n  // Gyroscope default range: +/- 250 deg/s (sensitivity 131 LSB/(deg/s))\n  float gx = GyX / 131.0;\n  float gy = GyY / 131.0;\n  float gz = GyZ / 131.0;\n\n  // Compute total vibration magnitude\n  float total_g = sqrt(ax * ax + ay * ay + az * az);\n\n  // Read instantaneous free SRAM\n  int free_ram = getFreeRam();\n\n  // --- 4. Transmit Structured JSON Telemetry Packet ---\n  Serial.print(F(\"{\\\"node\\\":\\\"ARDUINO_UNO_NODE_01\\\",\\\"seq\\\":\"));\n  Serial.print(packet_sequence);\n  Serial.print(F(\",\\\"uptime_ms\\\":\"));\n  Serial.print(now);\n  Serial.print(F(\",\\\"sram_free\\\":\"));\n  Serial.print(free_ram);\n  \n  // MQ2 Gas payload\n  Serial.print(F(\",\\\"mq2\\\":{\\\"raw\\\":\"));\n  Serial.print(raw_mq2);\n  Serial.print(F(\",\\\"ppm\\\":\"));\n  Serial.print(mq2_ppm, 1);\n  Serial.print(F(\"}\"));\n\n  // MQ135 Air Quality payload\n  Serial.print(F(\",\\\"mq135\\\":{\\\"raw\\\":\"));\n  Serial.print(raw_mq135);\n  Serial.print(F(\",\\\"ppm\\\":\"));\n  Serial.print(mq135_ppm, 1);\n  Serial.print(F(\"}\"));\n\n  // MPU6050 Motion payload\n  Serial.print(F(\",\\\"mpu6050\\\":{\\\"ax\\\":\"));\n  Serial.print(ax, 2);\n  Serial.print(F(\",\\\"ay\\\":\"));\n  Serial.print(ay, 2);\n  Serial.print(F(\",\\\"az\\\":\"));\n  Serial.print(az, 2);\n  Serial.print(F(\",\\\"total_g\\\":\"));\n  Serial.print(total_g, 2);\n  Serial.print(F(\",\\\"gx\\\":\"));\n  Serial.print(gx, 1);\n  Serial.print(F(\",\\\"gy\\\":\"));\n  Serial.print(gy, 1);\n  Serial.print(F(\",\\\"gz\\\":\"));\n  Serial.print(gz, 1);\n  Serial.print(F(\",\\\"temp\\\":\"));\n  Serial.print(temp_c, 1);\n  Serial.print(F(\"}\"));\n\n  Serial.println(F(\"}\"));\n\n  // Transmission interval (e.g. 500ms = 2 Hz sampling rate)\n  delay(500);\n}\n"

EMBEDDED_HTML = "<!DOCTYPE html>\n<html lang=\"en\">\n<head>\n  <meta charset=\"UTF-8\">\n  <meta name=\"viewport\" content=\"width=device-width, initial-scale=1.0\">\n  <title>QERIS \u2014 Heterogeneous Multi-Board Post-Quantum Telemetry Hub</title>\n  <!-- Chart.js -->\n  <script src=\"https://cdn.jsdelivr.net/npm/chart.js@4.4.1/dist/chart.umd.min.js\"></script>\n  <!-- Google Fonts: Inter & JetBrains Mono -->\n  <link rel=\"preconnect\" href=\"https://fonts.googleapis.com\">\n  <link rel=\"preconnect\" href=\"https://fonts.gstatic.com\" crossorigin>\n  <link href=\"https://fonts.googleapis.com/css2?family=Inter:wght@300;400;500;600;700;800&family=JetBrains+Mono:wght@400;500;700&display=swap\" rel=\"stylesheet\">\n  <style>\n    :root {\n      --bg-dark: #0a0f1d;\n      --bg-card: #131b2e;\n      --bg-card-hover: #18223a;\n      --border: #23314f;\n      --primary: #3b82f6;\n      --primary-glow: #60a5fa;\n      --accent-pqc: #8b5cf6;\n      --accent-hybrid: #06b6d4;\n      --accent-classical: #10b981;\n      --warning: #f59e0b;\n      --danger: #ef4444;\n      --danger-glow: rgba(239, 68, 68, 0.4);\n      --text-main: #f8fafc;\n      --text-muted: #94a3b8;\n      --text-dim: #64748b;\n    }\n\n    * { box-sizing: border-box; margin: 0; padding: 0; }\n    body {\n      background: var(--bg-dark);\n      color: var(--text-main);\n      font-family: 'Inter', -apple-system, sans-serif;\n      min-height: 100vh;\n      display: flex;\n      flex-direction: column;\n      overflow-x: hidden;\n    }\n\n    header {\n      background: rgba(19, 27, 46, 0.85);\n      backdrop-filter: blur(12px);\n      border-bottom: 1px solid var(--border);\n      position: sticky;\n      top: 0;\n      z-index: 100;\n      padding: 14px 28px;\n      display: flex;\n      justify-content: space-between;\n      align-items: center;\n    }\n    .brand {\n      display: flex;\n      align-items: center;\n      gap: 14px;\n    }\n    .brand-logo {\n      width: 38px;\n      height: 38px;\n      border-radius: 8px;\n      background: linear-gradient(135deg, #3b82f6, #8b5cf6);\n      display: flex;\n      align-items: center;\n      justify-content: center;\n      font-weight: 800;\n      font-size: 18px;\n      box-shadow: 0 0 15px rgba(59, 130, 246, 0.5);\n    }\n    .brand-title {\n      font-size: 17px;\n      font-weight: 700;\n      letter-spacing: -0.5px;\n    }\n    .brand-badge {\n      font-size: 10px;\n      background: rgba(59, 130, 246, 0.15);\n      border: 1px solid rgba(59, 130, 246, 0.4);\n      color: var(--primary-glow);\n      padding: 2px 8px;\n      border-radius: 12px;\n      margin-left: 8px;\n      font-weight: 600;\n      text-transform: uppercase;\n    }\n    .status-bar {\n      display: flex;\n      align-items: center;\n      gap: 16px;\n      font-size: 13px;\n    }\n    .live-indicator {\n      display: flex;\n      align-items: center;\n      gap: 8px;\n      background: rgba(16, 185, 129, 0.1);\n      border: 1px solid rgba(16, 185, 129, 0.3);\n      color: #34d399;\n      padding: 4px 12px;\n      border-radius: 20px;\n      font-weight: 500;\n    }\n    .live-dot {\n      width: 8px;\n      height: 8px;\n      border-radius: 50%;\n      background: #10b981;\n      box-shadow: 0 0 8px #10b981;\n      animation: pulse 1.5s infinite;\n    }\n    @keyframes pulse {\n      0% { transform: scale(0.95); opacity: 0.8; }\n      50% { transform: scale(1.3); opacity: 1; }\n      100% { transform: scale(0.95); opacity: 0.8; }\n    }\n\n    main {\n      flex: 1;\n      padding: 24px 28px;\n      max-width: 1600px;\n      margin: 0 auto;\n      width: 100%;\n      display: flex;\n      flex-direction: column;\n      gap: 24px;\n    }\n\n    /* 3 Boards Overview Grid */\n    .boards-grid {\n      display: grid;\n      grid-template-columns: repeat(3, 1fr);\n      gap: 20px;\n    }\n    .board-card {\n      background: var(--bg-card);\n      border: 1px solid var(--border);\n      border-radius: 14px;\n      padding: 20px;\n      display: flex;\n      flex-direction: column;\n      gap: 12px;\n      box-shadow: 0 4px 15px rgba(0, 0, 0, 0.2);\n      transition: all 0.2s ease;\n      position: relative;\n    }\n    .board-card.classical { border-top: 4px solid var(--accent-classical); }\n    .board-card.hybrid { border-top: 4px solid var(--accent-hybrid); }\n    .board-card.pqc { border-top: 4px solid var(--accent-pqc); }\n\n    .board-header {\n      display: flex;\n      justify-content: space-between;\n      align-items: flex-start;\n    }\n    .board-title h3 {\n      font-size: 16px;\n      font-weight: 700;\n      color: var(--text-main);\n    }\n    .board-title p {\n      font-size: 12px;\n      color: var(--text-dim);\n      font-family: 'JetBrains Mono', monospace;\n    }\n    .level-badge {\n      font-size: 11px;\n      font-weight: 800;\n      padding: 4px 10px;\n      border-radius: 8px;\n      text-transform: uppercase;\n      letter-spacing: 0.5px;\n    }\n    .level-badge.classical {\n      background: rgba(16, 185, 129, 0.15);\n      border: 1px solid rgba(16, 185, 129, 0.4);\n      color: #34d399;\n    }\n    .level-badge.hybrid {\n      background: rgba(6, 182, 212, 0.15);\n      border: 1px solid rgba(6, 182, 212, 0.4);\n      color: #22d3ee;\n    }\n    .level-badge.pqc {\n      background: rgba(139, 92, 246, 0.15);\n      border: 1px solid rgba(139, 92, 246, 0.4);\n      color: #c084fc;\n    }\n\n    .board-specs {\n      display: grid;\n      grid-template-columns: 1fr 1fr;\n      gap: 8px;\n      font-size: 12px;\n      color: var(--text-muted);\n      background: rgba(10, 15, 29, 0.5);\n      padding: 10px 14px;\n      border-radius: 8px;\n    }\n    .board-specs strong { color: var(--text-main); }\n\n    /* Out-of-Range Alert Banner */\n    .alert-container {\n      display: none;\n      background: linear-gradient(135deg, rgba(239, 68, 68, 0.15), rgba(153, 27, 27, 0.25));\n      border: 2px solid var(--danger);\n      border-radius: 12px;\n      padding: 18px 24px;\n      box-shadow: 0 0 25px var(--danger-glow);\n      animation: alertPulse 2s infinite ease-in-out;\n    }\n    @keyframes alertPulse {\n      0%, 100% { border-color: rgba(239, 68, 68, 0.7); }\n      50% { border-color: rgba(239, 68, 68, 1); }\n    }\n    .alert-header {\n      display: flex;\n      align-items: center;\n      gap: 12px;\n      margin-bottom: 8px;\n    }\n    .alert-title {\n      font-size: 16px;\n      font-weight: 700;\n      color: #fca5a5;\n      text-transform: uppercase;\n      letter-spacing: 0.5px;\n    }\n    .alert-body {\n      font-size: 13px;\n      line-height: 1.5;\n      color: #fee2e2;\n      font-family: 'JetBrains Mono', monospace;\n    }\n\n    /* Hierarchy Rule Visual Card */\n    .hierarchy-card {\n      background: linear-gradient(135deg, rgba(30, 41, 69, 0.7), rgba(19, 27, 46, 0.9));\n      border: 1px solid var(--border);\n      border-radius: 14px;\n      padding: 16px 24px;\n      display: flex;\n      justify-content: space-between;\n      align-items: center;\n      flex-wrap: wrap;\n      gap: 16px;\n    }\n    .hierarchy-flow {\n      display: flex;\n      align-items: center;\n      gap: 12px;\n      font-size: 14px;\n      font-weight: 700;\n    }\n    .flow-node {\n      padding: 6px 14px;\n      border-radius: 8px;\n      font-family: 'JetBrains Mono', monospace;\n    }\n    .flow-arrow {\n      color: var(--text-dim);\n      font-size: 18px;\n    }\n\n    /* Sensors Per Board Container */\n    .sensors-section-title {\n      font-size: 15px;\n      font-weight: 700;\n      color: var(--text-dim);\n      text-transform: uppercase;\n      letter-spacing: 0.5px;\n      display: flex;\n      align-items: center;\n      gap: 8px;\n    }\n    .sensor-item-card {\n      background: rgba(10, 15, 29, 0.6);\n      border: 1px solid var(--border);\n      border-radius: 10px;\n      padding: 12px 14px;\n      display: flex;\n      flex-direction: column;\n      gap: 8px;\n    }\n    .sensor-item-card.out-of-range {\n      border-color: var(--danger);\n      background: rgba(239, 68, 68, 0.08);\n    }\n    .sensor-item-row {\n      display: flex;\n      justify-content: space-between;\n      align-items: center;\n    }\n    .sensor-name {\n      font-size: 13px;\n      font-weight: 600;\n    }\n    .sensor-val {\n      font-size: 16px;\n      font-weight: 800;\n      font-family: 'JetBrains Mono', monospace;\n    }\n    .oor-badge {\n      font-size: 10px;\n      font-weight: 700;\n      padding: 2px 6px;\n      border-radius: 4px;\n      text-transform: uppercase;\n      font-family: 'JetBrains Mono', monospace;\n    }\n    .oor-badge.normal { background: rgba(16, 185, 129, 0.15); color: #34d399; }\n    .oor-badge.alarm { background: rgba(239, 68, 68, 0.2); color: #f87171; border: 1px solid var(--danger); }\n\n    .btn-spike {\n      padding: 4px 8px;\n      font-size: 11px;\n      font-weight: 600;\n      background: rgba(245, 158, 11, 0.15);\n      border: 1px solid rgba(245, 158, 11, 0.4);\n      color: #fbbf24;\n      border-radius: 6px;\n      cursor: pointer;\n      transition: all 0.2s;\n    }\n    .btn-spike:hover { background: rgba(245, 158, 11, 0.3); }\n\n    /* Charts Grid */\n    .charts-grid {\n      display: grid;\n      grid-template-columns: repeat(2, 1fr);\n      gap: 24px;\n    }\n    .chart-card {\n      background: var(--bg-card);\n      border: 1px solid var(--border);\n      border-radius: 14px;\n      padding: 20px;\n      display: flex;\n      flex-direction: column;\n      box-shadow: 0 4px 15px rgba(0, 0, 0, 0.2);\n    }\n    .chart-header {\n      margin-bottom: 14px;\n    }\n    .chart-header h3 {\n      font-size: 15px;\n      font-weight: 600;\n      color: var(--text-main);\n    }\n    .chart-header p {\n      font-size: 12px;\n      color: var(--text-dim);\n      margin-top: 2px;\n    }\n    .chart-canvas-container {\n      position: relative;\n      width: 100%;\n      height: 270px;\n    }\n\n    /* Table Section */\n    .table-card {\n      background: var(--bg-card);\n      border: 1px solid var(--border);\n      border-radius: 14px;\n      padding: 20px;\n    }\n    .table-container {\n      overflow-x: auto;\n      max-height: 320px;\n    }\n    table {\n      width: 100%;\n      border-collapse: collapse;\n      font-size: 13px;\n      text-align: left;\n    }\n    th {\n      background: #0a0f1d;\n      color: var(--text-dim);\n      font-size: 11px;\n      text-transform: uppercase;\n      letter-spacing: 0.5px;\n      padding: 10px 14px;\n      position: sticky;\n      top: 0;\n      border-bottom: 1px solid var(--border);\n    }\n    td {\n      padding: 10px 14px;\n      border-bottom: 1px solid rgba(255, 255, 255, 0.05);\n      color: var(--text-muted);\n    }\n    tr:hover td {\n      background: rgba(255, 255, 255, 0.02);\n      color: var(--text-main);\n    }\n    .status-badge {\n      font-size: 10px;\n      font-weight: 700;\n      padding: 2px 8px;\n      border-radius: 12px;\n      text-transform: uppercase;\n      letter-spacing: 0.5px;\n      font-family: 'JetBrains Mono', monospace;\n    }\n    .status-badge.success { background: rgba(16, 185, 129, 0.15); color: #34d399; }\n    .status-badge.error { background: rgba(239, 68, 68, 0.15); color: #f87171; border: 1px solid rgba(239, 68, 68, 0.4); }\n\n    .btn {\n      padding: 8px 16px;\n      font-weight: 600;\n      border-radius: 8px;\n      cursor: pointer;\n      font-size: 12px;\n      border: 1px solid transparent;\n      display: inline-flex;\n      align-items: center;\n      gap: 6px;\n    }\n    .btn-warning { background: rgba(245, 158, 11, 0.15); border-color: rgba(245, 158, 11, 0.4); color: #fbbf24; }\n    .btn-danger { background: rgba(239, 68, 68, 0.15); border-color: rgba(239, 68, 68, 0.4); color: #f87171; }\n    .btn-primary { background: #3b82f6; color: #fff; }\n\n    @media (max-width: 1200px) {\n      .boards-grid { grid-template-columns: 1fr; }\n      .charts-grid { grid-template-columns: 1fr; }\n    }\n  </style>\n</head>\n<body>\n\n  <!-- Top Navigation -->\n  <header>\n    <div class=\"brand\">\n      <div class=\"brand-logo\">Q</div>\n      <div>\n        <span class=\"brand-title\">QERIS Heterogeneous Testbed Hub</span>\n        <span class=\"brand-badge\">Arduino + 2x ESP32</span>\n      </div>\n    </div>\n    <div class=\"status-bar\">\n      <div class=\"live-indicator\">\n        <div class=\"live-dot\"></div>\n        <span>Multi-Board Stream: <strong id=\"stream-status\">Active (2 Hz)</strong></span>\n      </div>\n      <button class=\"btn btn-warning\" id=\"btn-toggle\" onclick=\"toggleStream()\">Pause Stream</button>\n      <button class=\"btn btn-danger\" onclick=\"clearData()\">Clear Database</button>\n    </div>\n  </header>\n\n  <main>\n    <!-- Encryption Hierarchy Banner -->\n    <div class=\"hierarchy-card\">\n      <div>\n        <div style=\"font-size: 11px; text-transform: uppercase; color: var(--text-dim); font-weight: 700; letter-spacing: 0.5px; margin-bottom: 4px;\">Hardware Cryptographic Hierarchy</div>\n        <div class=\"hierarchy-flow\">\n          <span class=\"flow-node level-badge classical\">CLASSICAL (Level 1)</span>\n          <span class=\"flow-arrow\">&lt;</span>\n          <span class=\"flow-node level-badge hybrid\">HYBRID (Level 2)</span>\n          <span class=\"flow-arrow\">&lt;</span>\n          <span class=\"flow-node level-badge pqc\">PQC (Level 3 - Highest)</span>\n        </div>\n      </div>\n      <div style=\"font-size: 13px; color: var(--text-muted); max-width: 580px;\">\n        <strong>Security Floor Rule:</strong> If any sensor reading is <strong>out of range</strong> (gas leak, toxic spike, shock), it immediately elevates sensitivity and demands the <strong>highest encryption level (PQC Level 3)</strong>. Lower-level boards (Classical & Hybrid) are rejected!\n      </div>\n    </div>\n\n    <!-- Real-time Out-of-Range Rejection Alert Banner -->\n    <div class=\"alert-container\" id=\"alert-banner\">\n      <div class=\"alert-header\">\n        <span style=\"font-size: 22px;\">\u26a0\ufe0f</span>\n        <span class=\"alert-title\" id=\"alert-title\">OUT-OF-RANGE ENCRYPTION LEVEL VIOLATION DETECTED</span>\n      </div>\n      <div class=\"alert-body\" id=\"alert-body\">\n        <!-- Error text populated dynamically -->\n      </div>\n    </div>\n\n    <!-- The 3 Hardware Boards Section -->\n    <div class=\"boards-grid\">\n      <!-- Board 1: ESP32 Classical (Level 1) -->\n      <div class=\"board-card classical\" id=\"card-board-classical\">\n        <div class=\"board-header\">\n          <div class=\"board-title\">\n            <h3>ESP32 Node 1</h3>\n            <p>ESP32_CLASSICAL \u2022 Xtensa 32-bit</p>\n          </div>\n          <span class=\"level-badge classical\">CLASSICAL \u2022 LVL 1</span>\n        </div>\n        <div class=\"board-specs\">\n          <div>Overhead: <strong>240 B</strong></div>\n          <div>SRAM: <strong>520 KB</strong></div>\n          <div>Floor Capacity: <strong>Lowest (Level 1)</strong></div>\n          <div>Out-of-range: <strong style=\"color: #f87171;\">REJECTED</strong></div>\n        </div>\n\n        <div class=\"sensors-section-title\">Connected Hardware Sensor</div>\n        <div id=\"sensors-esp32-classical\" style=\"display: flex; flex-direction: column; gap: 8px;\">\n          <!-- Populated dynamically -->\n        </div>\n      </div>\n\n      <!-- Board 2: Arduino Uno Hybrid (Level 2) -->\n      <div class=\"board-card hybrid\" id=\"card-board-hybrid\">\n        <div class=\"board-header\">\n          <div class=\"board-title\">\n            <h3>Arduino Uno Rev3</h3>\n            <p>ARDUINO_UNO_HYBRID \u2022 ATmega328P</p>\n          </div>\n          <span class=\"level-badge hybrid\">HYBRID \u2022 LVL 2</span>\n        </div>\n        <div class=\"board-specs\">\n          <div>Overhead: <strong>1,150 B</strong></div>\n          <div>SRAM: <strong>2,048 B (2 KB)</strong></div>\n          <div>Floor Capacity: <strong>Mid (Level 2)</strong></div>\n          <div>Out-of-range: <strong style=\"color: #f87171;\">REJECTED (SRAM limit)</strong></div>\n        </div>\n\n        <div class=\"sensors-section-title\">Connected Hardware Sensor</div>\n        <div id=\"sensors-arduino-hybrid\" style=\"display: flex; flex-direction: column; gap: 8px;\">\n          <!-- Populated dynamically -->\n        </div>\n      </div>\n\n      <!-- Board 3: ESP32 PQC (Level 3 - Highest) -->\n      <div class=\"board-card pqc\" id=\"card-board-pqc\">\n        <div class=\"board-header\">\n          <div class=\"board-title\">\n            <h3>ESP32 Node 2</h3>\n            <p>ESP32_PQC \u2022 Xtensa 32-bit</p>\n          </div>\n          <span class=\"level-badge pqc\">PQC \u2022 LVL 3 (HIGHEST)</span>\n        </div>\n        <div class=\"board-specs\">\n          <div>Overhead: <strong>1,820 B</strong></div>\n          <div>SRAM: <strong>520 KB</strong></div>\n          <div>Floor Capacity: <strong>Highest (Level 3)</strong></div>\n          <div>Out-of-range: <strong style=\"color: #34d399;\">ALLOWED (Full PQC)</strong></div>\n        </div>\n\n        <div class=\"sensors-section-title\">Connected Hardware Sensor</div>\n        <div id=\"sensors-esp32-pqc\" style=\"display: flex; flex-direction: column; gap: 8px;\">\n          <!-- Populated dynamically -->\n        </div>\n      </div>\n    </div>\n\n    <!-- Interactive Charts (4 In-depth Multi-Board Visualizations) -->\n    <div class=\"charts-grid\">\n      <!-- Chart 1: Multi-Board Sensor Telemetry Stream -->\n      <div class=\"chart-card\">\n        <div class=\"chart-header\">\n          <h3>Real-Time Multi-Board Sensor Telemetry Stream</h3>\n          <p>Live readings across Classical, Hybrid, and PQC boards</p>\n        </div>\n        <div class=\"chart-canvas-container\">\n          <canvas id=\"chart-multi-stream\"></canvas>\n        </div>\n      </div>\n\n      <!-- Chart 2: Encryption Hierarchy Wire Overhead -->\n      <div class=\"chart-card\">\n        <div class=\"chart-header\">\n          <h3>Cryptographic Wire Overhead by Board</h3>\n          <p>Classical (240 B) &lt; Hybrid (1,150 B) &lt; PQC (1,820 B)</p>\n        </div>\n        <div class=\"chart-canvas-container\">\n          <canvas id=\"chart-hierarchy-overhead\"></canvas>\n        </div>\n      </div>\n\n      <!-- Chart 3: Out-of-Range Rejections vs Allowed by Board -->\n      <div class=\"chart-card\">\n        <div class=\"chart-header\">\n          <h3>Policy Compliance: In-Range vs Out-of-Range Rejection</h3>\n          <p>Classical &amp; Hybrid boards reject out-of-range data; PQC board satisfies floor</p>\n        </div>\n        <div class=\"chart-canvas-container\">\n          <canvas id=\"chart-board-decisions\"></canvas>\n        </div>\n      </div>\n\n      <!-- Chart 4: Hardware SRAM Limit vs Crypto Demand -->\n      <div class=\"chart-card\">\n        <div class=\"chart-header\">\n          <h3>Hardware Memory Footprint: Arduino Uno (2KB) vs ESP32 (520KB)</h3>\n          <p>Why Arduino Uno cannot sustain PQC Level 3 without SRAM collision</p>\n        </div>\n        <div class=\"chart-canvas-container\">\n          <canvas id=\"chart-memory-profile\"></canvas>\n        </div>\n      </div>\n    </div>\n\n    <!-- Live Telemetry Audit Log Table -->\n    <div class=\"table-card\">\n      <div class=\"chart-header\">\n        <h3>Multi-Board Sensor Telemetry &amp; Security Audit Trail</h3>\n        <p>Live stream of incoming packets, out-of-range flags, and policy enforcement decisions</p>\n      </div>\n      <div class=\"table-container\">\n        <table>\n          <thead>\n            <tr>\n              <th>Timestamp</th>\n              <th>Board ID</th>\n              <th>Sensor ID</th>\n              <th>Reading</th>\n              <th>Range Status</th>\n              <th>Board Level</th>\n              <th>Required Level</th>\n              <th>Decision</th>\n            </tr>\n          </thead>\n          <tbody id=\"telemetry-table-body\">\n            <tr><td colspan=\"8\" style=\"text-align: center;\">Loading database records...</td></tr>\n          </tbody>\n        </table>\n      </div>\n    </div>\n  </main>\n\n  <script>\n    // --- State & Path Handling ---\n    let isStreamActive = true;\n    let pollInterval = null;\n    let streamChart = null;\n    let overheadChart = null;\n    let decisionsChart = null;\n    let memoryChart = null;\n\n    const MAX_POINTS = 20;\n    const timeLabels = [];\n    const seriesClassical = [];\n    const seriesHybrid = [];\n    const seriesPQC = [];\n\n    // Path resolution\n    const urlParams = new URLSearchParams(window.location.search);\n    const isEmbed = urlParams.get('embed') === 'true';\n    let pathname = window.location.pathname;\n    let API_BASE = '';\n    if (pathname.includes('/sensor-analytics')) {\n      API_BASE = pathname.substring(0, pathname.indexOf('/sensor-analytics'));\n    } else if (pathname.endsWith('.html')) {\n      API_BASE = pathname.substring(0, pathname.lastIndexOf('/'));\n    }\n\n    if (isEmbed) {\n      document.addEventListener('DOMContentLoaded', () => {\n        const hdr = document.querySelector('header');\n        if (hdr) hdr.style.display = 'none';\n        document.body.style.paddingTop = '10px';\n      });\n    }\n\n    // --- Init Charts ---\n    function initCharts() {\n      // 1. Multi-Stream Time-series\n      const ctxStream = document.getElementById('chart-multi-stream').getContext('2d');\n      streamChart = new Chart(ctxStream, {\n        type: 'line',\n        data: {\n          labels: timeLabels,\n          datasets: [\n            {\n              label: 'ESP32 Classical (MQ-2 Gas / Smoke PPM)',\n              borderColor: '#10b981',\n              backgroundColor: 'rgba(16, 185, 129, 0.1)',\n              data: seriesClassical,\n              tension: 0.3,\n              borderWidth: 2,\n            },\n            {\n              label: 'Arduino Uno Hybrid (MPU-6050 Gyro/Motion g)',\n              borderColor: '#06b6d4',\n              backgroundColor: 'rgba(6, 182, 212, 0.1)',\n              data: seriesHybrid,\n              tension: 0.3,\n              borderWidth: 2,\n            },\n            {\n              label: 'ESP32 PQC (MQ-135 Air Quality PPM)',\n              borderColor: '#8b5cf6',\n              backgroundColor: 'rgba(139, 92, 246, 0.1)',\n              data: seriesPQC,\n              tension: 0.3,\n              borderWidth: 2,\n            }\n          ]\n        },\n        options: {\n          responsive: true,\n          maintainAspectRatio: false,\n          animation: false,\n          scales: {\n            x: { grid: { color: 'rgba(255, 255, 255, 0.05)' }, ticks: { color: '#64748b', font: { size: 10 } } },\n            y: { grid: { color: 'rgba(255, 255, 255, 0.05)' }, ticks: { color: '#94a3b8' }, title: { display: true, text: 'Telemetry Value (PPM / g)', color: '#94a3b8' } }\n          },\n          plugins: { legend: { labels: { color: '#f8fafc', font: { size: 11 } } } }\n        }\n      });\n\n      // 2. Encryption Overhead\n      const ctxOver = document.getElementById('chart-hierarchy-overhead').getContext('2d');\n      overheadChart = new Chart(ctxOver, {\n        type: 'bar',\n        data: {\n          labels: ['ESP32 (Classical Lv 1)', 'Arduino Uno (Hybrid Lv 2)', 'ESP32 (PQC Lv 3)'],\n          datasets: [{\n            label: 'Handshake Wire Overhead (Bytes)',\n            data: [240, 1150, 1820],\n            backgroundColor: ['#10b981', '#06b6d4', '#8b5cf6'],\n            borderRadius: 6\n          }]\n        },\n        options: {\n          responsive: true,\n          maintainAspectRatio: false,\n          scales: {\n            y: { grid: { color: 'rgba(255, 255, 255, 0.05)' }, ticks: { color: '#94a3b8' }, title: { display: true, text: 'Payload Bytes', color: '#94a3b8' } },\n            x: { ticks: { color: '#94a3b8' }, grid: { display: false } }\n          },\n          plugins: { legend: { display: false } }\n        }\n      });\n\n      // 3. Board Decisions\n      const ctxDec = document.getElementById('chart-board-decisions').getContext('2d');\n      decisionsChart = new Chart(ctxDec, {\n        type: 'bar',\n        data: {\n          labels: ['ESP32 Classical', 'Arduino Uno Hybrid', 'ESP32 PQC'],\n          datasets: [\n            { label: 'Allowed (In-Range / PQC)', data: [10, 10, 15], backgroundColor: '#10b981', borderRadius: 4 },\n            { label: 'Out-of-Range Floor Rejections', data: [5, 4, 0], backgroundColor: '#ef4444', borderRadius: 4 }\n          ]\n        },\n        options: {\n          responsive: true,\n          maintainAspectRatio: false,\n          scales: {\n            x: { stacked: true, ticks: { color: '#94a3b8' }, grid: { display: false } },\n            y: { stacked: true, grid: { color: 'rgba(255, 255, 255, 0.05)' }, ticks: { color: '#94a3b8' } }\n          },\n          plugins: { legend: { labels: { color: '#f8fafc', font: { size: 11 } } } }\n        }\n      });\n\n      // 4. Memory Footprint\n      const ctxMem = document.getElementById('chart-memory-profile').getContext('2d');\n      memoryChart = new Chart(ctxMem, {\n        type: 'bar',\n        data: {\n          labels: ['Arduino Uno (Total 2,048 B)', 'ESP32 (Total 520,000 B)'],\n          datasets: [\n            { label: 'Runtime + Crypto Buffer', data: [2070, 2740], backgroundColor: ['#06b6d4', '#8b5cf6'], borderRadius: 4 },\n            { label: 'Available Free RAM', data: [0, 517260], backgroundColor: ['#334155', '#1e293b'], borderRadius: 4 }\n          ]\n        },\n        options: {\n          responsive: true,\n          maintainAspectRatio: false,\n          scales: {\n            x: { stacked: true, ticks: { color: '#94a3b8' }, grid: { display: false } },\n            y: { stacked: true, type: 'logarithmic', grid: { color: 'rgba(255, 255, 255, 0.05)' }, ticks: { color: '#94a3b8' } }\n          },\n          plugins: { legend: { labels: { color: '#f8fafc', font: { size: 10 } } } }\n        }\n      });\n    }\n\n    // --- Render Sensor Cards ---\n    function renderSensorCards(sensors, latestReadings) {\n      const classicalBox = document.getElementById('sensors-esp32-classical');\n      const hybridBox = document.getElementById('sensors-arduino-hybrid');\n      const pqcBox = document.getElementById('sensors-esp32-pqc');\n\n      classicalBox.innerHTML = '';\n      hybridBox.innerHTML = '';\n      pqcBox.innerHTML = '';\n\n      sensors.forEach(s => {\n        const sid = s.sensor_id;\n        const latest = latestReadings[sid] || {};\n        const val = latest.primary_val !== undefined ? latest.primary_val : '--';\n        const isOor = latest.is_out_of_range === 1;\n        const thresh = s.normal_threshold;\n\n        const card = document.createElement('div');\n        card.className = `sensor-item-card ${isOor ? 'out-of-range' : ''}`;\n        card.innerHTML = `\n          <div class=\"sensor-item-row\">\n            <div>\n              <div class=\"sensor-name\">${s.name.split('(')[0].trim()} <span style=\"font-size: 10px; color: var(--primary-glow); font-family: monospace; font-weight: 500;\">[${s.pin_interface}]</span></div>\n              <div style=\"font-size: 11px; color: var(--text-dim); font-family: monospace;\">Limit: &le; ${thresh} ${s.unit}</div>\n            </div>\n            <div style=\"text-align: right;\">\n              <div class=\"sensor-val\" style=\"color: ${isOor ? '#f87171' : 'var(--text-main)'};\">${typeof val === 'number' ? val.toFixed(2) : val} <span style=\"font-size: 11px; color: var(--text-dim);\">${s.unit}</span></div>\n              <span class=\"oor-badge ${isOor ? 'alarm' : 'normal'}\">${isOor ? 'OUT OF RANGE' : 'NORMAL'}</span>\n            </div>\n          </div>\n          <div style=\"display: flex; justify-content: flex-end; gap: 6px; margin-top: 4px;\">\n            <button class=\"btn-spike\" onclick=\"triggerSpike('${sid}')\">\u26a0\ufe0f Inject Spike</button>\n            ${isOor ? `<button class=\"btn-spike\" style=\"color: #34d399; border-color: #10b981;\" onclick=\"resetSpike('${sid}')\">\u21ba Reset</button>` : ''}\n          </div>\n        `;\n\n        if (s.device_id === 'ESP32_CLASSICAL') classicalBox.appendChild(card);\n        else if (s.device_id === 'ARDUINO_UNO_HYBRID') hybridBox.appendChild(card);\n        else if (s.device_id === 'ESP32_PQC') pqcBox.appendChild(card);\n      });\n    }\n\n    // --- Update UI with API Data ---\n    function updateUI(data) {\n      if (!data) return;\n\n      // Update Alert Banner\n      const alertBanner = document.getElementById('alert-banner');\n      if (data.latest_alert) {\n        alertBanner.style.display = 'block';\n        document.getElementById('alert-title').innerText = `\u26a0\ufe0f ${data.latest_alert.alert_type} [${data.latest_alert.sensor_id} on ${data.latest_alert.device_id}]`;\n        document.getElementById('alert-body').innerText = data.latest_alert.error_message;\n      } else {\n        alertBanner.style.display = 'none';\n      }\n\n      // Render Sensors on the 3 boards\n      if (data.sensors) {\n        renderSensorCards(data.sensors, data.latest_readings || {});\n      }\n\n      // Append to live time series\n      if (data.latest_readings) {\n        const nowStr = new Date().toLocaleTimeString().split(' ')[0];\n        timeLabels.push(nowStr);\n        const vC = data.latest_readings['MQ2_CLASSICAL']?.primary_val || 0;\n        const vH = (data.latest_readings['MPU6050_HYBRID']?.primary_val !== undefined)\n                     ? data.latest_readings['MPU6050_HYBRID'].primary_val\n                     : (data.latest_readings['MQ2_HYBRID']?.primary_val || 0);\n        const vP = (data.latest_readings['MQ135_PQC']?.primary_val !== undefined)\n                     ? data.latest_readings['MQ135_PQC'].primary_val\n                     : (data.latest_readings['MQ2_PQC']?.primary_val || 0);\n\n        seriesClassical.push(vC);\n        seriesHybrid.push(vH);\n        seriesPQC.push(vP);\n\n        if (timeLabels.length > MAX_POINTS) {\n          timeLabels.shift();\n          seriesClassical.shift();\n          seriesHybrid.shift();\n          seriesPQC.shift();\n        }\n        streamChart.update('none');\n      }\n\n      // Update Board Decisions Chart\n      if (data.metrics && data.metrics.board_stats) {\n        const stats = data.metrics.board_stats;\n        const cStats = stats['ESP32_CLASSICAL'] || { allowed: 0, rejected: 0 };\n        const hStats = stats['ARDUINO_UNO_HYBRID'] || { allowed: 0, rejected: 0 };\n        const pStats = stats['ESP32_PQC'] || { allowed: 0, rejected: 0 };\n\n        decisionsChart.data.datasets[0].data = [cStats.allowed || 0, hStats.allowed || 0, pStats.allowed || 0];\n        decisionsChart.data.datasets[1].data = [cStats.rejected || 0, hStats.rejected || 0, pStats.rejected || 0];\n        decisionsChart.update();\n      }\n\n      // Update Recent Records Table\n      if (data.recent_records) {\n        const tbody = document.getElementById('telemetry-table-body');\n        tbody.innerHTML = '';\n        data.recent_records.slice(0, 10).forEach(r => {\n          const isOk = r.status === 'SUCCESS';\n          const isOor = r.is_out_of_range === 1;\n          const row = document.createElement('tr');\n          row.innerHTML = `\n            <td style=\"font-family: 'JetBrains Mono', monospace; font-size: 11px;\">${r.timestamp.split('T')[1]?.substring(0, 8) || r.timestamp}</td>\n            <td><strong>${r.device_id}</strong></td>\n            <td>${r.sensor_id}</td>\n            <td><strong>${r.primary_val.toFixed(2)}</strong></td>\n            <td><span class=\"oor-badge ${isOor ? 'alarm' : 'normal'}\">${isOor ? 'OUT-OF-RANGE' : 'NORMAL'}</span></td>\n            <td><span class=\"level-badge ${r.encryption_mode.toLowerCase()}\">Lv ${r.board_level} (${r.encryption_mode})</span></td>\n            <td><span style=\"font-family: monospace; font-weight: 700; color: ${r.required_level === 3 ? '#c084fc' : '#94a3b8'};\">Lv ${r.required_level}</span></td>\n            <td><span class=\"status-badge ${isOk ? 'success' : 'error'}\">${r.status}</span></td>\n          `;\n          tbody.appendChild(row);\n        });\n      }\n    }\n\n    // --- Actions ---\n    async function fetchDashboardData() {\n      try {\n        const res = await fetch(`${API_BASE}/api/dashboard`);\n        if (res.ok) {\n          const data = await res.json();\n          updateUI(data);\n        }\n      } catch (err) {\n        console.warn('API error:', err);\n      }\n    }\n\n    async function triggerSpike(sensor_id) {\n      try {\n        await fetch(`${API_BASE}/api/simulate/out-of-range?sensor_id=${sensor_id}`, { method: 'POST' });\n        fetchDashboardData();\n      } catch (e) {\n        console.error(e);\n      }\n    }\n\n    async function resetSpike(sensor_id) {\n      try {\n        await fetch(`${API_BASE}/api/simulate/reset-sensor?sensor_id=${sensor_id}`, { method: 'POST' });\n        fetchDashboardData();\n      } catch (e) {\n        console.error(e);\n      }\n    }\n\n    function toggleStream() {\n      isStreamActive = !isStreamActive;\n      const btn = document.getElementById('btn-toggle');\n      const status = document.getElementById('stream-status');\n      if (isStreamActive) {\n        btn.innerText = 'Pause Stream';\n        btn.className = 'btn btn-warning';\n        status.innerText = 'Active (2 Hz)';\n        status.style.color = '#34d399';\n        startPolling();\n      } else {\n        btn.innerText = 'Resume Stream';\n        btn.className = 'btn btn-primary';\n        status.innerText = 'Paused';\n        status.style.color = '#f59e0b';\n        stopPolling();\n      }\n    }\n\n    function startPolling() {\n      if (pollInterval) clearInterval(pollInterval);\n      pollInterval = setInterval(fetchDashboardData, 900);\n    }\n\n    function stopPolling() {\n      if (pollInterval) clearInterval(pollInterval);\n    }\n\n    async function clearData() {\n      if (confirm('Clear telemetry records and security alerts?')) {\n        await fetch(`${API_BASE}/api/db/clear`, { method: 'POST' });\n        fetchDashboardData();\n      }\n    }\n\n    window.onload = function() {\n      initCharts();\n      fetchDashboardData();\n      startPolling();\n    };\n  </script>\n</body>\n</html>\n"

app = FastAPI(title="QERIS S4 Multi-Board Hub", version="2.1.0")

app.add_middleware(
    CORSMiddleware,
    allow_origins=["*"],
    allow_credentials=True,
    allow_methods=["*"],
    allow_headers=["*"],
)

db = StandaloneSensorDatabase()
engine = StandaloneSensorEngine(db=db)
initial_metrics = db.get_dashboard_metrics()
if initial_metrics["total_readings"] < 15:
    engine.seed_initial_telemetry(2)


class HardwarePacket(BaseModel):
    sensor_id: str
    primary_val: float
    metric_name: str
    raw_data: Optional[Dict[str, Any]] = None


@app.get("/", response_class=HTMLResponse)
@app.get("/sensor-analytics", response_class=HTMLResponse)
def get_ui(embed: bool = Query(False)):
    return HTMLResponse(content=EMBEDDED_HTML)


@app.get("/api/dashboard")
def get_dashboard(board_id: Optional[str] = None):
    sensors = db.get_sensors(device_id=board_id)
    for s in sensors:
        engine.process_telemetry_reading(s["sensor_id"])
    metrics = db.get_dashboard_metrics()
    boards = db.get_boards()
    recent = db.get_recent_telemetry(limit=30, device_id=board_id)
    alerts = db.get_recent_alerts(limit=10)
    return {
        "status": "online",
        "boards": boards,
        "sensors": sensors,
        "metrics": metrics,
        "latest_readings": metrics.get("latest_readings", {}),
        "recent_records": recent,
        "recent_alerts": alerts,
        "latest_alert": alerts[0] if alerts else None,
    }


@app.get("/api/boards")
def list_boards():
    return db.get_boards()


@app.get("/api/sensors")
def list_sensors(board_id: Optional[str] = None):
    return db.get_sensors(device_id=board_id)


@app.post("/api/simulate/out-of-range")
def trigger_oor(sensor_id: str):
    engine.trigger_anomaly(sensor_id)
    return {"status": "out_of_range_triggered", "reading": engine.process_telemetry_reading(sensor_id)}


@app.post("/api/simulate/reset-sensor")
def reset_sensor(sensor_id: str):
    engine.clear_anomaly(sensor_id)
    return {"status": "sensor_reset", "reading": engine.process_telemetry_reading(sensor_id)}


@app.post("/api/telemetry/ingest")
def ingest(packet: HardwarePacket):
    res = engine.process_telemetry_reading(
        sensor_id=packet.sensor_id,
        custom_reading={
            "sensor_id": packet.sensor_id, "metric_name": packet.metric_name,
            "primary_val": packet.primary_val, "unit": "PPM" if "MQ" in packet.sensor_id else "g",
            "raw_data": packet.raw_data or {"value": packet.primary_val}
        }
    )
    return {"status": "ingested", "record": res}


@app.post("/api/db/clear")
def clear_db():
    db.clear_data()
    return {"status": "database_cleared"}


# ==============================================================================
# 5. Self-Tests & CLI Entrypoint
# ==============================================================================
def run_self_tests() -> None:
    print("=" * 70)
    print("🧪 Running S4 Multi-Board Testbed Self-Tests...")
    print("=" * 70)
    tmp = tempfile.NamedTemporaryFile(suffix=".db", delete=False)
    tmp.close()
    try:
        test_db = StandaloneSensorDatabase(db_path=tmp.name)
        test_eng = StandaloneSensorEngine(db=test_db)

        # Test 1: 3 Boards
        boards = test_db.get_boards()
        assert len(boards) == 3, f"Expected 3 boards, got {len(boards)}"
        print("  ✅ 3 Hardware Boards registered (ESP32 Classical, Arduino Hybrid, ESP32 PQC)")

        # Test 2: 3 Hardware Sensors
        sensors = test_db.get_sensors()
        assert len(sensors) == 3, f"Expected 3 sensors, got {len(sensors)}"
        print("  ✅ 3 Hardware Sensors registered (MQ-2 on Classical ESP32, MPU-6050 on Hybrid Arduino, MQ-135 on PQC ESP32)")

        # Test 3: In-range reading on Classical board
        ok, is_oor, req, status, _ = test_eng.evaluate_out_of_range_policy(
            "MQ2_CLASSICAL", "ESP32_CLASSICAL", "CLASSICAL", 1, "smoke_ppm", 150.0, "PPM", 350.0
        )
        assert ok and not is_oor
        print("  ✅ In-range reading successfully transmitted via Classical mode")

        # Test 4: Out-of-range on Classical board -> Rejected because board is lower level than PQC Level 3
        ok, is_oor, req, status, err = test_eng.evaluate_out_of_range_policy(
            "MQ2_CLASSICAL", "ESP32_CLASSICAL", "CLASSICAL", 1, "smoke_ppm", 450.0, "PPM", 350.0
        )
        assert not ok and is_oor and req == 3
        assert "trying to get the highest encryption level" in err
        assert "lower level (CLASSICAL Level 1)" in err
        print("  ✅ Out-of-range on Classical board rejected (trying to get PQC, board is lower level)")

        # Test 5: Out-of-range on Hybrid board -> Rejected because board is lower level than PQC Level 3
        ok, is_oor, req, status, err = test_eng.evaluate_out_of_range_policy(
            "MPU6050_HYBRID", "ARDUINO_UNO_HYBRID", "HYBRID", 2, "vibration_g", 2.2, "g", 1.40
        )
        assert not ok and is_oor and req == 3
        assert "trying to get the highest encryption level" in err
        assert "lower level (HYBRID Level 2)" in err
        print("  ✅ Out-of-range on Hybrid board rejected (trying to get PQC, board is lower level)")

        # Test 6: Out-of-range on PQC board -> Allowed because board is at highest level (Level 3)
        ok, is_oor, req, status, _ = test_eng.evaluate_out_of_range_policy(
            "MQ135_PQC", "ESP32_PQC", "PQC", 3, "aqi_ppm", 240.0, "PPM", 180.0
        )
        assert ok and is_oor and req == 3
        print("  ✅ Out-of-range on PQC board allowed (board satisfies highest PQC level)")

        print("=" * 70)
        print("🎉 ALL MULTI-BOARD TESTS PASSED WITH 100% SUCCESS!")
        print("=" * 70)
    finally:
        try: os.remove(tmp.name)
        except Exception: pass


def main():
    parser = argparse.ArgumentParser(description="QERIS S4 Standalone Multi-Board IoT Hub")
    parser.add_argument("--host", default="127.0.0.1", help="Host IP")
    parser.add_argument("--port", type=int, default=8080, help="Port number")
    parser.add_argument("--test", action="store_true", help="Run self-tests and exit")
    parser.add_argument("--export-ino", action="store_true", help="Export Arduino sketch to disk")
    args = parser.parse_args()

    if args.test:
        run_self_tests()
        return

    if args.export_ino:
        out = Path("arduino_uno_sensors.ino")
        out.write_text(ARDUINO_SKETCH, encoding="utf-8")
        print(f"[*] Arduino Uno sketch exported to: {out.resolve()}")
        return

    print("=" * 70)
    print("🚀 QERIS S4 Multi-Board Telemetry Hub Starting...")
    print(f"👉 Live Dashboard: http://{args.host}:{args.port}")
    print("=" * 70)
    uvicorn.run(app, host=args.host, port=args.port, log_level="info")


if __name__ == "__main__":
    main()
