import json
import time
import urllib.request
import urllib.error
import serial

PORT = "COM11"
BAUD = 115200
INGEST_URL = "http://127.0.0.1:8080/ingest"

print(f"QERIS Arduino adapter starting: {PORT} at {BAUD} baud")
print(f"Forwarding telemetry to {INGEST_URL}")

with serial.Serial(PORT, BAUD, timeout=1) as ser:
    time.sleep(2)
    print(f"Connected to {PORT}. Waiting for sensor telemetry...")

    while True:
        raw = ser.readline()

        if not raw:
            continue

        line = raw.decode("utf-8", errors="replace").strip()

        if not line.startswith("{"):
            continue

        try:
            record = json.loads(line)
        except json.JSONDecodeError:
            print("[SKIP] Invalid JSON")
            continue

        required = {
            "device_id", "flow_id", "sensor_type",
            "raw_adc", "voltage", "sequence"
        }

        if not required.issubset(record):
            continue

        if record["device_id"] not in {
            "arduino_mq2_01", "esp32_mq135_01"
        }:
            print(f"[SKIP] Unrecognized device: {record.get('device_id')}")
            continue

        payload = json.dumps(record).encode("utf-8")
        request = urllib.request.Request(
            INGEST_URL,
            data=payload,
            headers={"Content-Type": "application/json"},
            method="POST"
        )

        try:
            with urllib.request.urlopen(request, timeout=5) as response:
                print(
                    f"[TELEMETRY] Device={record['device_id']} | "
                    f"Flow={record['flow_id']} | "
                    f"ADC={record.get('raw_adc')} | "
                    f"Status={record.get('status')} | "
                    f"HTTP {response.status}"
                )
        except urllib.error.HTTPError as exc:
            error_body = exc.read().decode(errors="replace")
            print(
                f"[HTTP ERROR] "
                f"Device={record.get('device_id')} | "
                f"Flow={record.get('flow_id')} | "
                f"ADC={record.get('raw_adc')} | "
                f"Status={record.get('status')} | "
                f"HTTP {exc.code}: {error_body}"
            )
        except Exception as exc:
            print(f"[DELIVERY ERROR] {exc}")
