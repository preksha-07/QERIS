"""
QERIS S4 Hardware & Bridge Integration Test Suite
Verifies:
1. Valid Arduino MQ-2 and ESP32 MQ-135 telemetry message processing.
2. Malformed / missing sensor fields rejected with descriptive errors.
3. Out-of-bounds raw ADC rejection.
4. Anti-replay sequence validation (stale or decreasing sequence numbers rejected).
5. Unregistered device rejection.
6. Proper device-to-security-mode mapping (ESP32 -> CLASSICAL L1, Arduino -> HYBRID L2).
7. End-to-end telemetry submission and deep inspection verification.
"""
from __future__ import annotations

import tempfile
import time
import pytest
from fastapi.testclient import TestClient

from firmware.bridge.sensor_bridge import SensorBridge, DEVICE_CONFIG_MAP
from qeris.s2.capability_registry import DeviceCapabilityProfile, DeviceRegistry
from qeris.s2.cloud_client import CloudForwardingClient
from qeris.s2.config import DEFAULT_AUTHORITY_ID, GatewayConfig, SecurityProfile
from qeris.s2.crypto_engine import generate_authority_keypair
from qeris.s2.gateway_service import create_gateway_app
from qeris.s2.policy_schema import FlowPolicyModel, PolicyDocumentModel
from qeris.s2.policy_signer import sign_policy_document
from qeris.s2.policy_store import PolicyStore


@pytest.fixture
def gateway_test_client():
    priv, pub, _ = generate_authority_keypair()
    trusted = {DEFAULT_AUTHORITY_ID: pub}
    tmp_db = tempfile.mktemp(suffix=".db")
    store = PolicyStore(db_path=tmp_db)
    registry = DeviceRegistry()

    # Enroll hardware testbed devices
    from qeris.device_auth import Ed25519DeviceCredential
    cred_esp32 = Ed25519DeviceCredential()
    esp32 = DeviceCapabilityProfile(
        device_id="esp32_mq135_01",
        device_class="esp32_devkit_v1",
        supported_modes=["CLASSICAL"],
        supported_security_profiles=[SecurityProfile.CLASSICAL_ECDH_AESGCM.value],
        ed25519_public_key_hex=cred_esp32.public_key_hex,
        bridge_assisted=True,
        crypto_endpoint="HOST_BRIDGE",
        bridge_ram_bytes_available=1024 * 1024,
        bridge_max_packet_size_mtu=1500,
    )
    uno = DeviceCapabilityProfile(
        device_id="arduino_mq2_01",
        device_class="arduino_uno_r3",
        supported_modes=["CLASSICAL", "HYBRID"],
        supported_security_profiles=[
            SecurityProfile.CLASSICAL_ECDH_AESGCM.value,
            SecurityProfile.HYBRID_X25519_MLKEM_AESGCM.value,
        ],
    )
    registry.register_device(esp32)
    registry.register_device(uno)

    doc = PolicyDocumentModel(
        authority_id=DEFAULT_AUTHORITY_ID,
        policy_version=1,
        policies={
            "temperature_01": FlowPolicyModel(
                flow_id="temperature_01",
                device_scope=["*"],
                sensitivity="LOW",
                minimum_mode="CLASSICAL",
                approved_security_profiles=[SecurityProfile.CLASSICAL_ECDH_AESGCM.value],
            ),
            "patient_telemetry": FlowPolicyModel(
                flow_id="patient_telemetry",
                device_scope=["*"],
                sensitivity="MEDIUM",
                minimum_mode="HYBRID",
                approved_security_profiles=[
                    SecurityProfile.HYBRID_X25519_MLKEM_AESGCM.value,
                ],
            ),
        },
    )
    envelope = sign_policy_document(doc, priv)
    store.install_policy(envelope, trusted)

    cfg = GatewayConfig(admin_api_key="qeris-admin-dev-key")
    mock_cloud = CloudForwardingClient(mock_cloud_handler=lambda message: {"status": "STORED"})
    app = create_gateway_app(
        policy_store=store,
        registry=registry,
        trusted_authorities=trusted,
        config=cfg,
        cloud_client=mock_cloud,
    )
    client = TestClient(app)
    app.state.test_cred_esp32 = cred_esp32
    return client


def test_device_mode_mapping():
    """Verify that firmware bridge has authoritative immutable device-to-mode mappings."""
    assert DEVICE_CONFIG_MAP["esp32_mq135_01"]["assigned_mode"] == "CLASSICAL"
    assert DEVICE_CONFIG_MAP["esp32_mq135_01"]["assigned_level"] == 1
    assert DEVICE_CONFIG_MAP["arduino_mq2_01"]["assigned_mode"] == "HYBRID"
    assert DEVICE_CONFIG_MAP["arduino_mq2_01"]["assigned_level"] == 2


def test_bridge_validation_valid_messages():
    """Verify valid Arduino and ESP32 telemetry structures."""
    bridge = SensorBridge()

    arduino_msg = {
        "device_id": "arduino_mq2_01",
        "flow_id": "patient_telemetry",
        "sensor_type": "MQ-2",
        "raw_adc": 412,
        "voltage": 2.014,
        "sequence": 1,
        "timestamp_ms": 12000,
    }
    is_valid, err = bridge.validate_message(arduino_msg)
    assert is_valid is True
    assert err == "OK"

    esp32_msg = {
        "device_id": "esp32_mq135_01",
        "flow_id": "temperature_01",
        "sensor_type": "MQ-135",
        "raw_adc": 1250,
        "voltage": 3.012,
        "sequence": 1,
        "timestamp_ms": 14000,
    }
    is_valid, err = bridge.validate_message(esp32_msg)
    assert is_valid is True
    assert err == "OK"


def test_bridge_validation_missing_fields():
    """Verify rejection when mandatory sensor readings or identifiers are missing."""
    bridge = SensorBridge()
    bad_msg = {
        "device_id": "arduino_mq2_01",
        "sensor_type": "MQ-2",
        "voltage": 2.014,
        # missing flow_id, raw_adc, sequence
    }
    is_valid, err = bridge.validate_message(bad_msg)
    assert is_valid is False
    assert "Missing required telemetry field" in err


def test_bridge_validation_unregistered_device():
    """Verify rejection when device_id is unknown."""
    bridge = SensorBridge()
    unreg_msg = {
        "device_id": "rogue_esp32_99",
        "flow_id": "temperature_01",
        "sensor_type": "MQ-135",
        "raw_adc": 500,
        "voltage": 1.5,
        "sequence": 1,
    }
    is_valid, err = bridge.validate_message(unreg_msg)
    assert is_valid is False
    assert "Unregistered device_id" in err


def test_bridge_validation_out_of_bounds_adc():
    """Verify rejection when ADC values violate 12-bit physical bounds."""
    bridge = SensorBridge()
    oob_msg = {
        "device_id": "arduino_mq2_01",
        "flow_id": "patient_telemetry",
        "sensor_type": "MQ-2",
        "raw_adc": 99999,  # Impossible physical ADC
        "voltage": 2.0,
        "sequence": 1,
    }
    is_valid, err = bridge.validate_message(oob_msg)
    assert is_valid is False
    assert "Out-of-bounds raw_adc" in err


def test_bridge_anti_replay_sequence():
    """Verify that repeated or non-monotonic sequence numbers are blocked."""
    bridge = SensorBridge()
    msg1 = {
        "device_id": "arduino_mq2_01",
        "flow_id": "patient_telemetry",
        "sensor_type": "MQ-2",
        "raw_adc": 350,
        "voltage": 1.71,
        "sequence": 10,
    }
    msg2_replay = {
        "device_id": "arduino_mq2_01",
        "flow_id": "patient_telemetry",
        "sensor_type": "MQ-2",
        "raw_adc": 355,
        "voltage": 1.73,
        "sequence": 10,  # Duplicate sequence
    }
    msg3_older = {
        "device_id": "arduino_mq2_01",
        "flow_id": "patient_telemetry",
        "sensor_type": "MQ-2",
        "raw_adc": 360,
        "voltage": 1.75,
        "sequence": 8,   # Decreased sequence
    }
    msg4_valid = {
        "device_id": "arduino_mq2_01",
        "flow_id": "patient_telemetry",
        "sensor_type": "MQ-2",
        "raw_adc": 365,
        "voltage": 1.78,
        "sequence": 11,  # Strictly increasing
    }

    assert bridge.validate_message(msg1)[0] is True
    assert bridge.validate_message(msg2_replay)[0] is False
    assert bridge.validate_message(msg3_older)[0] is False
    assert bridge.validate_message(msg4_valid)[0] is True


def test_end_to_end_bridge_to_gateway_pipeline(gateway_test_client):
    """Verify end-to-end admission-first telemetry flow from bridge to gateway inspection."""
    import json
    from qeris.s2.crypto_adapter import client_generate_key_share, client_derive_session_key
    from qeris.secure_message import MessageContext, MessageEncryptor

    client = gateway_test_client
    cred = client.app.state.test_cred_esp32
    c_share, c_state = client_generate_key_share("CLASSICAL")
    d = client.post("/api/v1/handshake/initiate", json={
        "device_id": "esp32_mq135_01",
        "flow_id": "temperature_01",
        "supported_profiles": ["CLASSICAL"],
        "client_key_share_hex": c_share.hex(),
    }).json()
    skey, _ = client_derive_session_key(
        "CLASSICAL",
        bytes.fromhex(d["server_key_share_hex"]),
        c_state,
        device_id="esp32_mq135_01",
        flow_id="temperature_01",
        sensitivity=d["sensitivity"],
        policy_version=d["policy_version"],
        expected_handshake_id=d["handshake_id"],
    )
    ts = int(time.time())
    sig = cred.sign_authentication_message(
        device_id="esp32_mq135_01",
        handshake_id=d["handshake_id"],
        challenge_nonce=bytes.fromhex(d["challenge_nonce_hex"]),
        timestamp=ts,
    )
    sess = client.post("/api/v1/handshake/complete", json={
        "authorization_id": d["authorization_id"],
        "device_id": "esp32_mq135_01",
        "flow_id": "temperature_01",
        "negotiated_profile": d["selected_security_profile"],
        "handshake_id": d["handshake_id"],
        "challenge_nonce_hex": d["challenge_nonce_hex"],
        "timestamp": ts,
        "signature_hex": sig.hex(),
    }).json()

    inner_payload = {
        "device_id": "esp32_mq135_01",
        "flow_id": "temperature_01",
        "sensor_type": "MQ-135",
        "raw_adc": 1380,
        "voltage": 3.332,
        "sequence": 42,
        "timestamp_ms": int(time.time() * 1000),
        "status": "NOMINAL",
    }
    ctx = MessageContext("esp32_mq135_01", "temperature_01", sess["sensitivity"], sess["policy_version"])
    enc = MessageEncryptor(skey, ctx)
    telemetry_payload = {
        "device_id": "esp32_mq135_01",
        "flow_id": "temperature_01",
        "session_id": sess["session_id"],
        "encrypted_envelope_hex": enc.encrypt(json.dumps(inner_payload).encode()).hex(),
    }
    res = client.post("/api/v1/telemetry", json=telemetry_payload)
    assert res.status_code == 200
    event_id = res.json()["event_id"]

    # Verify admin inspection displays full 4-section data
    inspect_res = client.get(
        f"/api/v1/admin/telemetry/{event_id}/inspect",
        headers={"X-Admin-API-Key": "qeris-admin-dev-key"}
    )
    assert inspect_res.status_code == 200
    data = inspect_res.json()
    assert data["sensor_info"]["device_id"] == "esp32_mq135_01"
    assert data["sensor_info"]["sensor_type"] == "MQ-135"
    assert data["sensor_info"]["raw_adc"] == 1380
    assert data["cloud_delivery"]["status"] == "FORWARDED_TO_CLOUD"
