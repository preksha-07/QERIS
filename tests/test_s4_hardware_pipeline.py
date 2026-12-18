"""
QERIS S4, Hardware Testbed, & Telemetry Pipeline Integration Tests
"""
import pytest
from fastapi.testclient import TestClient

from qeris.s2.capability_registry import DeviceCapabilityProfile, DeviceRegistry
from qeris.s2.cloud_client import CloudForwardingClient
from qeris.s2.config import DEFAULT_AUTHORITY_ID, SecurityProfile
from qeris.s2.crypto_engine import generate_authority_keypair
from qeris.s2.gateway_service import create_gateway_app
from qeris.s2.policy_schema import FlowPolicyModel, PolicyDocumentModel
from qeris.s2.policy_signer import sign_policy_document
from qeris.s2.policy_store import PolicyStore


@pytest.fixture
def test_setup():
    priv, pub, _ = generate_authority_keypair()
    trusted = {DEFAULT_AUTHORITY_ID: pub}
    import tempfile, os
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
        ram_bytes_available=2 * 1024,
        max_packet_size_mtu=256,
        bridge_assisted=True,
        crypto_endpoint="HOST_BRIDGE",
        bridge_ram_bytes_available=1024 * 1024,
        bridge_max_packet_size_mtu=1500,
    )
    registry.register_device(esp32)
    registry.register_device(uno)

    # Install signed policy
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

    from qeris.s2.config import GatewayConfig
    cfg = GatewayConfig(admin_api_key="qeris-admin-dev-key")
    mock_cloud = CloudForwardingClient(mock_cloud_handler=lambda message: {"status": "STORED"})
    app = create_gateway_app(
        policy_store=store,
        registry=registry,
        trusted_authorities=trusted,
        config=cfg,
        cloud_client=mock_cloud,
    )
    app.state.test_cred_esp32 = cred_esp32
    client = TestClient(app)
    return client


def test_esp32_mode_enforcement(test_setup):
    client = test_setup
    # ESP32 attempting PQC should be rejected because profile only supports CLASSICAL
    res = client.post("/api/v1/flow/check", json={
        "device_id": "esp32_mq135_01",
        "flow_id": "temperature_01",
        "requested_mode": "PQC",
    })
    assert res.status_code == 403
    assert res.json()["decision"] == "REJECT"
    assert "not supported by device profile" in res.json()["reason"]

    # ESP32 with CLASSICAL should succeed
    res_valid = client.post("/api/v1/flow/check", json={
        "device_id": "esp32_mq135_01",
        "flow_id": "temperature_01",
        "requested_mode": "CLASSICAL",
    })
    assert res_valid.status_code == 200
    assert res_valid.json()["decision"] == "ALLOW"


def test_arduino_mode_enforcement(test_setup):
    client = test_setup
    # Arduino attempting HYBRID on patient_telemetry (Floor: HYBRID) should succeed
    res = client.post("/api/v1/flow/check", json={
        "device_id": "arduino_mq2_01",
        "flow_id": "patient_telemetry",
        "requested_mode": "HYBRID",
    })
    assert res.status_code == 200
    assert res.json()["decision"] == "ALLOW"

    # Arduino attempting CLASSICAL on patient_telemetry should be blocked by floor
    res_floor = client.post("/api/v1/flow/check", json={
        "device_id": "arduino_mq2_01",
        "flow_id": "patient_telemetry",
        "requested_mode": "CLASSICAL",
    })
    assert res_floor.status_code == 403
    assert res_floor.json()["decision"] == "REJECT"


def test_telemetry_submission_and_inspection(test_setup):
    import json, time
    from qeris.s2.crypto_adapter import client_generate_key_share, client_derive_session_key
    from qeris.secure_message import MessageContext, MessageEncryptor

    client = test_setup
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

    ctx = MessageContext("esp32_mq135_01", "temperature_01", sess["sensitivity"], sess["policy_version"])
    enc = MessageEncryptor(skey, ctx)
    env_hex = enc.encrypt(json.dumps({"sensor_type": "MQ-135", "raw_adc": 1420, "voltage": 1.144}).encode()).hex()
    telemetry_payload = {
        "device_id": "esp32_mq135_01",
        "flow_id": "temperature_01",
        "session_id": sess["session_id"],
        "encrypted_envelope_hex": env_hex,
    }
    submit_res = client.post("/api/v1/telemetry", json=telemetry_payload)
    assert submit_res.status_code == 200
    event_id = submit_res.json()["event_id"]

    # Now inspect via admin endpoint
    inspect_res = client.get(f"/api/v1/admin/telemetry/{event_id}/inspect", headers={
        "X-Admin-API-Key": "qeris-admin-dev-key"
    })
    assert inspect_res.status_code == 200
    inspect_data = inspect_res.json()
    assert inspect_data["sensor_info"]["sensor_type"] == "MQ-135"
    assert inspect_data["sensor_info"]["raw_adc"] == 1420
    assert inspect_data["cloud_delivery"]["status"] == "FORWARDED_TO_CLOUD"


def test_s4_endpoints(test_setup):
    client = test_setup
    status_res = client.get("/api/v1/admin/s4/status", headers={
        "X-Admin-API-Key": "qeris-admin-dev-key"
    })
    assert status_res.status_code == 200
    assert "status" in status_res.json()

    metrics_res = client.get("/api/v1/admin/s4/metrics", headers={
        "X-Admin-API-Key": "qeris-admin-dev-key"
    })
    assert metrics_res.status_code == 200
