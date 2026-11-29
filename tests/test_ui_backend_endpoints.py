"""
Targeted tests for UI-to-Backend aligned endpoints in QERIS Gateway.
Verifies:
1. /api/v1/gateway/status returns real registered_devices_count, verified_flows_count, authority_id
2. /api/v1/check-flow alias works identically to /check-flow
3. /api/v1/crypto-demo executes authentic KEM exchange (Classical, Hybrid, PQC) and AES-256-GCM
4. /api/v1/admin/security-events and /security-events extract security violations from audit logs
5. /api/v1/admin/devices returns enrolled devices with capability profiles
6. /api/v1/admin/policy returns active flow policies
"""
import pytest
from fastapi.testclient import TestClient

from qeris.s2.capability_registry import DeviceCapabilityProfile, DeviceRegistry
from qeris.s2.config import BaselineMode, GatewayConfig, SecurityProfile
from qeris.s2.crypto_engine import generate_authority_keypair
from qeris.s2.gateway_service import create_gateway_app
from qeris.s2.policy_schema import FlowPolicyModel, PolicyDocumentModel
from qeris.s2.policy_signer import sign_policy_document
from qeris.s2.policy_store import PolicyStore


@pytest.fixture
def test_app():
    policy_store = PolicyStore()
    registry = DeviceRegistry()
    priv, pub, _ = generate_authority_keypair()
    trusted = {"TEST-AUTH": pub}

    dev = DeviceCapabilityProfile(
        device_id="dev-test-01",
        device_class="esp32_constrained",
        supported_modes=["CLASSICAL", "HYBRID", "PQC"],
        supported_security_profiles=[
            SecurityProfile.CLASSICAL_ECDH_AESGCM.value,
            SecurityProfile.HYBRID_X25519_MLKEM_AESGCM.value,
            SecurityProfile.PQC_MLKEM512_AESGCM.value,
        ],
        ram_bytes_available=320 * 1024,
        max_packet_size_mtu=1280,
    )
    registry.register_device(dev)

    doc = PolicyDocumentModel(
        authority_id="TEST-AUTH",
        policy_version=1,
        policies={
            "flow-test-01": FlowPolicyModel(
                flow_id="flow-test-01",
                device_scope=["*"],
                sensitivity="CRITICAL",
                minimum_mode="PQC",
                approved_security_profiles=[SecurityProfile.PQC_MLKEM512_AESGCM.value],
            )
        },
    )
    envelope = sign_policy_document(doc, priv)
    policy_store.install_policy(envelope, trusted)

    cfg = GatewayConfig(admin_api_key="test-admin-key", baseline_mode=BaselineMode.FULL_GATEWAY)
    app = create_gateway_app(
        policy_store=policy_store,
        registry=registry,
        trusted_authorities=trusted,
        config=cfg,
    )
    return app


def test_gateway_status_metrics(test_app):
    client = TestClient(test_app)
    res = client.get("/api/v1/gateway/status")
    assert res.status_code == 200
    data = res.json()
    assert data["status"] == "ONLINE"
    assert data["registered_devices_count"] >= 1
    assert data["verified_flows_count"] >= 1
    assert data["authority_id"] == "TEST-AUTH"


def test_check_flow_api_alias(test_app):
    client = TestClient(test_app)
    payload = {
        "device_id": "dev-test-01",
        "flow_id": "flow-test-01",
        "requested_mode": "PQC",
        "requested_profile": SecurityProfile.PQC_MLKEM512_AESGCM.value,
    }
    # Test both /check-flow and /api/v1/check-flow
    res1 = client.post("/check-flow", json=payload)
    res2 = client.post("/api/v1/check-flow", json=payload)
    assert res1.status_code == 200
    assert res2.status_code == 200
    assert res1.json()["decision"] == "ALLOW"
    assert res2.json()["decision"] == "ALLOW"


def test_crypto_demo_execution(test_app):
    client = TestClient(test_app)
    for mode in ["CLASSICAL", "HYBRID", "PQC"]:
        payload = {
            "device_id": "dev-test-01",
            "flow_id": "flow-test-01",
            "requested_mode": mode,
            "message": f"Hello from test {mode}",
        }
        res = client.post("/api/v1/crypto-demo", json=payload)
        assert res.status_code == 200
        data = res.json()
        assert data["status"] == "SUCCESS"
        assert data["crypto_status"] == "SECURE"
        assert len(data["ciphertext_hex"]) > 0
        assert len(data["kem_encapsulated_key_hex"]) > 0
        assert data["decrypted_message"] == f"Hello from test {mode}"


def test_security_events_endpoint(test_app):
    client = TestClient(test_app)
    # Cause a downgrade rejection
    downgrade_payload = {
        "device_id": "dev-test-01",
        "flow_id": "flow-test-01",
        "requested_mode": "CLASSICAL",
        "requested_profile": SecurityProfile.CLASSICAL_ECDH_AESGCM.value,
    }
    check_res = client.post("/check-flow", json=downgrade_payload)
    assert check_res.status_code == 403
    assert check_res.json()["decision"] == "REJECT"

    # Now verify security-events endpoint extracts it
    sec_res = client.get("/api/v1/admin/security-events", headers={"X-Admin-Key": "test-admin-key"})
    assert sec_res.status_code == 200
    events = sec_res.json()["events"]
    assert len(events) >= 1
    assert any(e["flow_id"] == "flow-test-01" and e["decision"] == "REJECT" for e in events)


def test_admin_devices_and_policies(test_app):
    client = TestClient(test_app)
    # Devices
    dev_res = client.get("/api/v1/admin/devices", headers={"X-Admin-Key": "test-admin-key"})
    assert dev_res.status_code == 200
    assert dev_res.json()["count"] >= 1
    assert any(d["device_id"] == "dev-test-01" for d in dev_res.json()["devices"])

    # Policy
    pol_res = client.get("/api/v1/admin/policy", headers={"X-Admin-Key": "test-admin-key"})
    assert pol_res.status_code == 200
    assert pol_res.json()["active"] is True
    assert "flow-test-01" in pol_res.json()["flows"]
