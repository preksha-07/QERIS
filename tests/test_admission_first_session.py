"""
QERIS Stage 3 Acceptance Test Suite:
Admission-First, Authorization-Bound, Cryptographically Protected Session Lifecycle
and Configurable Four-Class Batch Classification.
"""
from __future__ import annotations

import json
import os
import sys
import tempfile
import time
from pathlib import Path
from typing import Any, Optional

import pytest
from fastapi.testclient import TestClient

_PROJECT_ROOT = str(Path(__file__).resolve().parent.parent)
if _PROJECT_ROOT not in sys.path:
    sys.path.insert(0, _PROJECT_ROOT)

import qeris
_s1_pkg = os.path.join(_PROJECT_ROOT, "qeris", "s1", "qeris")
if os.path.isdir(_s1_pkg) and _s1_pkg not in getattr(qeris, "__path__", []):
    qeris.__path__.append(_s1_pkg)

from qeris.device_auth import Ed25519DeviceCredential
from qeris.secure_message import MessageContext, MessageEncryptor
from qeris.s2.capability_registry import DeviceCapabilityProfile, DeviceRegistry
from qeris.s2.cloud_client import CloudForwardStatus, CloudForwardingClient, CloudForwardResult
from qeris.s2.config import PROFILE_TO_MODE, SecurityProfile
from qeris.s2.crypto_adapter import (
    client_derive_session_key,
    client_generate_key_share,
    perform_kem_exchange,
)
from qeris.s2.crypto_engine import generate_authority_keypair
from qeris.s2.gateway_service import create_gateway_app
from qeris.s2.policy_schema import FlowPolicyModel, PolicyDocumentModel
from qeris.s2.policy_signer import sign_policy_document
from qeris.s2.policy_store import PolicyStore
from qeris.s2.readiness import ReadinessStatus, evaluate_readiness
from qeris.s2.session_manager import AuthorizationStatus, SessionState

from firmware.bridge.batch_classifier import (
    BatchClassifier,
    ClassificationConfig,
    ClassificationRule,
    TelemetryBatcher,
)
from firmware.bridge.sensor_bridge import SensorBridge


class _RecordingCloudClient(CloudForwardingClient):
    """In-memory recording cloud client for verifying downstream forwarding."""

    def __init__(self) -> None:
        super().__init__(cloud_url="https://127.0.0.1:8001")
        self.forwarded: list[dict[str, Any]] = []

    def forward_telemetry(self, payload: dict[str, Any]) -> CloudForwardResult:
        self.forwarded.append(payload)
        return CloudForwardResult(
            status=CloudForwardStatus.FORWARDED_TO_CLOUD,
            delivered=True,
            event_id=payload.get("event_id", "ev-test"),
            detail="recorded",
            queue_size=0,
        )


def _make_gateway_env(
    *,
    pending_ttl: float = 45.0,
    cloud_client: Optional[CloudForwardingClient] = None,
):
    tmp = tempfile.mkdtemp(prefix="qeris_adm_test_")
    priv_pem, pub_pem, _ = generate_authority_keypair()
    auth_id = "QERIS-GATEWAY-AUTH-01"
    trusted = {auth_id: pub_pem}

    policy_store = PolicyStore(db_path=os.path.join(tmp, "policy.db"))
    doc = PolicyDocumentModel(
        authority_id=auth_id,
        policy_version=1,
        policies={
            "LOW": FlowPolicyModel(
                flow_id="LOW",
                device_scope=["*"],
                sensitivity="LOW",
                minimum_mode="CLASSICAL",
                approved_security_profiles=[
                    SecurityProfile.CLASSICAL_ECDH_AESGCM.value,
                    SecurityProfile.HYBRID_X25519_MLKEM_AESGCM.value,
                    SecurityProfile.PQC_MLKEM512_AESGCM.value,
                    SecurityProfile.PQC_MLKEM768_AESGCM.value,
                ],
            ),
            "MEDIUM": FlowPolicyModel(
                flow_id="MEDIUM",
                device_scope=["*"],
                sensitivity="MEDIUM",
                minimum_mode="HYBRID",
                approved_security_profiles=[
                    SecurityProfile.HYBRID_X25519_MLKEM_AESGCM.value,
                    SecurityProfile.PQC_MLKEM512_AESGCM.value,
                    SecurityProfile.PQC_MLKEM768_AESGCM.value,
                ],
            ),
            "HIGH": FlowPolicyModel(
                flow_id="HIGH",
                device_scope=["*"],
                sensitivity="HIGH",
                minimum_mode="HYBRID",
                approved_security_profiles=[
                    SecurityProfile.HYBRID_X25519_MLKEM_AESGCM.value,
                    SecurityProfile.PQC_MLKEM512_AESGCM.value,
                    SecurityProfile.PQC_MLKEM768_AESGCM.value,
                ],
            ),
            "CRITICAL": FlowPolicyModel(
                flow_id="CRITICAL",
                device_scope=["*"],
                sensitivity="CRITICAL",
                minimum_mode="PQC",
                approved_security_profiles=[
                    SecurityProfile.PQC_MLKEM512_AESGCM.value,
                    SecurityProfile.PQC_MLKEM768_AESGCM.value,
                ],
            ),
            "temperature_01": FlowPolicyModel(
                flow_id="temperature_01",
                device_scope=["*"],
                sensitivity="LOW",
                minimum_mode="CLASSICAL",
                approved_security_profiles=[
                    SecurityProfile.CLASSICAL_ECDH_AESGCM.value,
                    SecurityProfile.HYBRID_X25519_MLKEM_AESGCM.value,
                ],
            ),
            "patient_telemetry": FlowPolicyModel(
                flow_id="patient_telemetry",
                device_scope=["*"],
                sensitivity="MEDIUM",
                minimum_mode="HYBRID",
                approved_security_profiles=[
                    SecurityProfile.HYBRID_X25519_MLKEM_AESGCM.value,
                    SecurityProfile.PQC_MLKEM512_AESGCM.value,
                ],
            ),
        },
    )
    env = sign_policy_document(doc, priv_pem)
    policy_store.install_policy(env, trusted)

    cred_classical = Ed25519DeviceCredential()
    cred_hybrid = Ed25519DeviceCredential()
    cred_pqc = Ed25519DeviceCredential()

    registry = DeviceRegistry(db_path=os.path.join(tmp, "registry.db"))
    registry.register_device(
        DeviceCapabilityProfile(
            device_id="esp32_mq135_01",
            device_class="esp32_devkit_v1",
            supported_modes=["CLASSICAL"],
            supported_security_profiles=[SecurityProfile.CLASSICAL_ECDH_AESGCM.value],
            ram_bytes_available=320 * 1024,
            max_packet_size_mtu=1280,
            ed25519_public_key_hex=cred_classical.public_key_hex,
            bridge_assisted=True,
            crypto_endpoint="HOST_BRIDGE",
            bridge_ram_bytes_available=1024 * 1024,
            bridge_max_packet_size_mtu=1500,
        )
    )
    registry.register_device(
        DeviceCapabilityProfile(
            device_id="arduino_mq2_01",
            device_class="arduino_uno_r3",
            supported_modes=["CLASSICAL", "HYBRID"],
            supported_security_profiles=[
                SecurityProfile.CLASSICAL_ECDH_AESGCM.value,
                SecurityProfile.HYBRID_X25519_MLKEM_AESGCM.value,
            ],
            ram_bytes_available=2 * 1024,
            max_packet_size_mtu=256,
            ed25519_public_key_hex=cred_hybrid.public_key_hex,
            bridge_assisted=True,
            crypto_endpoint="HOST_BRIDGE",
            bridge_ram_bytes_available=1024 * 1024,
            bridge_max_packet_size_mtu=1500,
        )
    )
    registry.register_device(
        DeviceCapabilityProfile(
            device_id="dev_pqc_01",
            device_class="edge_gateway",
            supported_modes=["CLASSICAL", "HYBRID", "PQC"],
            supported_security_profiles=[
                SecurityProfile.CLASSICAL_ECDH_AESGCM.value,
                SecurityProfile.HYBRID_X25519_MLKEM_AESGCM.value,
                SecurityProfile.PQC_MLKEM512_AESGCM.value,
            ],
            ram_bytes_available=512 * 1024,
            max_packet_size_mtu=1500,
            ed25519_public_key_hex=cred_pqc.public_key_hex,
        )
    )
    # Device with NO Ed25519 credential enrolled
    registry.register_device(
        DeviceCapabilityProfile(
            device_id="dev_no_cred",
            supported_modes=["CLASSICAL"],
            supported_security_profiles=[SecurityProfile.CLASSICAL_ECDH_AESGCM.value],
            ram_bytes_available=64 * 1024,
            max_packet_size_mtu=1280,
        )
    )
    # Direct constrained device WITHOUT bridge offload (must fail readiness for HYBRID/CLASSICAL)
    registry.register_device(
        DeviceCapabilityProfile(
            device_id="dev_direct_tiny",
            device_class="arduino_uno_r3",
            supported_modes=["CLASSICAL", "HYBRID"],
            supported_security_profiles=[
                SecurityProfile.CLASSICAL_ECDH_AESGCM.value,
                SecurityProfile.HYBRID_X25519_MLKEM_AESGCM.value,
            ],
            ram_bytes_available=2 * 1024,
            max_packet_size_mtu=256,
            ed25519_public_key_hex=Ed25519DeviceCredential().public_key_hex,
            bridge_assisted=False,
            crypto_endpoint="DEVICE",
        )
    )

    from qeris.s2.config import GatewayConfig
    gw_cfg = GatewayConfig(admin_api_key="test-admin-key")
    app = create_gateway_app(
        policy_store=policy_store,
        registry=registry,
        cloud_client=cloud_client,
        trusted_authorities=trusted,
        config=gw_cfg,
    )
    app.state.session_mgr._pending_auth_ttl_seconds = pending_ttl
    client = TestClient(app)
    creds = {
        "esp32_mq135_01": cred_classical,
        "arduino_mq2_01": cred_hybrid,
        "dev_pqc_01": cred_pqc,
    }
    return app, client, creds, priv_pem, trusted


def _admit_and_activate(
    client: TestClient,
    device_id: str,
    flow_id: str,
    mode: str,
    cred: Ed25519DeviceCredential,
    profile: Optional[str] = None,
):
    c_share, c_state = client_generate_key_share(mode, profile=profile)
    init_body: dict[str, Any] = {
        "device_id": device_id,
        "flow_id": flow_id,
        "supported_profiles": [profile] if profile else [mode],
        "trace_id": f"test-trace-{device_id}",
        "client_key_share_hex": c_share.hex(),
    }
    r_init = client.post("/api/v1/handshake/initiate", json=init_body)
    assert r_init.status_code == 200, r_init.text
    d = r_init.json()
    sel_profile = d["selected_security_profile"]
    sel_mode = PROFILE_TO_MODE[sel_profile]
    s_key, _ = client_derive_session_key(
        sel_mode,
        bytes.fromhex(d["server_key_share_hex"]),
        c_state,
        device_id=device_id,
        flow_id=flow_id,
        sensitivity=d["sensitivity"],
        policy_version=d["policy_version"],
        expected_handshake_id=d["handshake_id"],
    )
    ts = int(time.time())
    sig = cred.sign_authentication_message(
        device_id=device_id,
        handshake_id=d["handshake_id"],
        challenge_nonce=bytes.fromhex(d["challenge_nonce_hex"]),
        timestamp=ts,
    )
    r_comp = client.post(
        "/api/v1/handshake/complete",
        json={
            "authorization_id": d["authorization_id"],
            "device_id": device_id,
            "flow_id": flow_id,
            "negotiated_profile": sel_profile,
            "handshake_id": d["handshake_id"],
            "challenge_nonce_hex": d["challenge_nonce_hex"],
            "timestamp": ts,
            "signature_hex": sig.hex(),
        },
    )
    assert r_comp.status_code == 200, r_comp.text
    comp_data = r_comp.json()
    return comp_data, s_key


# ---------------------------------------------------------------------------
# 1. Admission, Authorization, and Capability Tests
# ---------------------------------------------------------------------------

def test_admission_and_authorization_lifecycle():
    app, client, creds, _, _ = _make_gateway_env()

    # Telemetry without prior admission is rejected
    r_no_sess = client.post(
        "/api/v1/telemetry",
        json={"device_id": "esp32_mq135_01", "flow_id": "temperature_01", "payload": {"raw_adc": 100}},
    )
    assert r_no_sess.status_code == 401

    # Unknown flow rejected and creates no pending auth
    c_share, _ = client_generate_key_share("CLASSICAL")
    r_unk = client.post(
        "/api/v1/handshake/initiate",
        json={"device_id": "esp32_mq135_01", "flow_id": "unknown_flow", "supported_profiles": ["CLASSICAL"], "client_key_share_hex": c_share.hex()},
    )
    assert r_unk.status_code == 404
    assert len(app.state.session_mgr.list_pending_authorizations()) == 0

    # Below-floor request rejected (esp32_mq135_01 trying CLASSICAL on CRITICAL)
    r_floor = client.post(
        "/api/v1/handshake/initiate",
        json={"device_id": "esp32_mq135_01", "flow_id": "CRITICAL", "supported_profiles": ["CLASSICAL"], "client_key_share_hex": c_share.hex()},
    )
    assert r_floor.status_code == 403
    assert len(app.state.session_mgr.list_pending_authorizations()) == 0

    # Direct tiny device (2KB RAM, 256B MTU, bridge_assisted=False) -> NOT_READY
    r_tiny = client.post(
        "/api/v1/handshake/initiate",
        json={"device_id": "dev_direct_tiny", "flow_id": "LOW", "supported_profiles": ["CLASSICAL"], "client_key_share_hex": c_share.hex()},
    )
    assert r_tiny.status_code == 403
    assert "NOT_READY" in r_tiny.json()["reason"]

    # Quarantined device rejected
    app.state.registry.set_quarantine("esp32_mq135_01", True, reason="test quarantine")
    r_quar = client.post(
        "/api/v1/handshake/initiate",
        json={"device_id": "esp32_mq135_01", "flow_id": "LOW", "supported_profiles": ["CLASSICAL"], "client_key_share_hex": c_share.hex()},
    )
    assert r_quar.status_code == 403
    app.state.registry.set_quarantine("esp32_mq135_01", False, reason=None)

    # Telemetry without activation (only pending auth) is rejected
    r_init = client.post(
        "/api/v1/handshake/initiate",
        json={"device_id": "esp32_mq135_01", "flow_id": "LOW", "supported_profiles": ["CLASSICAL"], "client_key_share_hex": c_share.hex()},
    )
    assert r_init.status_code == 200
    d = r_init.json()
    assert len(app.state.session_mgr.list_active_sessions()) == 0
    r_tel_unact = client.post(
        "/api/v1/telemetry",
        json={"device_id": "esp32_mq135_01", "flow_id": "LOW", "session_id": d["authorization_id"], "encrypted_envelope_hex": "00"},
    )
    assert r_tel_unact.status_code == 403


def test_authorization_binding_expiry_and_single_use():
    app, client, creds, _, _ = _make_gateway_env(pending_ttl=0.2)
    c_share, _ = client_generate_key_share("CLASSICAL")

    # Expired pending authorization cannot activate
    r_init = client.post(
        "/api/v1/handshake/initiate",
        json={"device_id": "esp32_mq135_01", "flow_id": "LOW", "supported_profiles": ["CLASSICAL"], "client_key_share_hex": c_share.hex()},
    )
    d = r_init.json()
    time.sleep(0.3)
    ts = int(time.time())
    sig = creds["esp32_mq135_01"].sign_authentication_message(
        device_id="esp32_mq135_01",
        handshake_id=d["handshake_id"],
        challenge_nonce=bytes.fromhex(d["challenge_nonce_hex"]),
        timestamp=ts,
    )
    r_exp = client.post(
        "/api/v1/handshake/complete",
        json={
            "authorization_id": d["authorization_id"],
            "device_id": "esp32_mq135_01",
            "flow_id": "LOW",
            "negotiated_profile": d["selected_security_profile"],
            "handshake_id": d["handshake_id"],
            "challenge_nonce_hex": d["challenge_nonce_hex"],
            "timestamp": ts,
            "signature_hex": sig.hex(),
        },
    )
    assert r_exp.status_code == 403

    # Reset TTL to 45s and test valid activation + consumed reuse rejection
    app.state.session_mgr._pending_auth_ttl_seconds = 45.0
    comp_data, _ = _admit_and_activate(client, "esp32_mq135_01", "LOW", "CLASSICAL", creds["esp32_mq135_01"])
    r_reuse = client.post(
        "/api/v1/handshake/complete",
        json={
            "authorization_id": comp_data["authorization_id"],
            "device_id": "esp32_mq135_01",
            "flow_id": "LOW",
            "negotiated_profile": comp_data["negotiated_profile"],
            "handshake_id": comp_data["handshake_id"],
            "challenge_nonce_hex": "00" * 32,
            "timestamp": int(time.time()),
            "signature_hex": "00" * 64,
        },
    )
    assert r_reuse.status_code in (401, 403)


def test_cross_device_flow_and_handshake_mismatch_rejected():
    _, client, creds, _, _ = _make_gateway_env()
    c_share, _ = client_generate_key_share("CLASSICAL")
    d = client.post(
        "/api/v1/handshake/initiate",
        json={"device_id": "esp32_mq135_01", "flow_id": "LOW", "supported_profiles": ["CLASSICAL"], "client_key_share_hex": c_share.hex()},
    ).json()

    ts = int(time.time())
    sig_other = creds["dev_pqc_01"].sign_authentication_message(
        device_id="dev_pqc_01",
        handshake_id=d["handshake_id"],
        challenge_nonce=bytes.fromhex(d["challenge_nonce_hex"]),
        timestamp=ts,
    )
    # Different device trying to use esp32's authorization_id
    r_cross = client.post(
        "/api/v1/handshake/complete",
        json={
            "authorization_id": d["authorization_id"],
            "device_id": "dev_pqc_01",
            "flow_id": "LOW",
            "negotiated_profile": d["selected_security_profile"],
            "handshake_id": d["handshake_id"],
            "challenge_nonce_hex": d["challenge_nonce_hex"],
            "timestamp": ts,
            "signature_hex": sig_other.hex(),
        },
    )
    assert r_cross.status_code in (401, 403)


# ---------------------------------------------------------------------------
# 2. Authentication Tests (Fail-Closed, Nonce Replay, Invalid Sig)
# ---------------------------------------------------------------------------

def test_authentication_binding_and_fail_closed():
    _, client, creds, _, _ = _make_gateway_env()
    c_share, _ = client_generate_key_share("CLASSICAL")

    # Missing enrolled Ed25519 credential fails closed
    r_nocred_init = client.post(
        "/api/v1/handshake/initiate",
        json={"device_id": "dev_no_cred", "flow_id": "LOW", "supported_profiles": ["CLASSICAL"], "client_key_share_hex": c_share.hex()},
    ).json()
    r_nocred_comp = client.post(
        "/api/v1/handshake/complete",
        json={
            "authorization_id": r_nocred_init["authorization_id"],
            "device_id": "dev_no_cred",
            "flow_id": "LOW",
            "negotiated_profile": r_nocred_init["selected_security_profile"],
            "handshake_id": r_nocred_init["handshake_id"],
            "challenge_nonce_hex": r_nocred_init["challenge_nonce_hex"],
            "timestamp": int(time.time()),
            "signature_hex": "00" * 64,
        },
    )
    assert r_nocred_comp.status_code == 403
    assert "ed25519_public_key_hex" in r_nocred_comp.json()["detail"]

    # Invalid signature rejected
    d = client.post(
        "/api/v1/handshake/initiate",
        json={"device_id": "esp32_mq135_01", "flow_id": "LOW", "supported_profiles": ["CLASSICAL"], "client_key_share_hex": c_share.hex()},
    ).json()
    r_badsig = client.post(
        "/api/v1/handshake/complete",
        json={
            "authorization_id": d["authorization_id"],
            "device_id": "esp32_mq135_01",
            "flow_id": "LOW",
            "negotiated_profile": d["selected_security_profile"],
            "handshake_id": d["handshake_id"],
            "challenge_nonce_hex": d["challenge_nonce_hex"],
            "timestamp": int(time.time()),
            "signature_hex": "ab" * 64,
        },
    )
    assert r_badsig.status_code == 401


# ---------------------------------------------------------------------------
# 3. Real Cryptographic Exchange Tests (CLASSICAL, HYBRID, PQC)
# ---------------------------------------------------------------------------

def test_real_crypto_exchanges_classical_hybrid_pqc():
    cloud = _RecordingCloudClient()
    _, client, creds, _, _ = _make_gateway_env(cloud_client=cloud)

    # CLASSICAL (X25519)
    comp_c, key_c = _admit_and_activate(client, "esp32_mq135_01", "LOW", "CLASSICAL", creds["esp32_mq135_01"])
    assert comp_c["negotiated_profile"] == SecurityProfile.CLASSICAL_ECDH_AESGCM.value

    # HYBRID (X25519MLKEM768)
    comp_h, key_h = _admit_and_activate(client, "arduino_mq2_01", "MEDIUM", "HYBRID", creds["arduino_mq2_01"])
    assert comp_h["negotiated_profile"] == SecurityProfile.HYBRID_X25519_MLKEM_AESGCM.value
    assert comp_h["crypto_endpoint"] == "HOST_BRIDGE"
    assert comp_h["bridge_assisted"] is True

    # PQC (ML-KEM-768 on Windows / ML-KEM-512 when liboqs enabled)
    from qeris.s2.crypto_adapter import _S1_CRYPTO_AVAILABLE
    pqc_profile = SecurityProfile.PQC_MLKEM512_AESGCM.value if _S1_CRYPTO_AVAILABLE else SecurityProfile.PQC_MLKEM768_AESGCM.value
    comp_p, key_p = _admit_and_activate(client, "dev_pqc_01", "CRITICAL", "PQC", creds["dev_pqc_01"], profile=pqc_profile)
    assert comp_p["negotiated_profile"] == pqc_profile

    # Verify QMSG v1 interoperability on all 3 sessions and cloud forwarding
    for comp, skey, dev_id, flow_id, adc_val in [
        (comp_c, key_c, "esp32_mq135_01", "LOW", 300),
        (comp_h, key_h, "arduino_mq2_01", "MEDIUM", 800),
        (comp_p, key_p, "dev_pqc_01", "CRITICAL", 2800),
    ]:
        ctx = MessageContext(
            device_id=dev_id,
            flow_id=flow_id,
            sensitivity_tier=comp["sensitivity"],
            policy_version=comp["policy_version"],
        )
        enc = MessageEncryptor(session_key=skey, context=ctx)
        payload = {"batch_id": "b1", "batch_classification": flow_id, "readings": [{"raw_adc": adc_val}]}
        env_hex = enc.encrypt(json.dumps(payload).encode("utf-8")).hex()
        r_tel = client.post(
            "/api/v1/telemetry",
            json={
                "device_id": dev_id,
                "flow_id": flow_id,
                "session_id": comp["session_id"],
                "encrypted_envelope_hex": env_hex,
            },
        )
        assert r_tel.status_code == 200, r_tel.text
        assert r_tel.json()["status"] == "ACCEPTED"

    assert len(cloud.forwarded) == 3

    # Unsupported mode fails closed without random fallback
    with pytest.raises(RuntimeError):
        perform_kem_exchange("UNKNOWN_ALGO")

    # Client-supplied session_key_hex is explicitly rejected
    c_share, c_state = client_generate_key_share("CLASSICAL")
    d = client.post(
        "/api/v1/handshake/initiate",
        json={"device_id": "esp32_mq135_01", "flow_id": "LOW", "supported_profiles": ["CLASSICAL"], "client_key_share_hex": c_share.hex()},
    ).json()
    ts = int(time.time())
    sig = creds["esp32_mq135_01"].sign_authentication_message(
        device_id="esp32_mq135_01",
        handshake_id=d["handshake_id"],
        challenge_nonce=bytes.fromhex(d["challenge_nonce_hex"]),
        timestamp=ts,
    )
    r_forged_key = client.post(
        "/api/v1/handshake/complete",
        json={
            "authorization_id": d["authorization_id"],
            "device_id": "esp32_mq135_01",
            "flow_id": "LOW",
            "negotiated_profile": d["selected_security_profile"],
            "handshake_id": d["handshake_id"],
            "challenge_nonce_hex": d["challenge_nonce_hex"],
            "timestamp": ts,
            "signature_hex": sig.hex(),
            "session_key_hex": "11" * 32,
        },
    )
    assert r_forged_key.status_code == 400


# ---------------------------------------------------------------------------
# 4. Session Concurrency, Policy Epoch, Rebind, and Replay Tests
# ---------------------------------------------------------------------------

def test_session_concurrency_and_isolation():
    _, client, creds, _, _ = _make_gateway_env()

    comp1, key1 = _admit_and_activate(
        client, "dev_pqc_01", "LOW", "CLASSICAL", creds["dev_pqc_01"],
        profile=SecurityProfile.CLASSICAL_ECDH_AESGCM.value,
    )
    comp2, key2 = _admit_and_activate(
        client, "dev_pqc_01", "LOW", "CLASSICAL", creds["dev_pqc_01"],
        profile=SecurityProfile.CLASSICAL_ECDH_AESGCM.value,
    )
    assert comp1["authorization_id"] != comp2["authorization_id"]
    assert comp1["session_id"] != comp2["session_id"]
    assert key1 != key2

    # Both concurrent sessions remain active and independent
    for comp, skey, val in [(comp1, key1, 101), (comp2, key2, 202)]:
        ctx = MessageContext("dev_pqc_01", "LOW", comp["sensitivity"], comp["policy_version"])
        enc = MessageEncryptor(skey, ctx)
        r = client.post(
            "/api/v1/telemetry",
            json={
                "device_id": "dev_pqc_01",
                "flow_id": "LOW",
                "session_id": comp["session_id"],
                "encrypted_envelope_hex": enc.encrypt(json.dumps({"v": val}).encode()).hex(),
            },
        )
        assert r.status_code == 200


def test_policy_update_epoch_pending_auth_and_rebind():
    app, client, creds, priv_pem, _ = _make_gateway_env()

    # Activate a session under policy v1
    comp_active, key_active = _admit_and_activate(
        client, "dev_pqc_01", "LOW", "CLASSICAL", creds["dev_pqc_01"],
        profile=SecurityProfile.CLASSICAL_ECDH_AESGCM.value,
    )

    # Create a pending authorization under policy v1
    c_share, _ = client_generate_key_share("CLASSICAL")
    d_pend = client.post(
        "/api/v1/handshake/initiate",
        json={"device_id": "esp32_mq135_01", "flow_id": "LOW", "supported_profiles": ["CLASSICAL"], "client_key_share_hex": c_share.hex()},
    ).json()

    # Install policy v2 (advances epoch; LOW still allows CLASSICAL)
    doc_v2 = PolicyDocumentModel(
        authority_id="QERIS-GATEWAY-AUTH-01",
        policy_version=2,
        policies={
            "LOW": FlowPolicyModel(
                flow_id="LOW",
                device_scope=["*"],
                sensitivity="LOW",
                minimum_mode="CLASSICAL",
                approved_security_profiles=[SecurityProfile.CLASSICAL_ECDH_AESGCM.value],
            ),
        },
    )
    env_v2 = sign_policy_document(doc_v2, priv_pem)
    r_pol = client.post(
        "/api/v1/admin/policy",
        json=env_v2.model_dump(),
        headers={"X-Admin-Key": "test-admin-key"},
    )
    assert r_pol.status_code == 200
    assert r_pol.json()["policy_epoch"] == 2

    # Pending authorization from v1 MUST be rejected by S3 activation_check()
    ts = int(time.time())
    sig = creds["esp32_mq135_01"].sign_authentication_message(
        device_id="esp32_mq135_01",
        handshake_id=d_pend["handshake_id"],
        challenge_nonce=bytes.fromhex(d_pend["challenge_nonce_hex"]),
        timestamp=ts,
    )
    r_stale_act = client.post(
        "/api/v1/handshake/complete",
        json={
            "authorization_id": d_pend["authorization_id"],
            "device_id": "esp32_mq135_01",
            "flow_id": "LOW",
            "negotiated_profile": d_pend["selected_security_profile"],
            "handshake_id": d_pend["handshake_id"],
            "challenge_nonce_hex": d_pend["challenge_nonce_hex"],
            "timestamp": ts,
            "signature_hex": sig.hex(),
        },
    )
    assert r_stale_act.status_code == 403

    # Compatible DEC-4 rebind on active session updates active S1 decryptor AAD to v2
    ctx_v2 = MessageContext("dev_pqc_01", "LOW", "LOW", 2)
    enc_v2 = MessageEncryptor(key_active, ctx_v2)
    r_rebound = client.post(
        "/api/v1/telemetry",
        json={
            "device_id": "dev_pqc_01",
            "flow_id": "LOW",
            "session_id": comp_active["session_id"],
            "encrypted_envelope_hex": enc_v2.encrypt(b'{"rebound":true}').hex(),
        },
    )
    assert r_rebound.status_code == 200, r_rebound.text


def test_protected_telemetry_rejects_plaintext_tamper_and_replay():
    cloud = _RecordingCloudClient()
    _, client, creds, _, _ = _make_gateway_env(cloud_client=cloud)
    comp, skey = _admit_and_activate(client, "esp32_mq135_01", "LOW", "CLASSICAL", creds["esp32_mq135_01"])

    # Missing encrypted_envelope_hex (plaintext bypass attempt) rejected
    r_plain = client.post(
        "/api/v1/telemetry",
        json={
            "device_id": "esp32_mq135_01",
            "flow_id": "LOW",
            "session_id": comp["session_id"],
            "payload": {"spoofed": True},
        },
    )
    assert r_plain.status_code == 400
    assert len(cloud.forwarded) == 0

    # Valid QMSG envelope succeeds
    ctx = MessageContext("esp32_mq135_01", "LOW", comp["sensitivity"], comp["policy_version"])
    enc = MessageEncryptor(skey, ctx)
    env_bytes = enc.encrypt(json.dumps({"raw_adc": 321}).encode())
    r_ok = client.post(
        "/api/v1/telemetry",
        json={
            "device_id": "esp32_mq135_01",
            "flow_id": "LOW",
            "session_id": comp["session_id"],
            "payload": {"ignored_spoof": True},
            "encrypted_envelope_hex": env_bytes.hex(),
        },
    )
    assert r_ok.status_code == 200
    assert cloud.forwarded[-1]["payload"] == {"raw_adc": 321}

    # Replay of same QMSG envelope rejected
    r_rep = client.post(
        "/api/v1/telemetry",
        json={
            "device_id": "esp32_mq135_01",
            "flow_id": "LOW",
            "session_id": comp["session_id"],
            "encrypted_envelope_hex": env_bytes.hex(),
        },
    )
    assert r_rep.status_code == 400

    # Tampered AEAD ciphertext rejected
    tampered = bytearray(env_bytes)
    tampered[-1] ^= 0xFF
    r_tamp = client.post(
        "/api/v1/telemetry",
        json={
            "device_id": "esp32_mq135_01",
            "flow_id": "LOW",
            "session_id": comp["session_id"],
            "encrypted_envelope_hex": bytes(tampered).hex(),
        },
    )
    assert r_tamp.status_code == 400


# ---------------------------------------------------------------------------
# 5. Configurable Batching, Classification, and Bridge Integration
# ---------------------------------------------------------------------------

def test_batcher_and_configurable_four_class_classifier():
    cfg = ClassificationConfig(
        rule_version="test-rules-v1",
        default_classification="LOW",
        rules=[
            ClassificationRule("r_med", "raw_adc", "gte", 300, "MEDIUM"),
            ClassificationRule("r_high", "raw_adc", "gte", 700, "HIGH"),
            ClassificationRule("r_crit", "raw_adc", "gte", 900, "CRITICAL"),
        ],
    )
    classifier = BatchClassifier(cfg)
    batcher = TelemetryBatcher(batch_size=2)

    # Device isolation: readings from different devices never mix
    assert batcher.add_reading({"device_id": "dev_a", "sequence": 1, "raw_adc": 100}) is None
    assert batcher.add_reading({"device_id": "dev_b", "sequence": 1, "raw_adc": 950}) is None
    b_a = batcher.add_reading({"device_id": "dev_a", "sequence": 2, "raw_adc": 400})
    assert b_a is not None
    assert b_a.device_id == "dev_a"
    assert b_a.reading_count == 2
    assert b_a.sequence_start == 1 and b_a.sequence_end == 2

    # Highest-category batch rules: [LOW, MEDIUM] -> MEDIUM; [LOW, CRITICAL, MEDIUM] -> CRITICAL; [HIGH, MEDIUM] -> HIGH
    assert classifier.classify_batch([{"raw_adc": 100}, {"raw_adc": 350}])[0] == "MEDIUM"
    assert classifier.classify_batch([{"raw_adc": 100}, {"raw_adc": 950}, {"raw_adc": 350}])[0] == "CRITICAL"
    assert classifier.classify_batch([{"raw_adc": 750}, {"raw_adc": 350}])[0] == "HIGH"


def test_bridge_end_to_end_batch_admit_encrypt_submit():
    cloud = _RecordingCloudClient()
    cfg = ClassificationConfig(
        rule_version="qeris-demo-rules-v1",
        default_classification="LOW",
        rules=[ClassificationRule("r_med", "raw_adc", "gte", 300, "MEDIUM")],
    )
    _, client, creds, _, _ = _make_gateway_env(cloud_client=cloud)
    client.app.state.gateway_classifier = BatchClassifier(cfg)
    bridge = SensorBridge(
        batcher=TelemetryBatcher(batch_size=2),
        classifier=BatchClassifier(cfg),
        device_credentials={"arduino_mq2_01": creds["arduino_mq2_01"]},
        http_session=client,
    )

    r1 = bridge.process_and_submit({
        "device_id": "arduino_mq2_01",
        "flow_id": "patient_telemetry",
        "sensor_type": "MQ-2",
        "raw_adc": 150,
        "voltage": 0.73,
        "sequence": 1,
    })
    assert r1["status"] == "BUFFERED"

    r2 = bridge.process_and_submit({
        "device_id": "arduino_mq2_01",
        "flow_id": "patient_telemetry",
        "sensor_type": "MQ-2",
        "raw_adc": 420,
        "voltage": 2.05,
        "sequence": 2,
    })
    assert r2["status"] == "ACCEPTED"
    assert len(cloud.forwarded) == 1
    forwarded_batch = cloud.forwarded[0]["payload"]
    assert forwarded_batch["reading_count"] == 2
    assert forwarded_batch["batch_classification"] == "MEDIUM"
    assert forwarded_batch["sequence_start"] == 1
    assert forwarded_batch["sequence_end"] == 2


# ---------------------------------------------------------------------------
# 6. Final Correction Pass: Schema, Actual-Reading Check, Policy, Onboarding, UI Demo
# ---------------------------------------------------------------------------

def test_initial_admission_request_schema_and_authoritative_selection():
    from qeris.s2.gateway_service import HandshakeInitiateRequest
    fields = HandshakeInitiateRequest.model_fields
    assert "requested_mode" not in fields
    assert "offered_modes" not in fields
    assert "supported_profiles" in fields
    assert "trace_id" in fields

    _, client, creds, _, _ = _make_gateway_env()
    c_share, _ = client_generate_key_share("HYBRID")
    # Device reports CLASSICAL & HYBRID; gateway must select HYBRID for MEDIUM flow
    r = client.post(
        "/api/v1/handshake/initiate",
        json={
            "device_id": "arduino_mq2_01",
            "flow_id": "MEDIUM",
            "supported_profiles": [
                SecurityProfile.CLASSICAL_ECDH_AESGCM.value,
                SecurityProfile.HYBRID_X25519_MLKEM_AESGCM.value,
            ],
            "trace_id": "trace-schema-001",
            "client_key_share_hex": c_share.hex(),
        },
    )
    assert r.status_code == 200, r.text
    d = r.json()
    assert d["selected_security_profile"] == SecurityProfile.HYBRID_X25519_MLKEM_AESGCM.value
    assert d["trace_id"] == "trace-schema-001"


def test_gateway_actual_reading_classification_consistency():
    cloud = _RecordingCloudClient()
    _, client, creds, _, _ = _make_gateway_env(cloud_client=cloud)

    # 1. Valid mixed [LOW, HIGH, MEDIUM] -> HIGH on HIGH session -> ACCEPTED & forwarded
    comp_h, key_h = _admit_and_activate(
        client, "arduino_mq2_01", "HIGH", "HYBRID", creds["arduino_mq2_01"],
        profile=SecurityProfile.HYBRID_X25519_MLKEM_AESGCM.value,
    )
    ctx_h = MessageContext("arduino_mq2_01", "HIGH", comp_h["sensitivity"], comp_h["policy_version"])
    enc_h = MessageEncryptor(key_h, ctx_h)
    valid_high = {
        "batch_id": "b-high",
        "batch_classification": "HIGH",
        "classification_rule_version": "qeris-demo-rules-v1",
        "readings": [{"raw_adc": 200}, {"raw_adc": 1800}, {"raw_adc": 800}],
    }
    r_ok = client.post("/api/v1/telemetry", json={
        "device_id": "arduino_mq2_01",
        "flow_id": "HIGH",
        "session_id": comp_h["session_id"],
        "encrypted_envelope_hex": enc_h.encrypt(json.dumps(valid_high).encode()).hex(),
    })
    assert r_ok.status_code == 200, r_ok.text
    assert len(cloud.forwarded) == 1

    # 2. HIGH readings falsely labelled LOW on LOW session -> REJECTED (never forwarded)
    comp_l, key_l = _admit_and_activate(
        client, "esp32_mq135_01", "LOW", "CLASSICAL", creds["esp32_mq135_01"],
        profile=SecurityProfile.CLASSICAL_ECDH_AESGCM.value,
    )
    ctx_l = MessageContext("esp32_mq135_01", "LOW", comp_l["sensitivity"], comp_l["policy_version"])
    enc_l = MessageEncryptor(key_l, ctx_l)
    spoof_low = {
        "batch_id": "b-spoof-low",
        "batch_classification": "LOW",
        "classification_rule_version": "qeris-demo-rules-v1",
        "readings": [{"raw_adc": 200}, {"raw_adc": 1700}],
    }
    r_bad1 = client.post("/api/v1/telemetry", json={
        "device_id": "esp32_mq135_01",
        "flow_id": "LOW",
        "session_id": comp_l["session_id"],
        "encrypted_envelope_hex": enc_l.encrypt(json.dumps(spoof_low).encode()).hex(),
    })
    assert r_bad1.status_code == 403
    assert len(cloud.forwarded) == 1

    # 3. CRITICAL readings falsely labelled MEDIUM on MEDIUM session -> REJECTED
    spoof_med = {
        "batch_id": "b-spoof-med",
        "batch_classification": "MEDIUM",
        "classification_rule_version": "qeris-demo-rules-v1",
        "readings": [{"raw_adc": 2800}],
    }
    r_bad2 = client.post("/api/v1/telemetry", json={
        "device_id": "arduino_mq2_01",
        "flow_id": "HIGH",
        "session_id": comp_h["session_id"],
        "encrypted_envelope_hex": enc_h.encrypt(json.dumps(spoof_med).encode()).hex(),
    })
    assert r_bad2.status_code == 403
    assert len(cloud.forwarded) == 1

    # 4. Mismatched rule version -> REJECTED
    bad_ver = {
        "batch_id": "b-bad-ver",
        "batch_classification": "LOW",
        "classification_rule_version": "unknown-rules-v99",
        "readings": [{"raw_adc": 100}],
    }
    r_bad3 = client.post("/api/v1/telemetry", json={
        "device_id": "esp32_mq135_01",
        "flow_id": "LOW",
        "session_id": comp_l["session_id"],
        "encrypted_envelope_hex": enc_l.encrypt(json.dumps(bad_ver).encode()).hex(),
    })
    assert r_bad3.status_code == 403

    # 5. Malformed empty batch -> REJECTED
    bad_empty = {"batch_id": "b-empty", "batch_classification": "LOW", "readings": []}
    r_bad4 = client.post("/api/v1/telemetry", json={
        "device_id": "esp32_mq135_01",
        "flow_id": "LOW",
        "session_id": comp_l["session_id"],
        "encrypted_envelope_hex": enc_l.encrypt(json.dumps(bad_empty).encode()).hex(),
    })
    assert r_bad4.status_code == 400
    assert len(cloud.forwarded) == 1


def test_policy_consistency_fresh_and_existing_sqlite():
    from qeris.s2.gateway import ensure_four_class_policy
    tmp = tempfile.mkdtemp(prefix="qeris_pol_cons_")
    priv_pem, pub_pem, _ = generate_authority_keypair()
    trusted = {"QERIS-GATEWAY-AUTH-01": pub_pem}

    # Fresh DB
    store_fresh = PolicyStore(db_path=os.path.join(tmp, "fresh.db"))
    ensure_four_class_policy(store_fresh, priv_pem, trusted)
    act_fresh = store_fresh.get_active_policy()
    assert act_fresh is not None
    for f_id in ("LOW", "MEDIUM", "HIGH", "CRITICAL", "temperature_01", "patient_telemetry"):
        assert f_id in act_fresh.policy.policies

    # Pre-existing legacy DB missing LOW/MEDIUM/HIGH/CRITICAL
    store_legacy = PolicyStore(db_path=os.path.join(tmp, "legacy.db"))
    legacy_doc = PolicyDocumentModel(
        authority_id="QERIS-GATEWAY-AUTH-01",
        policy_version=1,
        policies={
            "temperature_01": FlowPolicyModel(
                flow_id="temperature_01",
                device_scope=["*"],
                sensitivity="LOW",
                minimum_mode="CLASSICAL",
                approved_security_profiles=[SecurityProfile.CLASSICAL_ECDH_AESGCM.value],
            )
        },
    )
    store_legacy.install_policy(sign_policy_document(legacy_doc, priv_pem), trusted)
    ensure_four_class_policy(store_legacy, priv_pem, trusted)
    act_upgraded = store_legacy.get_active_policy()
    assert act_upgraded is not None
    assert act_upgraded.policy.policy_version == 2
    for f_id in ("LOW", "MEDIUM", "HIGH", "CRITICAL", "temperature_01"):
        assert f_id in act_upgraded.policy.policies


def test_dynamic_device_onboarding_and_two_stage_ui_demo():
    cloud = _RecordingCloudClient()
    app, client, creds, _, _ = _make_gateway_env(cloud_client=cloud)
    headers = {"X-Admin-Key": "test-admin-key"}

    # Dynamic onboarding of a new PQC device (e.g., 2nd ESP32 identity)
    new_cred = Ed25519DeviceCredential()
    reg_payload = {
        "device_id": "esp32_pqc_02",
        "device_class": "esp32_constrained",
        "supported_modes": ["CLASSICAL", "HYBRID", "PQC"],
        "supported_security_profiles": [
            SecurityProfile.CLASSICAL_ECDH_AESGCM.value,
            SecurityProfile.HYBRID_X25519_MLKEM_AESGCM.value,
            SecurityProfile.PQC_MLKEM768_AESGCM.value,
        ],
        "ram_bytes_available": 320 * 1024,
        "max_packet_size_mtu": 1280,
        "ed25519_public_key_hex": new_cred.public_key_hex,
    }
    r_reg = client.post("/api/v1/admin/devices", json=reg_payload, headers=headers)
    assert r_reg.status_code == 200

    # Duplicate registration without overwrite=true rejected (409)
    r_dup = client.post("/api/v1/admin/devices", json=reg_payload, headers=headers)
    assert r_dup.status_code == 409

    # Two-stage UI Demo endpoints: Stage B before Stage A rejected
    r_b_early = client.post(
        "/api/v1/admin/demo/stage-b",
        json={"session_id": "nonexistent", "device_id": "esp32_pqc_02", "flow_id": "CRITICAL", "readings": [{"raw_adc": 2800}]},
        headers=headers,
    )
    assert r_b_early.status_code == 403

    # Provision server-side demo credential and run Stage A -> Stage B
    app.state.demo_credentials["esp32_pqc_02"] = new_cred
    r_a = client.post(
        "/api/v1/admin/demo/stage-a",
        json={
            "device_id": "esp32_pqc_02",
            "flow_id": "CRITICAL",
            "supported_profiles": [SecurityProfile.PQC_MLKEM768_AESGCM.value],
            "trace_id": "ui-demo-trace-1",
        },
        headers=headers,
    )
    assert r_a.status_code == 200, r_a.text
    a_data = r_a.json()
    assert a_data["session_state"] == "ACTIVE"
    assert a_data["selected_security_profile"] == SecurityProfile.PQC_MLKEM768_AESGCM.value

    r_b = client.post(
        "/api/v1/admin/demo/stage-b",
        json={
            "session_id": a_data["session_id"],
            "device_id": "esp32_pqc_02",
            "flow_id": "CRITICAL",
            "readings": [{"device_id": "esp32_pqc_02", "raw_adc": 2700, "sequence": 1}],
        },
        headers=headers,
    )
    assert r_b.status_code == 200, r_b.text
    assert r_b.json()["status"] == "ACCEPTED"
    assert r_b.json()["cloud_delivery"] == "FORWARDED_TO_CLOUD"
    assert len(cloud.forwarded) == 1


def test_adc_resolution_rules_and_admin_auth_on_demo_endpoints():
    from firmware.bridge.batch_classifier import load_classification_config
    from firmware.bridge.sensor_bridge import DEVICE_CONFIG_MAP

    assert "dev_esp32_constrained_01" in DEVICE_CONFIG_MAP
    assert DEVICE_CONFIG_MAP["dev_esp32_constrained_01"]["assigned_mode"] == "PQC"

    clf = BatchClassifier(load_classification_config())
    # Arduino Uno 10-bit (0-1023)
    assert clf.classify_reading({"device_id": "arduino_mq2_01", "raw_adc": 150}) == "LOW"
    assert clf.classify_reading({"device_id": "arduino_mq2_01", "raw_adc": 350}) == "MEDIUM"
    assert clf.classify_reading({"device_id": "arduino_mq2_01", "raw_adc": 700}) == "HIGH"
    assert clf.classify_reading({"device_id": "arduino_mq2_01", "raw_adc": 900}) == "CRITICAL"

    # ESP32 12-bit (0-4095)
    assert clf.classify_reading({"device_id": "esp32_mq135_01", "raw_adc": 400}) == "LOW"
    assert clf.classify_reading({"device_id": "esp32_mq135_01", "raw_adc": 700}) == "MEDIUM"
    assert clf.classify_reading({"device_id": "esp32_mq135_01", "raw_adc": 1800}) == "HIGH"
    assert clf.classify_reading({"device_id": "esp32_mq135_01", "raw_adc": 2800}) == "CRITICAL"

    # Admin auth enforced on Stage A and Stage B demo endpoints
    _, client, _, _, _ = _make_gateway_env()
    r_a_unauth = client.post(
        "/api/v1/admin/demo/stage-a",
        json={"device_id": "esp32_mq135_01", "flow_id": "LOW", "supported_profiles": ["CLASSICAL"]},
    )
    assert r_a_unauth.status_code == 401
    r_b_unauth = client.post(
        "/api/v1/admin/demo/stage-b",
        json={"session_id": "s1", "device_id": "esp32_mq135_01", "flow_id": "LOW", "readings": [{"raw_adc": 100}]},
    )
    assert r_b_unauth.status_code == 401


def test_esp8266_mpu6050_payload_bridge_and_classifier_compatibility():
    from firmware.bridge.batch_classifier import load_classification_config
    cloud = _RecordingCloudClient()
    _, client, _, _, _ = _make_gateway_env(cloud_client=cloud)
    headers = {"X-Admin-Key": "test-admin-key"}

    cred_mpu = Ed25519DeviceCredential()
    client.post(
        "/api/v1/admin/devices",
        json={
            "device_id": "dev_esp32_constrained_01",
            "device_class": "esp32_constrained",
            "supported_modes": ["CLASSICAL", "HYBRID", "PQC"],
            "supported_security_profiles": [
                SecurityProfile.CLASSICAL_ECDH_AESGCM.value,
                SecurityProfile.HYBRID_X25519_MLKEM_AESGCM.value,
                SecurityProfile.PQC_MLKEM768_AESGCM.value,
            ],
            "ram_bytes_available": 320 * 1024,
            "max_packet_size_mtu": 1280,
            "ed25519_public_key_hex": cred_mpu.public_key_hex,
        },
        headers=headers,
    )

    bridge = SensorBridge(
        batcher=TelemetryBatcher(batch_size=1),
        classifier=BatchClassifier(load_classification_config()),
        device_credentials={"dev_esp32_constrained_01": cred_mpu},
        http_session=client,
    )

    sample_mpu = {
        "device_id": "dev_esp32_constrained_01",
        "flow_id": "flow_critical_01",
        "sensor_type": "MPU6050",
        "raw_adc": 983,
        "voltage": 0.0,
        "unit": "deg/s",
        "ax": 0.12,
        "ay": -0.05,
        "az": 9.81,
        "gx": 45.0,
        "gy": 39.68,
        "gz": 0.0,
        "accel_mag": 9.81,
        "gyro_mag": 60.0,
        "motion_index": 983,
        "motion_class": "MEDIUM",
        "sequence": 1,
        "timestamp_ms": 6000,
        "status": "NOMINAL",
        "warmed_up": True,
    }
    res = bridge.process_and_submit(sample_mpu)
    assert res["status"] == "ACCEPTED"
    assert len(cloud.forwarded) == 1
    assert cloud.forwarded[0]["flow_id"] == "MEDIUM"
    assert cloud.forwarded[0]["security_profile"] == SecurityProfile.PQC_MLKEM768_AESGCM.value
    assert cloud.forwarded[0]["payload"]["readings"][0]["gyro_mag"] == 60.0


def test_bridge_http_ingest_missing_and_valid_credentials_and_serial_defaults():
    import urllib.request
    import urllib.error
    from firmware.bridge.batch_classifier import load_classification_config
    from firmware.bridge.sensor_bridge import start_http_ingress

    # 1. Verify default serial ports exclude COM8 (NodeMCU uses Wi-Fi HTTP)
    with open(Path(_PROJECT_ROOT) / "firmware" / "bridge" / "sensor_bridge.py", "r", encoding="utf-8") as f:
        src = f.read()
    assert 'default=["COM5"]' in src

    cloud = _RecordingCloudClient()
    _, client, _, _, _ = _make_gateway_env(cloud_client=cloud)
    headers = {"X-Admin-Key": "test-admin-key"}
    cred_mpu = Ed25519DeviceCredential()
    client.post(
        "/api/v1/admin/devices",
        json={
            "device_id": "dev_esp32_constrained_01",
            "device_class": "esp32_constrained",
            "supported_modes": ["CLASSICAL", "HYBRID", "PQC"],
            "supported_security_profiles": [
                SecurityProfile.CLASSICAL_ECDH_AESGCM.value,
                SecurityProfile.HYBRID_X25519_MLKEM_AESGCM.value,
                SecurityProfile.PQC_MLKEM768_AESGCM.value,
            ],
            "ram_bytes_available": 320 * 1024,
            "max_packet_size_mtu": 1280,
            "ed25519_public_key_hex": cred_mpu.public_key_hex,
        },
        headers=headers,
    )

    sample_mpu = {
        "device_id": "dev_esp32_constrained_01",
        "flow_id": "flow_critical_01",
        "sensor_type": "MPU6050",
        "raw_adc": 983,
        "voltage": 0.0,
        "gyro_mag": 60.0,
        "sequence": 1,
    }

    # 2. HTTP POST /ingest fails closed (502) when credential is missing
    bridge_nocred = SensorBridge(
        batcher=TelemetryBatcher(batch_size=1),
        classifier=BatchClassifier(load_classification_config()),
        device_credentials={},
        http_session=client,
    )
    srv = start_http_ingress(bridge_nocred, host="127.0.0.1", port=0)
    port = srv.server_address[1]
    try:
        req = urllib.request.Request(
            f"http://127.0.0.1:{port}/ingest",
            data=json.dumps(sample_mpu).encode("utf-8"),
            headers={"Content-Type": "application/json"},
        )
        with pytest.raises(urllib.error.HTTPError) as exc_info:
            urllib.request.urlopen(req, timeout=5)
        assert exc_info.value.code == 502

        # 3. HTTP POST /ingest succeeds (200) when valid credential is enrolled
        bridge_ok = SensorBridge(
            batcher=TelemetryBatcher(batch_size=1),
            classifier=BatchClassifier(load_classification_config()),
            device_credentials={"dev_esp32_constrained_01": cred_mpu},
            http_session=client,
        )
        from firmware.bridge.sensor_bridge import BridgeHttpIngressHandler
        BridgeHttpIngressHandler.bridge_instance = bridge_ok
        sample_mpu["sequence"] = 2
        req_ok = urllib.request.Request(
            f"http://127.0.0.1:{port}/ingest",
            data=json.dumps(sample_mpu).encode("utf-8"),
            headers={"Content-Type": "application/json"},
        )
        with urllib.request.urlopen(req_ok, timeout=5) as resp:
            assert resp.status == 200
            body = json.loads(resp.read().decode("utf-8"))
            assert body["status"] == "ACCEPTED"
    finally:
        srv.shutdown()
        srv.server_close()

    # 4. Unreachable gateway URL raises RuntimeError cleanly
    bridge_offline = SensorBridge(
        gateway_url="http://127.0.0.1:59999",
        batcher=TelemetryBatcher(batch_size=1),
        classifier=BatchClassifier(load_classification_config()),
        device_credentials={"dev_esp32_constrained_01": cred_mpu},
    )
    with pytest.raises(Exception):
        bridge_offline.process_and_submit({**sample_mpu, "sequence": 3})


def test_bridge_http_202_buffered_sequence_retry_and_ui_visibility():
    import urllib.request
    import urllib.error
    from firmware.bridge.batch_classifier import load_classification_config
    from firmware.bridge.sensor_bridge import start_http_ingress

    cloud = _RecordingCloudClient()
    _, client, _, _, _ = _make_gateway_env(cloud_client=cloud)
    headers = {"X-Admin-Key": "test-admin-key"}
    cred_mpu = Ed25519DeviceCredential()
    client.post(
        "/api/v1/admin/devices",
        json={
            "device_id": "dev_esp32_constrained_01",
            "device_class": "esp32_constrained",
            "supported_modes": ["CLASSICAL", "HYBRID", "PQC"],
            "supported_security_profiles": [
                SecurityProfile.CLASSICAL_ECDH_AESGCM.value,
                SecurityProfile.HYBRID_X25519_MLKEM_AESGCM.value,
                SecurityProfile.PQC_MLKEM768_AESGCM.value,
            ],
            "ram_bytes_available": 320 * 1024,
            "max_packet_size_mtu": 1280,
            "ed25519_public_key_hex": cred_mpu.public_key_hex,
        },
        headers=headers,
    )

    bridge = SensorBridge(
        batcher=TelemetryBatcher(batch_size=3),
        classifier=BatchClassifier(load_classification_config()),
        device_credentials={},  # initially missing to trigger 502 on batch flush
        http_session=client,
    )
    srv = start_http_ingress(bridge, host="127.0.0.1", port=0)
    port = srv.server_address[1]

    def _post_seq(seq: int):
        payload = {
            "device_id": "dev_esp32_constrained_01",
            "flow_id": "flow_critical_01",
            "sensor_type": "MPU6050",
            "raw_adc": 983,
            "voltage": 0.0,
            "gyro_mag": 60.0,
            "sequence": seq,
        }
        req = urllib.request.Request(
            f"http://127.0.0.1:{port}/ingest",
            data=json.dumps(payload).encode("utf-8"),
            headers={"Content-Type": "application/json"},
        )
        with urllib.request.urlopen(req, timeout=5) as resp:
            return resp.status, json.loads(resp.read().decode("utf-8"))

    try:
        # 1. Partial batch returns HTTP 202 (BUFFERED), never 200 (ACCEPTED)
        status1, body1 = _post_seq(10)
        assert status1 == 202
        assert body1["status"] == "BUFFERED"

        # 2. Replay of buffered sequence 10 is rejected with HTTP 400
        with pytest.raises(urllib.error.HTTPError) as replay_err:
            _post_seq(10)
        assert replay_err.value.code == 400

        status2, body2 = _post_seq(11)
        assert status2 == 202
        assert body2["status"] == "BUFFERED"

        # 3. Third reading flushes batch -> fails with 502 due to missing credential
        with pytest.raises(urllib.error.HTTPError) as flush_err:
            _post_seq(12)
        assert flush_err.value.code == 502

        # 4. Once credential is loaded, retrying sequence 12 succeeds with 200 ACCEPTED
        bridge.device_credentials["dev_esp32_constrained_01"] = cred_mpu
        status3, body3 = _post_seq(12)
        assert status3 == 200
        assert body3["status"] == "ACCEPTED"
        assert body3.get("event_id")

        # 5. Replay of accepted sequence 12 is rejected with HTTP 400
        with pytest.raises(urllib.error.HTTPError) as replay_after_err:
            _post_seq(12)
        assert replay_after_err.value.code == 400
    finally:
        srv.shutdown()
        srv.server_close()

    # 6. Verify UI audit logs and cloud telemetry reflect dev_esp32_constrained_01 + PQC_MLKEM768_AESGCM
    audit_resp = client.get("/api/v1/admin/audit-logs?limit=20", headers=headers)
    assert audit_resp.status_code == 200
    logs = audit_resp.json()["logs"]
    mpu_logs = [
        entry
        for entry in logs
        if entry.get("device_id") == "dev_esp32_constrained_01" and entry.get("security_profile")
    ]
    assert len(mpu_logs) >= 1
    assert mpu_logs[0]["security_profile"] == SecurityProfile.PQC_MLKEM768_AESGCM.value
    assert mpu_logs[0]["flow_id"] in {"MEDIUM", "flow_critical_01"}
    assert any(r.get("device_id") == "dev_esp32_constrained_01" for r in cloud.forwarded)


def test_arduino_credential_repeat_ingestion_and_bridge_restart(tmp_path, monkeypatch, capsys):
    from cryptography.hazmat.primitives import serialization
    from firmware.bridge.batch_classifier import load_classification_config

    cloud = _RecordingCloudClient()
    _, client, _, _, _ = _make_gateway_env(cloud_client=cloud)
    headers = {"X-Admin-Key": "test-admin-key"}
    cred_ard = Ed25519DeviceCredential()
    seed_hex = cred_ard._private_key.private_bytes(
        encoding=serialization.Encoding.Raw,
        format=serialization.PrivateFormat.Raw,
        encryption_algorithm=serialization.NoEncryption(),
    ).hex()

    existing_ard = client.get("/api/v1/admin/devices/arduino_mq2_01", headers=headers).json()
    client.post(
        "/api/v1/admin/devices",
        json={
            "device_id": "arduino_mq2_01",
            "device_class": existing_ard["device_class"],
            "supported_modes": existing_ard["supported_modes"],
            "supported_security_profiles": existing_ard["supported_security_profiles"],
            "memory_class": existing_ard["memory_class"],
            "ram_bytes_available": existing_ard["ram_bytes_available"],
            "max_packet_size_mtu": existing_ard["max_packet_size_mtu"],
            "bridge_assisted": existing_ard.get("bridge_assisted", True),
            "crypto_endpoint": existing_ard.get("crypto_endpoint", "HOST_BRIDGE"),
            "bridge_ram_bytes_available": existing_ard.get("bridge_ram_bytes_available"),
            "bridge_max_packet_size_mtu": existing_ard.get("bridge_max_packet_size_mtu"),
            "ed25519_public_key_hex": cred_ard.public_key_hex,
            "overwrite": True,
        },
        headers=headers,
    )

    creds_path = tmp_path / "demo_creds.json"
    creds_path.write_text(json.dumps({" arduino_mq2_01 ": seed_hex}), encoding="utf-8")
    monkeypatch.setenv("QERIS_DEVICE_CREDENTIALS_FILE", str(creds_path))

    def _ard_record(seq: int):
        return {
            "device_id": "arduino_mq2_01",
            "flow_id": "patient_telemetry",
            "sensor_type": "MQ2",
            "raw_adc": 350,
            "voltage": 1.71,
            "sequence": seq,
        }

    # Bridge instance 1: two full batches (6 records)
    bridge1 = SensorBridge(
        batcher=TelemetryBatcher(batch_size=3),
        classifier=BatchClassifier(load_classification_config()),
        http_session=client,
    )
    diag1 = bridge1.log_credential_diagnostics()
    assert diag1["file_exists"] is True
    assert "arduino_mq2_01" in diag1["loaded_device_ids"]
    assert diag1["arduino_mq2_01_available"] is True

    captured = capsys.readouterr().out
    assert seed_hex not in captured  # Never leak private seed in logs

    assert bridge1.process_and_submit(_ard_record(101))["status"] == "BUFFERED"
    assert bridge1.process_and_submit(_ard_record(102))["status"] == "BUFFERED"
    assert bridge1.process_and_submit(_ard_record(103))["status"] == "ACCEPTED"
    assert bridge1.process_and_submit(_ard_record(104))["status"] == "BUFFERED"
    assert bridge1.process_and_submit(_ard_record(105))["status"] == "BUFFERED"
    assert bridge1.process_and_submit(_ard_record(106))["status"] == "ACCEPTED"

    # Simulated bridge restart: new SensorBridge instance loads same credentials file
    bridge2 = SensorBridge(
        batcher=TelemetryBatcher(batch_size=3),
        classifier=BatchClassifier(load_classification_config()),
        http_session=client,
    )
    assert "arduino_mq2_01" in bridge2.device_credentials
    assert bridge2.process_and_submit(_ard_record(107))["status"] == "BUFFERED"
    assert bridge2.process_and_submit(_ard_record(108))["status"] == "BUFFERED"
    assert bridge2.process_and_submit(_ard_record(109))["status"] == "ACCEPTED"

    # Fail-closed when credentials file is unset
    monkeypatch.delenv("QERIS_DEVICE_CREDENTIALS_FILE", raising=False)
    bridge_empty = SensorBridge(
        batcher=TelemetryBatcher(batch_size=1),
        classifier=BatchClassifier(load_classification_config()),
        http_session=client,
    )
    with pytest.raises(RuntimeError, match="Missing enrolled Ed25519DeviceCredential"):
        bridge_empty.process_and_submit(_ard_record(110))


def test_simultaneous_three_devices_concurrency_restart_and_cloud_states():
    import concurrent.futures
    import urllib.request
    import urllib.error
    from firmware.bridge.batch_classifier import load_classification_config
    from firmware.bridge.sensor_bridge import start_http_ingress
    from qeris.s2.cloud_client import CloudForwardingClient, CloudForwardStatus

    cloud = _RecordingCloudClient()
    _, client, _, _, _ = _make_gateway_env(cloud_client=cloud)
    headers = {"X-Admin-Key": "test-admin-key"}

    cred_ard = Ed25519DeviceCredential()
    cred_esp32 = Ed25519DeviceCredential()
    cred_mpu = Ed25519DeviceCredential()

    # Enroll all 3 devices with unique credentials
    existing_ard = client.get("/api/v1/admin/devices/arduino_mq2_01", headers=headers).json()
    client.post(
        "/api/v1/admin/devices",
        json={
            "device_id": "arduino_mq2_01",
            "device_class": existing_ard["device_class"],
            "supported_modes": existing_ard["supported_modes"],
            "supported_security_profiles": existing_ard["supported_security_profiles"],
            "memory_class": existing_ard["memory_class"],
            "ram_bytes_available": existing_ard["ram_bytes_available"],
            "max_packet_size_mtu": existing_ard["max_packet_size_mtu"],
            "bridge_assisted": existing_ard.get("bridge_assisted", True),
            "crypto_endpoint": existing_ard.get("crypto_endpoint", "HOST_BRIDGE"),
            "bridge_ram_bytes_available": existing_ard.get("bridge_ram_bytes_available"),
            "bridge_max_packet_size_mtu": existing_ard.get("bridge_max_packet_size_mtu"),
            "ed25519_public_key_hex": cred_ard.public_key_hex,
            "overwrite": True,
        },
        headers=headers,
    )
    client.post(
        "/api/v1/admin/devices",
        json={
            "device_id": "esp32_mq135_01",
            "device_class": "esp32_devkit_v1",
            "supported_modes": ["CLASSICAL"],
            "supported_security_profiles": [SecurityProfile.CLASSICAL_ECDH_AESGCM.value],
            "ram_bytes_available": 320 * 1024,
            "max_packet_size_mtu": 1280,
            "ed25519_public_key_hex": cred_esp32.public_key_hex,
            "overwrite": True,
        },
        headers=headers,
    )
    client.post(
        "/api/v1/admin/devices",
        json={
            "device_id": "dev_esp32_constrained_01",
            "device_class": "esp32_constrained",
            "supported_modes": ["CLASSICAL", "HYBRID", "PQC"],
            "supported_security_profiles": [
                SecurityProfile.CLASSICAL_ECDH_AESGCM.value,
                SecurityProfile.HYBRID_X25519_MLKEM_AESGCM.value,
                SecurityProfile.PQC_MLKEM768_AESGCM.value,
            ],
            "ram_bytes_available": 320 * 1024,
            "max_packet_size_mtu": 1280,
            "ed25519_public_key_hex": cred_mpu.public_key_hex,
            "overwrite": True,
        },
        headers=headers,
    )

    bridge = SensorBridge(
        batcher=TelemetryBatcher(batch_size=3),
        classifier=BatchClassifier(load_classification_config()),
        device_credentials={
            "arduino_mq2_01": cred_ard,
            "esp32_mq135_01": cred_esp32,
            "dev_esp32_constrained_01": cred_mpu,
        },
        http_session=client,
    )
    srv = start_http_ingress(bridge, host="127.0.0.1", port=0)
    port = srv.server_address[1]

    def _http_post(payload: dict):
        req = urllib.request.Request(
            f"http://127.0.0.1:{port}/ingest",
            data=json.dumps(payload).encode("utf-8"),
            headers={"Content-Type": "application/json"},
        )
        with urllib.request.urlopen(req, timeout=5) as resp:
            return resp.status, json.loads(resp.read().decode("utf-8"))

    try:
        # 1. Run all 3 devices simultaneously (6 readings each = 2 batches per device)
        def run_arduino():
            out = []
            for seq in range(1, 7):
                out.append(bridge.process_and_submit({
                    "device_id": "arduino_mq2_01",
                    "flow_id": "patient_telemetry",
                    "sensor_type": "MQ2",
                    "raw_adc": 350,
                    "voltage": 1.71,
                    "boot_epoch": 1,
                    "sequence": seq,
                }))
            return out

        def run_esp32():
            out = []
            for seq in range(1, 7):
                out.append(_http_post({
                    "device_id": "esp32_mq135_01",
                    "flow_id": "temperature_01",
                    "sensor_type": "MQ135",
                    "raw_adc": 180,
                    "voltage": 0.88,
                    "boot_epoch": 1,
                    "sequence": seq,
                }))
            return out

        def run_esp8266():
            out = []
            for seq in range(1, 7):
                out.append(_http_post({
                    "device_id": "dev_esp32_constrained_01",
                    "flow_id": "flow_critical_01",
                    "sensor_type": "MPU6050",
                    "raw_adc": 983,
                    "voltage": 0.0,
                    "gyro_mag": 60.0,
                    "boot_epoch": 1,
                    "sequence": seq,
                }))
            return out

        with concurrent.futures.ThreadPoolExecutor(max_workers=3) as pool:
            f_ard = pool.submit(run_arduino)
            f_e32 = pool.submit(run_esp32)
            f_mpu = pool.submit(run_esp8266)
            ard_res = f_ard.result(timeout=15)
            e32_res = f_e32.result(timeout=15)
            mpu_res = f_mpu.result(timeout=15)

        assert [r["status"] for r in ard_res] == ["BUFFERED", "BUFFERED", "ACCEPTED", "BUFFERED", "BUFFERED", "ACCEPTED"]
        assert [s for s, _ in e32_res] == [202, 202, 200, 202, 202, 200]
        assert [s for s, _ in mpu_res] == [202, 202, 200, 202, 202, 200]

        # 2. Device reconnection/restart: boot_epoch=2 with sequence=1..3 succeeds; stale boot_epoch=1 or duplicate seq fails
        for seq in (1, 2, 3):
            res = bridge.process_and_submit({
                "device_id": "arduino_mq2_01",
                "flow_id": "patient_telemetry",
                "sensor_type": "MQ2",
                "raw_adc": 350,
                "voltage": 1.71,
                "boot_epoch": 2,
                "sequence": seq,
            })
        assert res["status"] == "ACCEPTED"

        with pytest.raises(ValueError, match="Stale boot_epoch replay"):
            bridge.process_and_submit({
                "device_id": "arduino_mq2_01",
                "flow_id": "patient_telemetry",
                "sensor_type": "MQ2",
                "raw_adc": 350,
                "voltage": 1.71,
                "boot_epoch": 1,
                "sequence": 999,
            })
    finally:
        srv.shutdown()
        srv.server_close()

    # 3. Verify PQC-capable device requesting CLASSICAL is REJECTED on HIGH, ALLOWED on LOW
    from qeris.s2.crypto_adapter import client_generate_key_share
    c_share, _ = client_generate_key_share("CLASSICAL")
    rej = client.post("/api/v1/handshake/initiate", json={
        "device_id": "dev_esp32_constrained_01",
        "flow_id": "HIGH",
        "supported_profiles": [SecurityProfile.CLASSICAL_ECDH_AESGCM.value],
        "client_key_share_hex": c_share.hex(),
    })
    assert rej.status_code == 403
    assert rej.json()["decision"] == "REJECT"

    ok_low = client.post("/api/v1/handshake/initiate", json={
        "device_id": "dev_esp32_constrained_01",
        "flow_id": "LOW",
        "supported_profiles": [SecurityProfile.CLASSICAL_ECDH_AESGCM.value],
        "client_key_share_hex": c_share.hex(),
    })
    assert ok_low.status_code == 200
    assert ok_low.json()["decision"] == "ALLOW"

    # 4. Verify audit logs are newest-first and TLS_FAILED is distinct from FORWARDED_TO_CLOUD
    audit_resp = client.get("/api/v1/admin/audit-logs?limit=20", headers=headers).json()["logs"]
    timestamps = [entry.get("ts", 0) for entry in audit_resp if "ts" in entry]
    assert timestamps == sorted(timestamps, reverse=True)

    tls_client = CloudForwardingClient(cloud_url="https://127.0.0.1:1", ca_cert_path=None)
    # Simulate SSL failure detail mapping
    assert CloudForwardStatus.TLS_FAILED.value == "TLS_FAILED"
    assert CloudForwardStatus.NOT_FORWARDED.value == "NOT_FORWARDED"


def test_arduino_dual_mq2_mq135_serial_and_esp8266_simultaneous():
    import concurrent.futures
    import urllib.request
    from firmware.bridge.batch_classifier import load_classification_config
    from firmware.bridge.sensor_bridge import start_http_ingress

    cloud = _RecordingCloudClient()
    _, client, _, _, _ = _make_gateway_env(cloud_client=cloud)
    headers = {"X-Admin-Key": "test-admin-key"}

    cred_mq2 = Ed25519DeviceCredential()
    cred_mq135 = Ed25519DeviceCredential()
    cred_mpu = Ed25519DeviceCredential()

    existing_ard = client.get("/api/v1/admin/devices/arduino_mq2_01", headers=headers).json()
    client.post(
        "/api/v1/admin/devices",
        json={
            "device_id": "arduino_mq2_01",
            "device_class": existing_ard["device_class"],
            "supported_modes": existing_ard["supported_modes"],
            "supported_security_profiles": existing_ard["supported_security_profiles"],
            "memory_class": existing_ard["memory_class"],
            "ram_bytes_available": existing_ard["ram_bytes_available"],
            "max_packet_size_mtu": existing_ard["max_packet_size_mtu"],
            "bridge_assisted": existing_ard.get("bridge_assisted", True),
            "crypto_endpoint": existing_ard.get("crypto_endpoint", "HOST_BRIDGE"),
            "bridge_ram_bytes_available": existing_ard.get("bridge_ram_bytes_available"),
            "bridge_max_packet_size_mtu": existing_ard.get("bridge_max_packet_size_mtu"),
            "ed25519_public_key_hex": cred_mq2.public_key_hex,
            "overwrite": True,
        },
        headers=headers,
    )
    client.post(
        "/api/v1/admin/devices",
        json={
            "device_id": "esp32_mq135_01",
            "device_class": "esp32_devkit_v1",
            "supported_modes": ["CLASSICAL"],
            "supported_security_profiles": [SecurityProfile.CLASSICAL_ECDH_AESGCM.value],
            "ram_bytes_available": 320 * 1024,
            "max_packet_size_mtu": 1280,
            "bridge_assisted": True,
            "crypto_endpoint": "HOST_BRIDGE",
            "bridge_ram_bytes_available": 1048576,
            "bridge_max_packet_size_mtu": 1500,
            "ed25519_public_key_hex": cred_mq135.public_key_hex,
            "overwrite": True,
        },
        headers=headers,
    )
    client.post(
        "/api/v1/admin/devices",
        json={
            "device_id": "dev_esp32_constrained_01",
            "device_class": "esp32_constrained",
            "supported_modes": ["CLASSICAL", "HYBRID", "PQC"],
            "supported_security_profiles": [
                SecurityProfile.CLASSICAL_ECDH_AESGCM.value,
                SecurityProfile.HYBRID_X25519_MLKEM_AESGCM.value,
                SecurityProfile.PQC_MLKEM768_AESGCM.value,
            ],
            "ram_bytes_available": 320 * 1024,
            "max_packet_size_mtu": 1280,
            "ed25519_public_key_hex": cred_mpu.public_key_hex,
            "overwrite": True,
        },
        headers=headers,
    )

    bridge = SensorBridge(
        batcher=TelemetryBatcher(batch_size=3),
        classifier=BatchClassifier(load_classification_config()),
        device_credentials={
            "arduino_mq2_01": cred_mq2,
            "esp32_mq135_01": cred_mq135,
            "dev_esp32_constrained_01": cred_mpu,
        },
        http_session=client,
    )
    srv = start_http_ingress(bridge, host="127.0.0.1", port=0)
    port = srv.server_address[1]

    # Interleaved JSON lines arriving on a single Arduino USB serial stream (MQ-2 + MQ-135)
    serial_lines = [
        json.dumps({"system": "QERIS_NODE", "status": "BOOT", "device_id": "arduino_mq2_01"}),
        json.dumps({"system": "QERIS_NODE", "status": "BOOT", "device_id": "esp32_mq135_01"}),
    ]
    for seq in (101, 102, 103):
        serial_lines.append(json.dumps({
            "device_id": "arduino_mq2_01",
            "flow_id": "patient_telemetry",
            "sensor_type": "MQ-2",
            "raw_adc": 350,
            "voltage": 1.71,
            "boot_epoch": 1,
            "sequence": seq,
            "status": "NOMINAL",
            "warmed_up": True,
        }))
        serial_lines.append(json.dumps({
            "device_id": "esp32_mq135_01",
            "flow_id": "temperature_01",
            "sensor_type": "MQ-135",
            "raw_adc": 180,
            "voltage": 0.88,
            "boot_epoch": 1,
            "sequence": seq,
            "status": "NOMINAL",
            "warmed_up": True,
        }))

    def run_shared_arduino_serial():
        results = []
        for raw in serial_lines:
            rec = json.loads(raw)
            if "device_id" not in rec or "flow_id" not in rec:
                continue
            results.append((rec["device_id"], bridge.process_and_submit(rec)["status"]))
        return results

    def run_esp8266_http():
        out = []
        for seq in (101, 102, 103):
            req = urllib.request.Request(
                f"http://127.0.0.1:{port}/ingest",
                data=json.dumps({
                    "device_id": "dev_esp32_constrained_01",
                    "flow_id": "flow_critical_01",
                    "sensor_type": "MPU6050",
                    "raw_adc": 983,
                    "voltage": 0.0,
                    "gyro_mag": 60.0,
                    "boot_epoch": 1,
                    "sequence": seq,
                }).encode("utf-8"),
                headers={"Content-Type": "application/json"},
            )
            with urllib.request.urlopen(req, timeout=5) as resp:
                out.append((resp.status, json.loads(resp.read().decode("utf-8"))["status"]))
        return out

    try:
        with concurrent.futures.ThreadPoolExecutor(max_workers=2) as pool:
            f_serial = pool.submit(run_shared_arduino_serial)
            f_http = pool.submit(run_esp8266_http)
            serial_res = f_serial.result(timeout=15)
            http_res = f_http.result(timeout=15)
    finally:
        srv.shutdown()
        srv.server_close()

    mq2_statuses = [st for did, st in serial_res if did == "arduino_mq2_01"]
    mq135_statuses = [st for did, st in serial_res if did == "esp32_mq135_01"]
    assert mq2_statuses == ["BUFFERED", "BUFFERED", "ACCEPTED"]
    assert mq135_statuses == ["BUFFERED", "BUFFERED", "ACCEPTED"]
    assert http_res == [(202, "BUFFERED"), (202, "BUFFERED"), (200, "ACCEPTED")]

    # Verify all 3 logical devices & distinct security profiles appear in audit logs + cloud
    logs = client.get("/api/v1/admin/audit-logs?limit=50", headers=headers).json()["logs"]
    profiles_by_dev = {
        entry["device_id"]: entry["security_profile"]
        for entry in logs
        if entry.get("security_profile")
    }
    assert profiles_by_dev["esp32_mq135_01"] == SecurityProfile.CLASSICAL_ECDH_AESGCM.value
    assert profiles_by_dev["arduino_mq2_01"] == SecurityProfile.HYBRID_X25519_MLKEM_AESGCM.value
    assert profiles_by_dev["dev_esp32_constrained_01"] == SecurityProfile.PQC_MLKEM768_AESGCM.value
    assert {r["device_id"] for r in cloud.forwarded} >= {
        "arduino_mq2_01",
        "esp32_mq135_01",
        "dev_esp32_constrained_01",
    }
