"""
QERIS S4 — Cryptographic Envelope Integration Tests

Verifies:
1.  Correct S1 QMSG wire-format envelope produced by the bridge.
2.  Correct MessageContext (device_id, flow_id, sensitivity_tier, policy_version) binding.
3.  Successful encryption and gateway decryption using the same session key.
4.  Tampered ciphertext rejection.
5.  Wrong device or flow context rejection.
6.  Replay counter rejection.
7.  Counter is not advanced after a failed encryption attempt.
8.  CLASSICAL device profile assignment enforced by the bridge.
9.  Full ESP32 bridge telemetry submission through gateway.
"""
from __future__ import annotations

import json
import struct
import tempfile
import time
from typing import Final

import pytest
from fastapi.testclient import TestClient

from qeris.secure_message import (
    MessageContext,
    MessageDecryptor,
    MessageEncryptor,
    AuthenticationError,
    ReplayError,
)
import qeris_classical.session_crypto as classical_crypto
from qeris.s2.crypto_engine import (
    ENVELOPE_MAGIC as S2_MAGIC,
    ENVELOPE_VERSION as S2_VERSION,
    ENVELOPE_HEADER_FORMAT as S2_HEADER_FORMAT,
    MessageEnvelope as S2MessageEnvelope,
    create_context_aad as s2_create_context_aad,
)
from qeris.s2.capability_registry import DeviceCapabilityProfile, DeviceRegistry
from qeris.s2.cloud_client import CloudForwardingClient
from qeris.s2.config import DEFAULT_AUTHORITY_ID, GatewayConfig, SecurityProfile
from qeris.s2.crypto_engine import generate_authority_keypair
from qeris.s2.gateway_service import create_gateway_app
from qeris.s2.policy_schema import FlowPolicyModel, PolicyDocumentModel
from qeris.s2.policy_signer import sign_policy_document
from qeris.s2.policy_store import PolicyStore
from firmware.bridge.sensor_bridge import SensorBridge, DEVICE_CONFIG_MAP


# ---------------------------------------------------------------------------
# S1 QMSG wire-format constants (from qeris/s1/qeris/secure_message.py)
# ---------------------------------------------------------------------------
_S1_MAGIC: Final[bytes] = b"QMSG"
_S1_VERSION: Final[int] = 1
_S1_HEADER: Final[struct.Struct] = struct.Struct(">4sB12s")  # magic+version+12-byte nonce
_S1_HEADER_SIZE: Final[int] = _S1_HEADER.size  # 17 bytes


# ---------------------------------------------------------------------------
# Shared test fixtures
# ---------------------------------------------------------------------------

def _make_session_key(
    device_id: str, flow_id: str, sensitivity: str, policy_version: int
) -> bytes:
    """Derive a 32-byte session key via X25519 + HKDF-SHA256 (matches bridge logic)."""
    client_pub, client_priv = classical_crypto.generate_keypair()
    server_pub, server_priv = classical_crypto.generate_keypair()
    ss = classical_crypto.derive_shared_secret(server_priv, client_pub)
    return classical_crypto.derive_session_key(
        ss,
        device_id=device_id,
        flow_id=flow_id,
        sensitivity_tier=sensitivity,
        policy_version=policy_version,
    )


def _make_context(
    device_id: str, flow_id: str, sensitivity: str, policy_version: int
) -> MessageContext:
    return MessageContext(
        device_id=device_id,
        flow_id=flow_id,
        sensitivity_tier=sensitivity,
        policy_version=policy_version,
    )


@pytest.fixture
def gateway_test_client():
    priv, pub, _ = generate_authority_keypair()
    trusted = {DEFAULT_AUTHORITY_ID: pub}
    tmp_db = tempfile.mktemp(suffix=".db")
    store = PolicyStore(db_path=tmp_db)
    registry = DeviceRegistry()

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
    app.state.test_cred_esp32 = cred_esp32
    return TestClient(app)


# ---------------------------------------------------------------------------
# 1. Correct S1 QMSG wire-format envelope
# ---------------------------------------------------------------------------

class TestEnvelopeWireFormat:
    """The bridge must produce QMSG-v1 (17-byte header) envelopes, NOT S2 (13-byte)."""

    def test_s1_header_magic_and_version(self):
        key = _make_session_key("esp32_mq135_01", "temperature_01", "LOW", 1)
        ctx = _make_context("esp32_mq135_01", "temperature_01", "LOW", 1)
        enc = MessageEncryptor(session_key=key, context=ctx)
        envelope = enc.encrypt(b"hello")

        assert len(envelope) >= _S1_HEADER_SIZE + 16, "Envelope too short"
        magic, version, nonce = _S1_HEADER.unpack(envelope[:_S1_HEADER_SIZE])
        assert magic == _S1_MAGIC, f"Expected magic QMSG, got {magic!r}"
        assert version == _S1_VERSION, f"Expected version 1, got {version}"
        assert len(nonce) == 12

    def test_s1_envelope_different_from_s2(self):
        """S1 uses a 17-byte header; S2 uses a 13-byte header — they are NOT interchangeable."""
        key = _make_session_key("esp32_mq135_01", "temperature_01", "LOW", 1)
        ctx = _make_context("esp32_mq135_01", "temperature_01", "LOW", 1)
        enc = MessageEncryptor(session_key=key, context=ctx)
        s1_envelope = enc.encrypt(b"payload")

        s2_aad = s2_create_context_aad("esp32_mq135_01", "temperature_01", "LOW", 1)
        s2_env = S2MessageEnvelope(session_key=key, context_aad=s2_aad)
        s2_envelope = s2_env.encrypt(b"payload")

        assert s1_envelope[:_S1_HEADER_SIZE] != s2_envelope[:_S1_HEADER_SIZE], (
            "S1 and S2 header bytes must differ (different nonce encoding)"
        )
        assert len(s1_envelope) != len(s2_envelope) or \
               s1_envelope != s2_envelope, "S1 and S2 envelopes must not be identical"

    def test_nonce_is_monotonically_increasing(self):
        key = _make_session_key("esp32_mq135_01", "temperature_01", "LOW", 1)
        ctx = _make_context("esp32_mq135_01", "temperature_01", "LOW", 1)
        enc = MessageEncryptor(session_key=key, context=ctx)

        counters = []
        for _ in range(5):
            env = enc.encrypt(b"msg")
            _, _, nonce = _S1_HEADER.unpack(env[:_S1_HEADER_SIZE])
            counters.append(int.from_bytes(nonce, "big"))

        assert counters == sorted(counters), f"Counters not monotonically increasing: {counters}"
        assert len(set(counters)) == len(counters), "Duplicate counter values detected"


# ---------------------------------------------------------------------------
# 2. Correct context binding
# ---------------------------------------------------------------------------

class TestContextBinding:
    """The AAD must bind device_id, flow_id, sensitivity_tier, and policy_version."""

    def test_roundtrip_correct_context(self):
        key = _make_session_key("esp32_mq135_01", "temperature_01", "LOW", 1)
        ctx = _make_context("esp32_mq135_01", "temperature_01", "LOW", 1)
        enc = MessageEncryptor(session_key=key, context=ctx)
        dec = MessageDecryptor(session_key=key, context=ctx)

        plaintext = b'{"raw_adc": 1250, "voltage": 3.012}'
        envelope = enc.encrypt(plaintext)
        recovered = dec.decrypt(envelope)
        assert recovered == plaintext

    def test_wrong_device_id_rejected(self):
        key = _make_session_key("esp32_mq135_01", "temperature_01", "LOW", 1)
        enc_ctx = _make_context("esp32_mq135_01", "temperature_01", "LOW", 1)
        # Decryptor bound to a DIFFERENT device_id
        dec_ctx = _make_context("rogue_device_99", "temperature_01", "LOW", 1)

        enc = MessageEncryptor(session_key=key, context=enc_ctx)
        dec = MessageDecryptor(session_key=key, context=dec_ctx)

        envelope = enc.encrypt(b"telemetry")
        with pytest.raises(AuthenticationError):
            dec.decrypt(envelope)

    def test_wrong_flow_id_rejected(self):
        key = _make_session_key("esp32_mq135_01", "temperature_01", "LOW", 1)
        enc_ctx = _make_context("esp32_mq135_01", "temperature_01", "LOW", 1)
        dec_ctx = _make_context("esp32_mq135_01", "wrong_flow_id", "LOW", 1)

        enc = MessageEncryptor(session_key=key, context=enc_ctx)
        dec = MessageDecryptor(session_key=key, context=dec_ctx)

        envelope = enc.encrypt(b"telemetry")
        with pytest.raises(AuthenticationError):
            dec.decrypt(envelope)

    def test_wrong_sensitivity_rejected(self):
        key = _make_session_key("esp32_mq135_01", "temperature_01", "LOW", 1)
        enc_ctx = _make_context("esp32_mq135_01", "temperature_01", "LOW", 1)
        dec_ctx = _make_context("esp32_mq135_01", "temperature_01", "HIGH", 1)

        enc = MessageEncryptor(session_key=key, context=enc_ctx)
        dec = MessageDecryptor(session_key=key, context=dec_ctx)

        envelope = enc.encrypt(b"telemetry")
        with pytest.raises(AuthenticationError):
            dec.decrypt(envelope)

    def test_wrong_policy_version_rejected(self):
        key = _make_session_key("esp32_mq135_01", "temperature_01", "LOW", 1)
        enc_ctx = _make_context("esp32_mq135_01", "temperature_01", "LOW", 1)
        dec_ctx = _make_context("esp32_mq135_01", "temperature_01", "LOW", 999)

        enc = MessageEncryptor(session_key=key, context=enc_ctx)
        dec = MessageDecryptor(session_key=key, context=dec_ctx)

        envelope = enc.encrypt(b"telemetry")
        with pytest.raises(AuthenticationError):
            dec.decrypt(envelope)


# ---------------------------------------------------------------------------
# 3. Tampered ciphertext rejection
# ---------------------------------------------------------------------------

class TestTamperedCiphertext:

    def test_bit_flip_in_ciphertext_rejected(self):
        key = _make_session_key("esp32_mq135_01", "temperature_01", "LOW", 1)
        ctx = _make_context("esp32_mq135_01", "temperature_01", "LOW", 1)
        enc = MessageEncryptor(session_key=key, context=ctx)
        dec = MessageDecryptor(session_key=key, context=ctx)

        envelope = bytearray(enc.encrypt(b"sensor payload"))
        # Flip one bit in the ciphertext (after the header)
        flip_pos = _S1_HEADER_SIZE + 5
        envelope[flip_pos] ^= 0xFF

        with pytest.raises(AuthenticationError):
            dec.decrypt(bytes(envelope))

    def test_truncated_envelope_rejected(self):
        key = _make_session_key("esp32_mq135_01", "temperature_01", "LOW", 1)
        ctx = _make_context("esp32_mq135_01", "temperature_01", "LOW", 1)
        enc = MessageEncryptor(session_key=key, context=ctx)
        dec = MessageDecryptor(session_key=key, context=ctx)

        envelope = enc.encrypt(b"payload")
        truncated = envelope[: _S1_HEADER_SIZE + 5]  # Drop part of the GCM tag

        from qeris.secure_message import MessageCryptoError
        with pytest.raises((MessageCryptoError, AuthenticationError)):
            dec.decrypt(truncated)

    def test_wrong_session_key_rejected(self):
        key_a = _make_session_key("esp32_mq135_01", "temperature_01", "LOW", 1)
        key_b = _make_session_key("esp32_mq135_01", "temperature_01", "LOW", 1)
        # Two independent key derivations should differ
        # (they come from two independent X25519 exchanges)
        assert key_a != key_b, "Two independent KEM exchanges must yield different keys"

        ctx = _make_context("esp32_mq135_01", "temperature_01", "LOW", 1)
        enc = MessageEncryptor(session_key=key_a, context=ctx)
        dec = MessageDecryptor(session_key=key_b, context=ctx)

        envelope = enc.encrypt(b"telemetry")
        with pytest.raises(AuthenticationError):
            dec.decrypt(envelope)


# ---------------------------------------------------------------------------
# 4. Replay protection
# ---------------------------------------------------------------------------

class TestReplayProtection:

    def test_replay_rejected(self):
        key = _make_session_key("esp32_mq135_01", "temperature_01", "LOW", 1)
        ctx = _make_context("esp32_mq135_01", "temperature_01", "LOW", 1)
        enc = MessageEncryptor(session_key=key, context=ctx)
        dec = MessageDecryptor(session_key=key, context=ctx)

        envelope = enc.encrypt(b"msg1")
        dec.decrypt(envelope)  # First delivery — succeeds.

        with pytest.raises(ReplayError):
            dec.decrypt(envelope)  # Replay — must be rejected.

    def test_out_of_order_counter_rejected(self):
        key = _make_session_key("esp32_mq135_01", "temperature_01", "LOW", 1)
        ctx = _make_context("esp32_mq135_01", "temperature_01", "LOW", 1)
        enc = MessageEncryptor(session_key=key, context=ctx)
        dec = MessageDecryptor(session_key=key, context=ctx)

        env1 = enc.encrypt(b"first")
        env2 = enc.encrypt(b"second")

        dec.decrypt(env2)  # Accept counter=1 (0-indexed, then advanced to 1 on first message)
        with pytest.raises(ReplayError):
            dec.decrypt(env1)  # Counter would be <= last seen

    def test_replay_does_not_advance_state(self):
        """Failed replay must not advance the last_counter."""
        key = _make_session_key("esp32_mq135_01", "temperature_01", "LOW", 1)
        ctx = _make_context("esp32_mq135_01", "temperature_01", "LOW", 1)
        enc = MessageEncryptor(session_key=key, context=ctx)
        dec = MessageDecryptor(session_key=key, context=ctx)

        env1 = enc.encrypt(b"first")
        env2 = enc.encrypt(b"second")

        dec.decrypt(env1)
        counter_after_first = dec.last_counter

        with pytest.raises(ReplayError):
            dec.decrypt(env1)  # Replay

        # last_counter must not have changed due to the failed replay.
        assert dec.last_counter == counter_after_first

        # Subsequent fresh message must succeed.
        dec.decrypt(env2)


# ---------------------------------------------------------------------------
# 5. Counter behavior after encryption failure
# ---------------------------------------------------------------------------

class TestCounterBehaviorOnFailure:

    def test_counter_not_advanced_on_bad_plaintext_type(self):
        key = _make_session_key("esp32_mq135_01", "temperature_01", "LOW", 1)
        ctx = _make_context("esp32_mq135_01", "temperature_01", "LOW", 1)
        enc = MessageEncryptor(session_key=key, context=ctx)

        counter_before = enc.next_counter

        from qeris.secure_message import MessageCryptoError
        with pytest.raises(MessageCryptoError):
            enc.encrypt("not bytes")  # type: ignore

        # Counter must NOT have advanced.
        assert enc.next_counter == counter_before


# ---------------------------------------------------------------------------
# 6. CLASSICAL device profile enforcement
# ---------------------------------------------------------------------------

class TestClassicalProfileEnforcement:

    def test_esp32_assigned_classical_mode(self):
        assert DEVICE_CONFIG_MAP["esp32_mq135_01"]["assigned_mode"] == "CLASSICAL"
        assert DEVICE_CONFIG_MAP["esp32_mq135_01"]["assigned_level"] == 1
        assert DEVICE_CONFIG_MAP["esp32_mq135_01"]["negotiated_profile"] == "CLASSICAL_ECDH_AESGCM"

    def test_arduino_assigned_hybrid_mode(self):
        assert DEVICE_CONFIG_MAP["arduino_mq2_01"]["assigned_mode"] == "HYBRID"
        assert DEVICE_CONFIG_MAP["arduino_mq2_01"]["assigned_level"] == 2
        assert DEVICE_CONFIG_MAP["arduino_mq2_01"]["negotiated_profile"] == "HYBRID_X25519_MLKEM_AESGCM"

    def test_bridge_does_not_allow_self_selected_mode(self):
        """The device_id-to-mode mapping is read-only; devices cannot inject their own mode."""
        bridge = SensorBridge()
        # Validate a message whose device_id is registered but try to pass wrong flow
        bad = {
            "device_id": "esp32_mq135_01",
            "flow_id": "patient_telemetry",  # Wrong flow — belongs to arduino_mq2_01
            "sensor_type": "MQ-135",
            "raw_adc": 500,
            "voltage": 2.0,
            "sequence": 1,
        }
        is_valid, err = bridge.validate_message(bad)
        assert not is_valid
        assert "Flow mismatch" in err


# ---------------------------------------------------------------------------
# 7. Full ESP32 bridge telemetry submission (gateway integration)
# ---------------------------------------------------------------------------

class TestESP32BridgeTelemetryIntegration:
    """
    Tests the complete admission-first bridge→gateway pipeline with actual S1 encryption.
    """

    def _admit_and_activate(self, client, device_id: str, flow_id: str, profile: str):
        from qeris.s2.crypto_adapter import client_generate_key_share, client_derive_session_key
        cred = client.app.state.test_cred_esp32
        c_share, c_state = client_generate_key_share("CLASSICAL")
        init_resp = client.post(
            "/api/v1/handshake/initiate",
            json={
                "device_id": device_id,
                "flow_id": flow_id,
                "supported_profiles": [profile],
                "client_key_share_hex": c_share.hex(),
            },
        )
        assert init_resp.status_code == 200, init_resp.text
        init_data = init_resp.json()
        sensitivity = init_data["sensitivity"]
        policy_version = init_data["policy_version"]

        session_key, _ = client_derive_session_key(
            "CLASSICAL",
            bytes.fromhex(init_data["server_key_share_hex"]),
            c_state,
            device_id=device_id,
            flow_id=flow_id,
            sensitivity=sensitivity,
            policy_version=policy_version,
            expected_handshake_id=init_data["handshake_id"],
        )
        ts = int(time.time())
        sig = cred.sign_authentication_message(
            device_id=device_id,
            handshake_id=init_data["handshake_id"],
            challenge_nonce=bytes.fromhex(init_data["challenge_nonce_hex"]),
            timestamp=ts,
        )
        complete_resp = client.post(
            "/api/v1/handshake/complete",
            json={
                "authorization_id": init_data["authorization_id"],
                "device_id": device_id,
                "flow_id": flow_id,
                "negotiated_profile": profile,
                "handshake_id": init_data["handshake_id"],
                "challenge_nonce_hex": init_data["challenge_nonce_hex"],
                "timestamp": ts,
                "signature_hex": sig.hex(),
            },
        )
        assert complete_resp.status_code == 200, complete_resp.text
        session_id = complete_resp.json()["session_id"]
        return session_id, session_key, sensitivity, policy_version

    def test_esp32_encrypted_telemetry_accepted(self, gateway_test_client):
        client = gateway_test_client

        device_id = "esp32_mq135_01"
        flow_id = "temperature_01"
        profile = SecurityProfile.CLASSICAL_ECDH_AESGCM.value
        session_id, session_key, sensitivity, policy_version = self._admit_and_activate(
            client, device_id, flow_id, profile
        )

        # Encrypt telemetry using S1 MessageEncryptor
        ctx = MessageContext(
            device_id=device_id,
            flow_id=flow_id,
            sensitivity_tier=sensitivity,
            policy_version=policy_version,
        )
        enc = MessageEncryptor(session_key=session_key, context=ctx)
        payload_bytes = json.dumps({
            "device_id": device_id,
            "flow_id": flow_id,
            "sensor_type": "MQ-135",
            "raw_adc": 1380,
            "voltage": 3.332,
            "sequence": 42,
        }).encode("utf-8")
        envelope_bytes = enc.encrypt(payload_bytes)

        # Submit protected telemetry to /api/v1/telemetry
        telemetry_resp = client.post(
            "/api/v1/telemetry",
            json={
                "device_id": device_id,
                "flow_id": flow_id,
                "session_id": session_id,
                "encrypted_envelope_hex": envelope_bytes.hex(),
            },
        )
        assert telemetry_resp.status_code == 200, telemetry_resp.text
        result = telemetry_resp.json()
        assert result["status"] == "ACCEPTED"
        assert result["device_id"] == device_id

    def test_tampered_envelope_rejected_by_gateway(self, gateway_test_client):
        client = gateway_test_client

        device_id = "esp32_mq135_01"
        flow_id = "temperature_01"
        profile = SecurityProfile.CLASSICAL_ECDH_AESGCM.value
        session_id, session_key, sensitivity, policy_version = self._admit_and_activate(
            client, device_id, flow_id, profile
        )

        ctx = MessageContext(
            device_id=device_id, flow_id=flow_id,
            sensitivity_tier=sensitivity, policy_version=policy_version,
        )
        enc = MessageEncryptor(session_key=session_key, context=ctx)
        envelope = bytearray(enc.encrypt(b'{"raw_adc": 500}'))
        envelope[_S1_HEADER_SIZE + 3] ^= 0xAB

        resp = client.post(
            "/api/v1/telemetry",
            json={
                "device_id": device_id,
                "flow_id": flow_id,
                "session_id": session_id,
                "encrypted_envelope_hex": bytes(envelope).hex(),
            },
        )
        assert resp.status_code == 400, resp.text
        assert "authentication" in resp.json()["detail"].lower() or \
               "failed" in resp.json()["detail"].lower()

    def test_replay_envelope_rejected_by_gateway(self, gateway_test_client):
        client = gateway_test_client

        device_id = "esp32_mq135_01"
        flow_id = "temperature_01"
        profile = SecurityProfile.CLASSICAL_ECDH_AESGCM.value
        session_id, session_key, sensitivity, policy_version = self._admit_and_activate(
            client, device_id, flow_id, profile
        )

        ctx = MessageContext(
            device_id=device_id, flow_id=flow_id,
            sensitivity_tier=sensitivity, policy_version=policy_version,
        )
        enc = MessageEncryptor(session_key=session_key, context=ctx)
        envelope = enc.encrypt(b'{"raw_adc": 1200}')
        envelope_hex = envelope.hex()

        # First submission — must succeed
        resp1 = client.post(
            "/api/v1/telemetry",
            json={
                "device_id": device_id,
                "flow_id": flow_id,
                "session_id": session_id,
                "encrypted_envelope_hex": envelope_hex,
            },
        )
        assert resp1.status_code == 200, resp1.text

        # Second submission with the same envelope — must be rejected as replay
        resp2 = client.post(
            "/api/v1/telemetry",
            json={
                "device_id": device_id,
                "flow_id": flow_id,
                "session_id": session_id,
                "encrypted_envelope_hex": envelope_hex,
            },
        )
        assert resp2.status_code == 400, resp2.text
