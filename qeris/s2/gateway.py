"""
QERIS S2: Security Gateway Main Application Entry Point

Starts the FastAPI gateway service with pre-configured authority keys,
default registered devices, and persistent anti-rollback policy store.
"""
from __future__ import annotations

import os
import sys
from pathlib import Path

# Ensure project root is in sys.path
_PROJECT_ROOT = str(Path(__file__).resolve().parent.parent.parent)
if _PROJECT_ROOT not in sys.path:
    sys.path.insert(0, _PROJECT_ROOT)

from qeris.s2.capability_registry import DeviceCapabilityProfile, DeviceRegistry
from qeris.s2.config import (
    DEFAULT_AUTHORITY_ID,
    DEFAULT_GATEWAY_HOST,
    DEFAULT_GATEWAY_PORT,
    GatewayConfig,
    SecurityProfile,
)
from qeris.s2.crypto_engine import generate_authority_keypair
from qeris.s2.gateway_service import create_gateway_app
from qeris.s2.policy_schema import FlowPolicyModel, PolicyDocumentModel
from qeris.s2.policy_signer import sign_policy_document
from qeris.s2.policy_store import PolicyStore

# Authority Key storage path for local gateway demo
_BASE_DIR = Path(__file__).resolve().parent
_AUTH_KEY_DIR = _BASE_DIR / ".authority_keys"
_AUTH_KEY_DIR.mkdir(parents=True, exist_ok=True)
_PRIV_KEY_PATH = _AUTH_KEY_DIR / "authority_priv.pem"
_PUB_KEY_PATH = _AUTH_KEY_DIR / "authority_pub.pem"

if _PRIV_KEY_PATH.exists() and _PUB_KEY_PATH.exists():
    with open(_PRIV_KEY_PATH, "rb") as f:
        _authority_priv_pem = f.read()
    with open(_PUB_KEY_PATH, "rb") as f:
        _authority_pub_pem = f.read()
else:
    _authority_priv_pem, _authority_pub_pem, _ = generate_authority_keypair()
    with open(_PRIV_KEY_PATH, "wb") as f:
        f.write(_authority_priv_pem)
    with open(_PUB_KEY_PATH, "wb") as f:
        f.write(_authority_pub_pem)

# Map trusted authority ID to its public key
_trusted_authorities = {
    DEFAULT_AUTHORITY_ID: _authority_pub_pem,
    "QERIS-GATEWAY": _authority_pub_pem,  # S3 alias compatibility
}

# Initialize Storage & Registry
_policy_store = PolicyStore()
_registry = DeviceRegistry()

# Enroll default device capability profiles if not present
_default_devices = [
    DeviceCapabilityProfile(
        device_id="device_001",
        device_class="esp32_constrained",
        supported_modes=["CLASSICAL", "HYBRID"],
        supported_security_profiles=[
            SecurityProfile.CLASSICAL_ECDH_AESGCM.value,
            SecurityProfile.HYBRID_X25519_MLKEM_AESGCM.value,
        ],
        ram_bytes_available=320 * 1024,
        max_packet_size_mtu=1280,
    ),
    DeviceCapabilityProfile(
        device_id="device_002",
        device_class="edge_gateway",
        supported_modes=["CLASSICAL", "HYBRID", "PQC"],
        supported_security_profiles=[
            SecurityProfile.CLASSICAL_ECDH_AESGCM.value,
            SecurityProfile.HYBRID_X25519_MLKEM_AESGCM.value,
            SecurityProfile.PQC_MLKEM512_AESGCM.value,
            SecurityProfile.PQC_MLKEM768_AESGCM.value,
        ],
        ram_bytes_available=1024 * 1024,
        max_packet_size_mtu=1500,
    ),
    DeviceCapabilityProfile(
        device_id="device_003",
        device_class="esp32_constrained",
        supported_modes=["CLASSICAL"],
        supported_security_profiles=[SecurityProfile.CLASSICAL_ECDH_AESGCM.value],
        ram_bytes_available=64 * 1024,
        max_packet_size_mtu=512,
    ),
    DeviceCapabilityProfile(
        device_id="dev_esp32_constrained_01",
        device_class="esp32_constrained",
        supported_modes=["CLASSICAL", "HYBRID", "PQC"],
        supported_security_profiles=[
            SecurityProfile.CLASSICAL_ECDH_AESGCM.value,
            SecurityProfile.HYBRID_X25519_MLKEM_AESGCM.value,
            SecurityProfile.PQC_MLKEM512_AESGCM.value,
            SecurityProfile.PQC_MLKEM768_AESGCM.value,
        ],
        ram_bytes_available=320 * 1024,
        max_packet_size_mtu=1280,
        bridge_assisted=True,
        crypto_endpoint="HOST_BRIDGE",
        bridge_ram_bytes_available=1024 * 1024,
        bridge_max_packet_size_mtu=1500,
    ),
    DeviceCapabilityProfile(
        device_id="esp32_mq135_01",
        device_class="esp32_devkit_v1",
        supported_modes=["CLASSICAL"],
        supported_security_profiles=[
            SecurityProfile.CLASSICAL_ECDH_AESGCM.value,
        ],
        ram_bytes_available=320 * 1024,
        max_packet_size_mtu=1280,
        bridge_assisted=True,
        crypto_endpoint="HOST_BRIDGE",
        bridge_ram_bytes_available=1024 * 1024,
        bridge_max_packet_size_mtu=1500,
    ),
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
        bridge_assisted=True,
        crypto_endpoint="HOST_BRIDGE",
        bridge_ram_bytes_available=1024 * 1024,
        bridge_max_packet_size_mtu=1500,
    ),
]

for dev in _default_devices:
    if not _registry.get_device(dev.device_id):
        _registry.register_device(dev)

def build_four_class_policies() -> dict[str, FlowPolicyModel]:
    return {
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
    }


def build_default_policies() -> dict[str, FlowPolicyModel]:
    policies = build_four_class_policies()
    policies.update({
        "temperature_01": FlowPolicyModel(
            flow_id="temperature_01",
            device_scope=["*"],
            sensitivity="LOW",
            minimum_mode="CLASSICAL",
            approved_security_profiles=[
                SecurityProfile.CLASSICAL_ECDH_AESGCM.value,
                SecurityProfile.HYBRID_X25519_MLKEM_AESGCM.value,
                SecurityProfile.PQC_MLKEM512_AESGCM.value,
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
        "emergency_stop": FlowPolicyModel(
            flow_id="emergency_stop",
            device_scope=["*"],
            sensitivity="CRITICAL",
            minimum_mode="PQC",
            approved_security_profiles=[
                SecurityProfile.PQC_MLKEM512_AESGCM.value,
                SecurityProfile.PQC_MLKEM768_AESGCM.value,
            ],
        ),
        "flow_critical_01": FlowPolicyModel(
            flow_id="flow_critical_01",
            device_scope=["*"],
            sensitivity="CRITICAL",
            minimum_mode="PQC",
            approved_security_profiles=[
                SecurityProfile.PQC_MLKEM512_AESGCM.value,
                SecurityProfile.PQC_MLKEM768_AESGCM.value,
            ],
        ),
    })
    return policies


def ensure_four_class_policy(
    policy_store: PolicyStore,
    authority_priv_pem: bytes,
    trusted_authorities: dict,
    authority_id: str = DEFAULT_AUTHORITY_ID,
) -> None:
    """
    Ensures both fresh and pre-existing SQLite PolicyStores contain the four
    demonstration flow IDs (LOW, MEDIUM, HIGH, CRITICAL) while preserving
    existing legacy flows, ML-DSA-65 verification, and anti-rollback versioning.
    """
    active = policy_store.get_active_policy()
    if active is None:
        doc = PolicyDocumentModel(
            authority_id=authority_id,
            policy_version=1,
            policies=build_default_policies(),
        )
        env = sign_policy_document(doc, authority_priv_pem)
        policy_store.install_policy(env, trusted_authorities)
        return

    four_class = build_four_class_policies()
    missing = [k for k in four_class if k not in active.policy.policies]
    if missing:
        merged = dict(active.policy.policies)
        for k in missing:
            merged[k] = four_class[k]
        doc = PolicyDocumentModel(
            authority_id=active.policy.authority_id,
            policy_version=active.policy.policy_version + 1,
            policies=merged,
        )
        env = sign_policy_document(doc, authority_priv_pem)
        policy_store.install_policy(env, trusted_authorities)


# Install or upgrade signed policy to include LOW, MEDIUM, HIGH, CRITICAL + legacy flows
ensure_four_class_policy(_policy_store, _authority_priv_pem, _trusted_authorities)

# Configure gateway for live operation (defaulting to local dev key if unset)
_gw_config = GatewayConfig(
    admin_api_key=os.getenv("QERIS_ADMIN_API_KEY", "qeris-admin-dev-key"),
)

# Create the FastAPI instance
app = create_gateway_app(
    policy_store=_policy_store,
    registry=_registry,
    trusted_authorities=_trusted_authorities,
    config=_gw_config,
)

if __name__ == "__main__":
    import uvicorn
    uvicorn.run(app, host=DEFAULT_GATEWAY_HOST, port=DEFAULT_GATEWAY_PORT)
