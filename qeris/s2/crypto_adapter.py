"""
QERIS S2: S1 Crypto Adapter
Milestone: S1 + S2 + S3 Integration

Bridges S2 Gateway with S1's Classical (X25519), PQC (ML-KEM-512), and Hybrid (X25519 + ML-KEM-768)
session crypto implementations, HKDF key derivation, and context-bound AES-256-GCM message protection.
Maintains dual compatibility with both S1 (QMSG) and S2 (QRS1) wire envelopes.
"""
from __future__ import annotations

import os
import sys
from dataclasses import dataclass
from typing import Any, Optional, Tuple, Union

try:
    from cryptography.hazmat.primitives import serialization as _crypto_serialization
    from cryptography.hazmat.primitives.asymmetric import mlkem as _crypto_mlkem
    _MLKEM768_PQC_AVAILABLE = hasattr(_crypto_mlkem, "MLKEM768PrivateKey") and hasattr(
        _crypto_mlkem, "MLKEM768PublicKey"
    )
except Exception:
    _crypto_serialization = None  # type: ignore
    _crypto_mlkem = None  # type: ignore
    _MLKEM768_PQC_AVAILABLE = False

# Ensure S1, S2, and workspace root are in sys.path
_cur_dir = os.path.dirname(os.path.abspath(__file__))
_root_dir = os.path.abspath(os.path.join(_cur_dir, "..", ".."))
if _root_dir not in sys.path:
    sys.path.insert(0, _root_dir)

import qeris
_s1_pkg = os.path.join(_root_dir, "qeris", "s1", "qeris")
if os.path.isdir(_s1_pkg) and _s1_pkg not in getattr(qeris, "__path__", []):
    qeris.__path__.append(_s1_pkg)

# S2 Native Crypto Engine components
from qeris.s2.crypto_engine import (
    MessageEnvelope as S2MessageEnvelope,
    create_context_aad as s2_create_context_aad,
    derive_session_key as engine_derive_session_key,
)

# S1 PQC Session Crypto & Secure Message
try:
    from qeris.secure_message import (
        AuthenticationError as S1AuthenticationError,
        MessageContext as S1MessageContext,
        MessageDecryptor as S1MessageDecryptor,
        MessageEncryptor as S1MessageEncryptor,
        ReplayError as S1ReplayError,
    )
    _S1_SECURE_MESSAGE_AVAILABLE = True
except Exception:
    _S1_SECURE_MESSAGE_AVAILABLE = False
    S1AuthenticationError = ValueError  # type: ignore
    S1ReplayError = ValueError  # type: ignore

_S1_CRYPTO_IMPORT_ERROR: Optional[str] = None
try:
    from qeris.session_crypto import (
        decapsulate as s1_pqc_decapsulate,
        derive_session_key as s1_derive_session_key,
        encapsulate as s1_pqc_encapsulate,
        generate_keypair as s1_pqc_generate_keypair,
        compute_handshake_id as s1_pqc_handshake_id,
        CryptoInputError as S1CryptoInputError,
        is_mlkem512_available as _s1_is_mlkem512_available,
    )
    _S1_CRYPTO_AVAILABLE, _S1_CRYPTO_IMPORT_ERROR = _s1_is_mlkem512_available()
except Exception as exc:
    _S1_CRYPTO_AVAILABLE = False
    _S1_CRYPTO_IMPORT_ERROR = f"{type(exc).__name__}: {exc}"

# S1 Classical (X25519)
_CLASSICAL_IMPORT_ERROR: Optional[str] = None
try:
    import qeris_classical.session_crypto as classical_crypto
    _CLASSICAL_AVAILABLE = True
except Exception as exc:
    _CLASSICAL_AVAILABLE = False
    _CLASSICAL_IMPORT_ERROR = f"{type(exc).__name__}: {exc}"

# S1 Hybrid (X25519 + ML-KEM-768)
_HYBRID_IMPORT_ERROR: Optional[str] = None
try:
    from qeris.hybrid_session_crypto import (
        HybridCryptoInputError,
        HybridEncapsulation,
        HybridKeyPair,
        generate_hybrid_keypair as s1_generate_hybrid_keypair,
        encapsulate_hybrid as s1_hybrid_encapsulate,
        decapsulate_hybrid as s1_hybrid_decapsulate,
        derive_hybrid_session_key as s1_derive_hybrid_session_key,
        compute_hybrid_handshake_id as s1_compute_hybrid_handshake_id,
    )
    _HYBRID_AVAILABLE = True
except Exception as exc:
    _HYBRID_AVAILABLE = False
    _HYBRID_IMPORT_ERROR = f"{type(exc).__name__}: {exc}"


@dataclass
class CryptoSession:
    """Session context maintaining encryption, decryption, and replay-protection state."""
    device_id: str
    flow_id: str
    sensitivity: str
    policy_version: int
    session_key: bytes
    handshake_id: Optional[str] = None
    mode: str = "PQC"
    _s1_encryptor: Optional[Any] = None
    _s1_decryptor: Optional[Any] = None
    _s2_envelope: Optional[S2MessageEnvelope] = None

    def encrypt(self, plaintext: bytes) -> bytes:
        """Encrypts plaintext using S1 MessageEncryptor (preferred) or S2 MessageEnvelope."""
        if self._s1_encryptor is not None:
            return self._s1_encryptor.encrypt(plaintext)
        if self._s2_envelope is not None:
            return self._s2_envelope.encrypt(plaintext)
        raise RuntimeError("No active encryption engine available on session")

    def decrypt(self, envelope_bytes: bytes) -> bytes:
        """
        Decrypts envelope bytes.
        Automatically detects S1 wire format (b'QMSG') or S2 wire format (b'QRS1').
        """
        if envelope_bytes.startswith(b"QMSG") and self._s1_decryptor is not None:
            return self._s1_decryptor.decrypt(envelope_bytes)
        elif envelope_bytes.startswith(b"QRS1") and self._s2_envelope is not None:
            return self._s2_envelope.decrypt(envelope_bytes)

        # Fallback trial
        if self._s1_decryptor is not None:
            try:
                return self._s1_decryptor.decrypt(envelope_bytes)
            except Exception:
                if self._s2_envelope is not None:
                    return self._s2_envelope.decrypt(envelope_bytes)
                raise
        if self._s2_envelope is not None:
            return self._s2_envelope.decrypt(envelope_bytes)

        raise RuntimeError("No active decryption engine available on session")


def perform_kem_exchange(
    mode: str,
    device_id: str = "dev-sim",
    flow_id: str = "flow-sim",
    sensitivity: str = "HIGH",
    policy_version: int = 1,
) -> Tuple[bytes, str]:
    """
    Simulates a full KEM exchange (client & server) using authentic S1 cryptographic primitives.
    Returns: (session_key: bytes, handshake_id: str)
    """
    import hashlib
    mode_upper = mode.upper()
    if mode_upper == "CLASSICAL" and _CLASSICAL_AVAILABLE:
        client_pub, client_priv = classical_crypto.generate_keypair()
        server_pub, server_priv = classical_crypto.generate_keypair()
        ss = classical_crypto.derive_shared_secret(server_priv, client_pub)
        hid = hashlib.sha256(b"QERIS-CLASSICAL-HANDSHAKE-v1\x00" + client_pub + server_pub).hexdigest()
        key = classical_crypto.derive_session_key(
            ss,
            device_id=device_id,
            flow_id=flow_id,
            sensitivity_tier=sensitivity,
            policy_version=policy_version,
        )
        return key, hid

    elif mode_upper == "HYBRID" and _HYBRID_AVAILABLE:
        client_kp = s1_generate_hybrid_keypair()
        encap = s1_hybrid_encapsulate(client_kp.client_key_share)
        client_ss = s1_hybrid_decapsulate(encap.server_key_share, client_kp)
        if encap.combined_shared_secret != client_ss:
            raise RuntimeError("Hybrid shared secret mismatch")
        hid = s1_compute_hybrid_handshake_id(
            client_kp.client_key_share,
            encap.server_key_share,
            device_id=device_id,
            flow_id=flow_id,
            sensitivity_tier=sensitivity,
            policy_version=policy_version,
        )
        key = s1_derive_hybrid_session_key(
            encap.combined_shared_secret,
            device_id=device_id,
            flow_id=flow_id,
            sensitivity_tier=sensitivity,
            policy_version=policy_version,
            handshake_id=hid,
        )
        return key, hid

    elif mode_upper in ("PQC", "PQ") and (_S1_CRYPTO_AVAILABLE or _MLKEM768_PQC_AVAILABLE):
        if _S1_CRYPTO_AVAILABLE:
            client_pub, client_priv = s1_pqc_generate_keypair()
            ct, server_ss = s1_pqc_encapsulate(client_pub)
            client_ss = s1_pqc_decapsulate(ct, client_priv)
            if server_ss != client_ss:
                raise RuntimeError("PQC shared secret mismatch")
            hid = s1_pqc_handshake_id(
                client_pub,
                ct,
                device_id=device_id,
                flow_id=flow_id,
                sensitivity_tier=sensitivity,
                policy_version=policy_version,
            )
        else:
            sk_obj = _crypto_mlkem.MLKEM768PrivateKey.generate()
            client_pub = sk_obj.public_key().public_bytes(
                _crypto_serialization.Encoding.Raw,
                _crypto_serialization.PublicFormat.Raw,
            )
            server_ss, ct = _crypto_mlkem.MLKEM768PublicKey.from_public_bytes(client_pub).encapsulate()
            client_ss = sk_obj.decapsulate(ct)
            if server_ss != client_ss:
                raise RuntimeError("PQC shared secret mismatch")
            hid = hashlib.sha256(
                b"QERIS-PQC-MLKEM768-HANDSHAKE-v1\x00" + client_pub + ct
            ).hexdigest()
        key = s1_derive_session_key(
            server_ss,
            device_id=device_id,
            flow_id=flow_id,
            sensitivity_tier=sensitivity,
            policy_version=policy_version,
        )
        return key, hid

    raise RuntimeError(
        f"Required cryptographic primitives for mode '{mode_upper}' are unavailable or unsupported"
    )


def client_generate_key_share(mode: str, profile: Optional[str] = None) -> Tuple[bytes, Any]:
    """
    Client-side Step 1 of two-party cryptographic handshake.
    Returns (client_key_share_bytes, client_ephemeral_state).
    """
    mode_upper = mode.upper()
    if mode_upper == "CLASSICAL":
        if not _CLASSICAL_AVAILABLE:
            raise RuntimeError("Classical X25519 cryptography module is unavailable")
        client_pub, client_priv = classical_crypto.generate_keypair()
        return client_pub, {"mode": "CLASSICAL", "client_pub": client_pub, "client_priv": client_priv}

    if mode_upper == "HYBRID":
        if not _HYBRID_AVAILABLE:
            raise RuntimeError(
                f"Hybrid X25519MLKEM768 cryptography module is unavailable ({_HYBRID_IMPORT_ERROR or 'import failed'})"
            )
        client_kp = s1_generate_hybrid_keypair()
        return client_kp.client_key_share, {"mode": "HYBRID", "client_kp": client_kp}

    if mode_upper in ("PQC", "PQ"):
        if profile == "PQC_MLKEM768_AESGCM":
            if not _MLKEM768_PQC_AVAILABLE:
                raise RuntimeError("PQC ML-KEM-768 cryptography module is unavailable")
            sk_obj = _crypto_mlkem.MLKEM768PrivateKey.generate()
            client_pub = sk_obj.public_key().public_bytes(
                _crypto_serialization.Encoding.Raw,
                _crypto_serialization.PublicFormat.Raw,
            )
            return client_pub, {
                "mode": "PQC",
                "profile": "PQC_MLKEM768_AESGCM",
                "client_pub": client_pub,
                "client_priv": sk_obj,
            }
        if not _S1_CRYPTO_AVAILABLE:
            raise RuntimeError(
                f"PQC ML-KEM-512 cryptography module is unavailable ({_S1_CRYPTO_IMPORT_ERROR or 'import failed'})"
            )
        client_pub, client_priv = s1_pqc_generate_keypair()
        return client_pub, {
            "mode": "PQC",
            "profile": "PQC_MLKEM512_AESGCM",
            "client_pub": client_pub,
            "client_priv": client_priv,
        }

    raise ValueError(f"Unsupported cryptographic mode '{mode}'")


def server_process_key_share(
    mode: str,
    client_key_share: bytes,
    *,
    device_id: str,
    flow_id: str,
    sensitivity: str,
    policy_version: int,
    profile: Optional[str] = None,
) -> Tuple[bytes, bytes, str]:
    """
    Gateway-side Step 2 of two-party cryptographic handshake.
    Independently performs server key generation / encapsulation over client_key_share
    and derives the server-side session_key and canonical handshake_id.
    Returns (server_key_share_bytes, session_key_bytes, handshake_id).
    """
    import hashlib
    mode_upper = mode.upper()
    if mode_upper == "CLASSICAL":
        if not _CLASSICAL_AVAILABLE:
            raise RuntimeError("Classical X25519 cryptography module is unavailable")
        if len(client_key_share) != classical_crypto.PUBLIC_KEY_LENGTH:
            raise ValueError(
                f"Invalid X25519 client_key_share length {len(client_key_share)}; "
                f"expected {classical_crypto.PUBLIC_KEY_LENGTH}"
            )
        server_pub, server_priv = classical_crypto.generate_keypair()
        ss = classical_crypto.derive_shared_secret(server_priv, client_key_share)
        hid = hashlib.sha256(
            b"QERIS-CLASSICAL-HANDSHAKE-v1\x00" + client_key_share + server_pub
        ).hexdigest()
        key = classical_crypto.derive_session_key(
            ss,
            device_id=device_id,
            flow_id=flow_id,
            sensitivity_tier=sensitivity,
            policy_version=policy_version,
        )
        return server_pub, key, hid

    if mode_upper == "HYBRID":
        if not _HYBRID_AVAILABLE:
            raise RuntimeError("Hybrid X25519MLKEM768 cryptography module is unavailable")
        encap = s1_hybrid_encapsulate(client_key_share)
        hid = s1_compute_hybrid_handshake_id(
            client_key_share,
            encap.server_key_share,
            device_id=device_id,
            flow_id=flow_id,
            sensitivity_tier=sensitivity,
            policy_version=policy_version,
        )
        key = s1_derive_hybrid_session_key(
            encap.combined_shared_secret,
            device_id=device_id,
            flow_id=flow_id,
            sensitivity_tier=sensitivity,
            policy_version=policy_version,
            handshake_id=hid,
        )
        return encap.server_key_share, key, hid

    if mode_upper in ("PQC", "PQ"):
        if profile == "PQC_MLKEM768_AESGCM" or (profile is None and len(client_key_share) == 1184):
            if not _MLKEM768_PQC_AVAILABLE:
                raise RuntimeError("PQC ML-KEM-768 cryptography module is unavailable")
            if len(client_key_share) != 1184:
                raise ValueError(
                    f"Invalid ML-KEM-768 client_key_share length {len(client_key_share)}; expected 1184"
                )
            pub_obj = _crypto_mlkem.MLKEM768PublicKey.from_public_bytes(client_key_share)
            server_ss, ct = pub_obj.encapsulate()
            hid = hashlib.sha256(
                b"QERIS-PQC-MLKEM768-HANDSHAKE-v1\x00" + client_key_share + ct
            ).hexdigest()
            key = s1_derive_session_key(
                server_ss,
                device_id=device_id,
                flow_id=flow_id,
                sensitivity_tier=sensitivity,
                policy_version=policy_version,
            )
            return ct, key, hid

        if not _S1_CRYPTO_AVAILABLE:
            raise RuntimeError(
                f"PQC ML-KEM-512 cryptography module is unavailable ({_S1_CRYPTO_IMPORT_ERROR or 'import failed'})"
            )
        ct, server_ss = s1_pqc_encapsulate(client_key_share)
        hid = s1_pqc_handshake_id(
            client_key_share,
            ct,
            device_id=device_id,
            flow_id=flow_id,
            sensitivity_tier=sensitivity,
            policy_version=policy_version,
        )
        key = s1_derive_session_key(
            server_ss,
            device_id=device_id,
            flow_id=flow_id,
            sensitivity_tier=sensitivity,
            policy_version=policy_version,
        )
        return ct, key, hid

    raise ValueError(f"Unsupported cryptographic mode '{mode}'")


def client_derive_session_key(
    mode: str,
    server_key_share: bytes,
    client_state: Any,
    *,
    device_id: str,
    flow_id: str,
    sensitivity: str,
    policy_version: int,
    expected_handshake_id: Optional[str] = None,
    profile: Optional[str] = None,
) -> Tuple[bytes, str]:
    """
    Client-side Step 3 of two-party cryptographic handshake.
    Independently decapsulates / derives the shared secret and session key.
    Returns (session_key_bytes, handshake_id).
    """
    import hashlib
    mode_upper = mode.upper()
    if mode_upper == "CLASSICAL":
        if not _CLASSICAL_AVAILABLE:
            raise RuntimeError("Classical X25519 cryptography module is unavailable")
        client_pub = client_state["client_pub"]
        client_priv = client_state["client_priv"]
        ss = classical_crypto.derive_shared_secret(client_priv, server_key_share)
        hid = hashlib.sha256(
            b"QERIS-CLASSICAL-HANDSHAKE-v1\x00" + client_pub + server_key_share
        ).hexdigest()
        if expected_handshake_id and hid != expected_handshake_id:
            raise ValueError("Classical handshake transcript ID mismatch")
        key = classical_crypto.derive_session_key(
            ss,
            device_id=device_id,
            flow_id=flow_id,
            sensitivity_tier=sensitivity,
            policy_version=policy_version,
        )
        return key, hid

    if mode_upper == "HYBRID":
        if not _HYBRID_AVAILABLE:
            raise RuntimeError("Hybrid X25519MLKEM768 cryptography module is unavailable")
        client_kp: HybridKeyPair = client_state["client_kp"]
        combined_ss = s1_hybrid_decapsulate(server_key_share, client_kp)
        hid = s1_compute_hybrid_handshake_id(
            client_kp.client_key_share,
            server_key_share,
            device_id=device_id,
            flow_id=flow_id,
            sensitivity_tier=sensitivity,
            policy_version=policy_version,
        )
        if expected_handshake_id and hid != expected_handshake_id:
            raise ValueError("Hybrid handshake transcript ID mismatch")
        key = s1_derive_hybrid_session_key(
            combined_ss,
            device_id=device_id,
            flow_id=flow_id,
            sensitivity_tier=sensitivity,
            policy_version=policy_version,
            handshake_id=hid,
        )
        return key, hid

    if mode_upper in ("PQC", "PQ"):
        eff_profile = profile or client_state.get("profile")
        if eff_profile == "PQC_MLKEM768_AESGCM":
            if not _MLKEM768_PQC_AVAILABLE:
                raise RuntimeError("PQC ML-KEM-768 cryptography module is unavailable")
            if len(server_key_share) != 1088:
                raise ValueError(
                    f"Invalid ML-KEM-768 server_key_share length {len(server_key_share)}; expected 1088"
                )
            client_pub = client_state["client_pub"]
            sk_obj = client_state["client_priv"]
            client_ss = sk_obj.decapsulate(server_key_share)
            hid = hashlib.sha256(
                b"QERIS-PQC-MLKEM768-HANDSHAKE-v1\x00" + client_pub + server_key_share
            ).hexdigest()
            if expected_handshake_id and hid != expected_handshake_id:
                raise ValueError("PQC handshake transcript ID mismatch")
            key = s1_derive_session_key(
                client_ss,
                device_id=device_id,
                flow_id=flow_id,
                sensitivity_tier=sensitivity,
                policy_version=policy_version,
            )
            return key, hid

        if not _S1_CRYPTO_AVAILABLE:
            raise RuntimeError(
                f"PQC ML-KEM-512 cryptography module is unavailable ({_S1_CRYPTO_IMPORT_ERROR or 'import failed'})"
            )
        client_pub = client_state["client_pub"]
        client_priv = client_state["client_priv"]
        client_ss = s1_pqc_decapsulate(server_key_share, client_priv)
        hid = s1_pqc_handshake_id(
            client_pub,
            server_key_share,
            device_id=device_id,
            flow_id=flow_id,
            sensitivity_tier=sensitivity,
            policy_version=policy_version,
        )
        if expected_handshake_id and hid != expected_handshake_id:
            raise ValueError("PQC handshake transcript ID mismatch")
        key = s1_derive_session_key(
            client_ss,
            device_id=device_id,
            flow_id=flow_id,
            sensitivity_tier=sensitivity,
            policy_version=policy_version,
        )
        return key, hid

    raise ValueError(f"Unsupported cryptographic mode '{mode}'")


def rebind_crypto_session(
    crypto_session: CryptoSession,
    *,
    sensitivity: str,
    policy_version: int,
) -> None:
    """
    Updates both S1 MessageEncryptor/Decryptor AAD and S2 MessageEnvelope AAD
    upon a permitted DEC-4 policy rebind without resetting replay counters.
    """
    crypto_session.sensitivity = sensitivity
    crypto_session.policy_version = policy_version

    if _S1_SECURE_MESSAGE_AVAILABLE:
        s1_ctx = S1MessageContext(
            device_id=crypto_session.device_id,
            flow_id=crypto_session.flow_id,
            sensitivity_tier=sensitivity,
            policy_version=policy_version,
        )
        encoded_aad = s1_ctx.encode()
        if crypto_session._s1_encryptor is not None:
            crypto_session._s1_encryptor._context_aad = encoded_aad
        if crypto_session._s1_decryptor is not None:
            crypto_session._s1_decryptor._context_aad = encoded_aad

    if crypto_session._s2_envelope is not None:
        crypto_session._s2_envelope._context_aad = s2_create_context_aad(
            crypto_session.device_id,
            crypto_session.flow_id,
            sensitivity,
            policy_version,
        )


def establish_session(
    device_id: str,
    flow_id: str,
    sensitivity: str,
    policy_version: int,
    session_key: Optional[bytes] = None,
    mode: str = "PQC",
    handshake_id: Optional[str] = None,
) -> CryptoSession:
    """
    Establishes a cryptographically protected session context.
    Binds both S1 MessageEncryptor/Decryptor (context-bound) and S2 MessageEnvelope.
    """
    if session_key is None:
        key, hid = perform_kem_exchange(
            mode=mode,
            device_id=device_id,
            flow_id=flow_id,
            sensitivity=sensitivity,
            policy_version=policy_version,
        )
        if handshake_id is None:
            handshake_id = hid
    else:
        key = session_key

    s1_enc = None
    s1_dec = None
    if _S1_SECURE_MESSAGE_AVAILABLE:
        try:
            s1_ctx = S1MessageContext(
                device_id=device_id,
                flow_id=flow_id,
                sensitivity_tier=sensitivity,
                policy_version=policy_version,
            )
            s1_enc = S1MessageEncryptor(session_key=key, context=s1_ctx)
            s1_dec = S1MessageDecryptor(session_key=key, context=s1_ctx)
        except Exception:
            s1_enc = None
            s1_dec = None

    s2_context_aad = s2_create_context_aad(device_id, flow_id, sensitivity, policy_version)
    s2_env = S2MessageEnvelope(session_key=key, context_aad=s2_context_aad)

    return CryptoSession(
        device_id=device_id,
        flow_id=flow_id,
        sensitivity=sensitivity,
        policy_version=policy_version,
        session_key=key,
        handshake_id=handshake_id,
        mode=mode,
        _s1_encryptor=s1_enc,
        _s1_decryptor=s1_dec,
        _s2_envelope=s2_env,
    )
