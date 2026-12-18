"""
QERIS Step 2: ML-KEM-512 and context-bound session-key derivation.

This module is isolated from policy verification and gateway integration.
It uses real liboqs-python ML-KEM-512 operations and the Python standard
library for HKDF-SHA256. It never logs or prints secret material.
"""
from __future__ import annotations

import hashlib
import hmac
import struct
from typing import Final

import ctypes
import os
from pathlib import Path
from typing import Any, Optional

_oqs_module: Optional[Any] = None


def _probe_windows_oqs_dll() -> Optional[str]:
    """Check whether oqs.dll can be loaded on Windows without triggering liboqs auto-install."""
    if os.name != "nt":
        return None
    candidates = []
    if os.getenv("OQS_INSTALL_PATH"):
        candidates.append(Path(os.environ["OQS_INSTALL_PATH"]) / "bin" / "oqs.dll")
    candidates.append(Path.home() / "_oqs" / "bin" / "oqs.dll")
    for dll_path in candidates:
        if dll_path.is_file():
            try:
                ctypes.CDLL(str(dll_path))
                return None
            except OSError as exc:
                return f"{type(exc).__name__}: {exc}"
    return "oqs.dll not found in OQS_INSTALL_PATH or ~/_oqs/bin"


def _load_oqs() -> Any:
    global _oqs_module
    if _oqs_module is not None:
        return _oqs_module
    err = _probe_windows_oqs_dll()
    if err is not None:
        raise RuntimeError(
            f"{KEM_ALGORITHM} unavailable: liboqs native library blocked or missing ({err})"
        )
    import oqs as _oqs
    _oqs_module = _oqs
    return _oqs_module


def is_mlkem512_available() -> tuple[bool, Optional[str]]:
    """Return (available, error_message) for ML-KEM-512 without triggering auto-install."""
    try:
        mod = _load_oqs()
        if KEM_ALGORITHM not in mod.get_enabled_kem_mechanisms():
            return False, f"{KEM_ALGORITHM} is not enabled in this liboqs build"
        return True, None
    except Exception as exc:
        return False, f"{type(exc).__name__}: {exc}"

KEM_ALGORITHM: Final[str] = "ML-KEM-512"
HASH_LENGTH: Final[int] = 32
HKDF_SALT: Final[bytes] = b"QERIS-HKDF-SHA256-SALT-v1"
HKDF_LABEL: Final[bytes] = b"QERIS-SESSION-KEY-v1"
SESSION_KEY_LENGTH: Final[int] = 32
HANDSHAKE_TRANSCRIPT_LABEL: Final[bytes] = b"QERIS-HANDSHAKE-TRANSCRIPT-v1"

# FIPS 203 ML-KEM-512 encoded lengths, in bytes.
PUBLIC_KEY_LENGTH: Final[int] = 800
SECRET_KEY_LENGTH: Final[int] = 1632
CIPHERTEXT_LENGTH: Final[int] = 768
SHARED_SECRET_LENGTH: Final[int] = 32


class CryptoInputError(ValueError):
    """Raised when cryptographic input is malformed or out of bounds."""


def _require_bytes(name: str, value: bytes, expected_length: int) -> bytes:
    if not isinstance(value, (bytes, bytearray, memoryview)):
        raise TypeError(f"{name} must be bytes-like")
    result = bytes(value)
    if len(result) != expected_length:
        raise CryptoInputError(
            f"{name} must be exactly {expected_length} bytes; got {len(result)}"
        )
    return result


def _require_context_string(name: str, value: str) -> bytes:
    if not isinstance(value, str):
        raise TypeError(f"{name} must be a string")
    if not value or not value.strip():
        raise CryptoInputError(f"{name} must not be empty or whitespace-only")
    try:
        encoded = value.encode("utf-8")
    except UnicodeEncodeError as exc:
        raise CryptoInputError(f"{name} must be valid UTF-8 text") from exc
    if len(encoded) > 65535:
        raise CryptoInputError(f"{name} is too long (maximum 65535 UTF-8 bytes)")
    return encoded


def _context_info(
    device_id: str,
    flow_id: str,
    sensitivity_tier: str,
    policy_version: int,
) -> bytes:
    """Encode context unambiguously using length-prefixed UTF-8 fields."""
    fields = (
        _require_context_string("device_id", device_id),
        _require_context_string("flow_id", flow_id),
        _require_context_string("sensitivity_tier", sensitivity_tier),
    )
    if type(policy_version) is not int or policy_version < 1:
        raise CryptoInputError("policy_version must be an integer >= 1 (not bool)")
    encoded = bytearray(HKDF_LABEL)
    for field in fields:
        encoded.extend(struct.pack(">I", len(field)))
        encoded.extend(field)
    encoded.extend(struct.pack(">Q", policy_version))
    return bytes(encoded)


def generate_keypair() -> tuple[bytes, bytes]:
    """
    Generate a fresh ML-KEM-512 keypair.

    Returns (public_key, secret_key). The caller must protect the secret key
    and must never log it. For production use, store it only in an approved
    protected key store; this prototype does not provide persistent storage.
    """
    oqs = _load_oqs()
    if KEM_ALGORITHM not in oqs.get_enabled_kem_mechanisms():
        raise RuntimeError(f"{KEM_ALGORITHM} is not enabled in this liboqs build")
    kem = None
    try:
        kem = oqs.KeyEncapsulation(KEM_ALGORITHM)
        public_key = bytes(kem.generate_keypair())
        secret_key = bytes(kem.export_secret_key())
        return (
            _require_bytes("generated public key", public_key, PUBLIC_KEY_LENGTH),
            _require_bytes("generated secret key", secret_key, SECRET_KEY_LENGTH),
        )
    finally:
        if kem is not None:
            kem.free()


def encapsulate(public_key: bytes) -> tuple[bytes, bytes]:
    """Return (ciphertext, shared_secret) for an ML-KEM-512 recipient."""
    public_key = _require_bytes("public_key", public_key, PUBLIC_KEY_LENGTH)
    oqs = _load_oqs()
    if KEM_ALGORITHM not in oqs.get_enabled_kem_mechanisms():
        raise RuntimeError(f"{KEM_ALGORITHM} is not enabled in this liboqs build")
    kem = None
    try:
        kem = oqs.KeyEncapsulation(KEM_ALGORITHM)
        ciphertext, shared_secret = kem.encap_secret(public_key)
        return (
            _require_bytes("ciphertext", ciphertext, CIPHERTEXT_LENGTH),
            _require_bytes("shared_secret", shared_secret, SHARED_SECRET_LENGTH),
        )
    finally:
        if kem is not None:
            kem.free()


def decapsulate(ciphertext: bytes, secret_key: bytes) -> bytes:
    """Decapsulate a correctly sized ciphertext using an ML-KEM-512 secret key."""
    ciphertext = _require_bytes("ciphertext", ciphertext, CIPHERTEXT_LENGTH)
    secret_key = _require_bytes("secret_key", secret_key, SECRET_KEY_LENGTH)
    oqs = _load_oqs()
    if KEM_ALGORITHM not in oqs.get_enabled_kem_mechanisms():
        raise RuntimeError(f"{KEM_ALGORITHM} is not enabled in this liboqs build")
    kem = None
    try:
        kem = oqs.KeyEncapsulation(KEM_ALGORITHM, secret_key=secret_key)
        shared_secret = kem.decap_secret(ciphertext)
        return _require_bytes("decapsulated shared_secret", shared_secret, SHARED_SECRET_LENGTH)
    finally:
        if kem is not None:
            kem.free()


def _hkdf_sha256(ikm: bytes, info: bytes, length: int, salt: bytes = HKDF_SALT) -> bytes:
    """RFC 5869 HKDF using HMAC-SHA256; internal helper."""
    if not ikm:
        raise CryptoInputError("ikm must not be empty")
    if length < 1 or length > 255 * HASH_LENGTH:
        raise CryptoInputError("HKDF output length is out of range")
    prk = hmac.new(salt, ikm, hashlib.sha256).digest()
    output = bytearray()
    previous = b""
    counter = 1
    while len(output) < length:
        previous = hmac.new(
            prk, previous + info + bytes((counter,)), hashlib.sha256
        ).digest()
        output.extend(previous)
        counter += 1
    return bytes(output[:length])


def derive_session_key(
    shared_secret: bytes,
    *,
    device_id: str,
    flow_id: str,
    sensitivity_tier: str,
    policy_version: int,
) -> bytes:
    """
    Derive a 256-bit session key with HKDF-SHA256.

    The shared secret is input key material only; it is never used directly
    as an AEAD key. Context fields are bound into HKDF's info value.
    """
    shared_secret = _require_bytes(
        "shared_secret", shared_secret, SHARED_SECRET_LENGTH
    )
    info = _context_info(device_id, flow_id, sensitivity_tier, policy_version)
    return _hkdf_sha256(shared_secret, info, SESSION_KEY_LENGTH)


def shared_secret_fingerprint(shared_secret: bytes) -> str:
    """Return a non-secret SHA-256 fingerprint for diagnostics/tests only."""
    shared_secret = _require_bytes(
        "shared_secret", shared_secret, SHARED_SECRET_LENGTH
    )
    return hashlib.sha256(shared_secret).hexdigest()


def encode_handshake_transcript(
    public_key: bytes,
    ciphertext: bytes,
    *,
    device_id: str,
    flow_id: str,
    sensitivity_tier: str,
    policy_version: int,
) -> bytes:
    """
    Encode handshake transcript fields unambiguously with length prefixes.

    Fields included:
    - HANDSHAKE_TRANSCRIPT_LABEL (domain separation)
    - public_key (device ephemeral KEM public key, length-prefixed)
    - ciphertext (encapsulated KEM ciphertext, length-prefixed)
    - context_info (canonical length-prefixed device_id, flow_id,
      sensitivity_tier, and policy_version)

    Does NOT include private keys or the shared secret.
    """
    pk_bytes = _require_bytes("public_key", public_key, PUBLIC_KEY_LENGTH)
    ct_bytes = _require_bytes("ciphertext", ciphertext, CIPHERTEXT_LENGTH)
    context_bytes = _context_info(device_id, flow_id, sensitivity_tier, policy_version)

    transcript = bytearray(HANDSHAKE_TRANSCRIPT_LABEL)
    transcript.extend(struct.pack(">I", len(pk_bytes)))
    transcript.extend(pk_bytes)
    transcript.extend(struct.pack(">I", len(ct_bytes)))
    transcript.extend(ct_bytes)
    transcript.extend(struct.pack(">I", len(context_bytes)))
    transcript.extend(context_bytes)
    return bytes(transcript)


def compute_transcript_hash(
    public_key: bytes,
    ciphertext: bytes,
    *,
    device_id: str,
    flow_id: str,
    sensitivity_tier: str,
    policy_version: int,
) -> bytes:
    """Compute raw 32-byte SHA-256 digest of the canonical handshake transcript."""
    transcript = encode_handshake_transcript(
        public_key,
        ciphertext,
        device_id=device_id,
        flow_id=flow_id,
        sensitivity_tier=sensitivity_tier,
        policy_version=policy_version,
    )
    return hashlib.sha256(transcript).digest()


def compute_handshake_id(
    public_key: bytes,
    ciphertext: bytes,
    *,
    device_id: str,
    flow_id: str,
    sensitivity_tier: str,
    policy_version: int,
) -> str:
    """
    Compute a deterministic SHA-256 transcript hash exposed as handshake_id.

    Returns a 64-character lowercase hexadecimal string suitable for
    identifying and correlating the handshake across gateway logs and analytics.
    """
    return compute_transcript_hash(
        public_key,
        ciphertext,
        device_id=device_id,
        flow_id=flow_id,
        sensitivity_tier=sensitivity_tier,
        policy_version=policy_version,
    ).hex()
