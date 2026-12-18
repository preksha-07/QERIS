"""
QERIS S2: Gateway Session Manager, Pending Authorization Store, and DEC-4 Policy Epoch Guard

Manages:
1. Bounded, single-use PendingAuthorizationContext lifecycle (admission -> activation).
2. Concurrent server-side GatewaySessionContext objects keyed authoritatively by session_id.
3. S3 Policy-Epoch activation_check() integration (Invariant I8).
4. DEC-4 policy-epoch rebind, including updating the active S1 MessageDecryptor/Encryptor AAD.
"""
from __future__ import annotations

import secrets
import threading
import time
import uuid
from dataclasses import dataclass, field
from enum import Enum
from typing import Any, Optional

from qeris.s2.crypto_engine import MessageEnvelope, create_context_aad
from qeris.s2.policy_schema import SignedPolicyEnvelopeModel


DEFAULT_PENDING_AUTH_TTL_SECONDS: float = 45.0


class SessionState(str, Enum):
    INITIALIZING = "INITIALIZING"
    ACTIVE       = "ACTIVE"
    STALE        = "STALE"
    TERMINATED   = "TERMINATED"


class AuthorizationStatus(str, Enum):
    PENDING   = "PENDING"
    ACTIVATED = "ACTIVATED"
    REJECTED  = "REJECTED"
    EXPIRED   = "EXPIRED"


@dataclass
class PendingAuthorizationContext:
    """
    Server-side pending admission context binding policy authorization,
    device identity, capability/readiness, S3 HandshakeContextRecord,
    and server-derived cryptographic key material.
    """
    authorization_id: str
    device_id: str
    flow_id: str
    handshake_id: str
    sensitivity: str
    minimum_mode: str
    authorized_profile: str
    authorized_mode: str
    approved_profiles: list[str]
    readiness_status: str
    crypto_endpoint: str
    bridge_assisted: bool
    policy_version: int
    policy_digest: str
    policy_epoch: int
    issued_at: float
    expires_at: float
    authenticated: bool = False
    challenge_nonce_hex: Optional[str] = None
    s3_handshake_record: Optional[Any] = None
    status: AuthorizationStatus = AuthorizationStatus.PENDING
    consumed: bool = False
    _session_key: Optional[bytes] = field(default=None, repr=False)
    _server_ephemeral_state: Optional[dict[str, Any]] = field(default=None, repr=False)

    def is_expired(self, now: Optional[float] = None) -> bool:
        current = time.time() if now is None else now
        return current > self.expires_at

    def clear_secrets(self) -> None:
        """Securely drops server-held ephemeral secrets and key material."""
        self._session_key = None
        if self._server_ephemeral_state is not None:
            self._server_ephemeral_state.clear()
            self._server_ephemeral_state = None

    def to_summary_dict(self) -> dict[str, Any]:
        """Safe summary for APIs and audit logs (never exposes keys or secrets)."""
        return {
            "authorization_id": self.authorization_id,
            "device_id": self.device_id,
            "flow_id": self.flow_id,
            "handshake_id": self.handshake_id,
            "authenticated": self.authenticated,
            "sensitivity": self.sensitivity,
            "minimum_mode": self.minimum_mode,
            "authorized_profile": self.authorized_profile,
            "authorized_mode": self.authorized_mode,
            "readiness_status": self.readiness_status,
            "crypto_endpoint": self.crypto_endpoint,
            "bridge_assisted": self.bridge_assisted,
            "policy_version": self.policy_version,
            "policy_digest": self.policy_digest,
            "policy_epoch": self.policy_epoch,
            "issued_at": self.issued_at,
            "expires_at": self.expires_at,
            "status": self.status.value,
            "consumed": self.consumed,
        }


@dataclass
class GatewaySessionContext:
    session_id: str
    device_id: str
    flow_id: str
    policy_version: int
    policy_digest: str
    policy_epoch: int
    sensitivity: str
    negotiated_profile: str
    negotiated_mode: str
    approved_profiles: list[str]
    session_key: bytes = field(repr=False)  # 32 bytes; strictly protected, NEVER logged
    created_at: float = 0.0
    last_seen_at: float = 0.0
    state: SessionState = SessionState.ACTIVE
    message_envelope: Optional[MessageEnvelope] = None
    handshake_id: Optional[str] = None
    authorization_id: Optional[str] = None
    authenticated: bool = False
    crypto_endpoint: str = "DEVICE"
    bridge_assisted: bool = False
    expires_at: Optional[float] = None
    crypto_session: Optional[Any] = None

    def is_expired(self, now: Optional[float] = None) -> bool:
        if self.expires_at is None:
            return False
        current = time.time() if now is None else now
        return current > self.expires_at

    def encrypt(self, plaintext: bytes) -> bytes:
        """Encrypts plaintext using S1 CryptoSession (preferred) or S2 MessageEnvelope."""
        if self.crypto_session is not None:
            return self.crypto_session.encrypt(plaintext)
        if self.message_envelope is not None:
            return self.message_envelope.encrypt(plaintext)
        raise RuntimeError("No encryption engine available on session")

    def decrypt(self, ciphertext: bytes) -> bytes:
        """Decrypts ciphertext using S1 CryptoSession (preferred) or S2 MessageEnvelope."""
        if self.crypto_session is not None:
            return self.crypto_session.decrypt(ciphertext)
        if self.message_envelope is not None:
            return self.message_envelope.decrypt(ciphertext)
        raise RuntimeError("No decryption engine available on session")

    def to_summary_dict(self) -> dict[str, Any]:
        """Safe summary for logging and APIs (omits secret keys)."""
        return {
            "session_id": self.session_id,
            "authorization_id": self.authorization_id,
            "device_id": self.device_id,
            "flow_id": self.flow_id,
            "policy_version": self.policy_version,
            "policy_digest": self.policy_digest,
            "policy_epoch": self.policy_epoch,
            "sensitivity": self.sensitivity,
            "negotiated_profile": self.negotiated_profile,
            "negotiated_mode": self.negotiated_mode,
            "authenticated": self.authenticated,
            "crypto_endpoint": self.crypto_endpoint,
            "bridge_assisted": self.bridge_assisted,
            "state": self.state.value,
            "created_at": self.created_at,
            "last_seen_at": self.last_seen_at,
            "expires_at": self.expires_at,
            "handshake_id": self.handshake_id,
        }


class SessionManager:
    """
    Thread-safe manager for pending admissions, concurrent gateway sessions,
    and policy-epoch binding.
    """

    def __init__(self, pending_auth_ttl_seconds: float = DEFAULT_PENDING_AUTH_TTL_SECONDS):
        self._lock = threading.RLock()
        self._pending_auth_ttl_seconds = float(pending_auth_ttl_seconds)
        # Authoritative store for pending admissions keyed by authorization_id
        self._pending_auths: dict[str, PendingAuthorizationContext] = {}
        # Authoritative store for sessions keyed by session_id
        self._sessions_by_id: dict[str, GatewaySessionContext] = {}
        # Convenience index for latest session by (device_id, flow_id); never overwrites _sessions_by_id
        self._latest_session_by_flow: dict[tuple[str, str], str] = {}
        self._current_epoch: int = 1

    def advance_epoch(self) -> int:
        with self._lock:
            self._current_epoch += 1
            return self._current_epoch

    def get_current_epoch(self) -> int:
        with self._lock:
            return self._current_epoch

    # -----------------------------------------------------------------------
    # Pending Authorization Lifecycle
    # -----------------------------------------------------------------------

    def _cleanup_expired_pending_locked(self, now: float) -> int:
        cleaned = 0
        to_delete: list[str] = []
        for auth_id, ctx in self._pending_auths.items():
            if ctx.status == AuthorizationStatus.PENDING and ctx.is_expired(now):
                ctx.status = AuthorizationStatus.EXPIRED
                ctx.clear_secrets()
                cleaned += 1
            elif ctx.status != AuthorizationStatus.PENDING and (now - ctx.expires_at) > 300.0:
                ctx.clear_secrets()
                to_delete.append(auth_id)
        for auth_id in to_delete:
            self._pending_auths.pop(auth_id, None)
        return cleaned

    def cleanup_expired_pending_authorizations(self) -> int:
        with self._lock:
            return self._cleanup_expired_pending_locked(time.time())

    def create_pending_authorization(
        self,
        *,
        device_id: str,
        flow_id: str,
        handshake_id: str,
        sensitivity: str,
        minimum_mode: str,
        authorized_profile: str,
        authorized_mode: str,
        approved_profiles: list[str],
        readiness_status: str,
        crypto_endpoint: str,
        bridge_assisted: bool,
        policy_envelope: SignedPolicyEnvelopeModel,
        session_key: bytes,
        challenge_nonce_hex: Optional[str] = None,
        s3_handshake_record: Optional[Any] = None,
        ttl_seconds: Optional[float] = None,
    ) -> PendingAuthorizationContext:
        now = time.time()
        ttl = float(ttl_seconds) if ttl_seconds is not None else self._pending_auth_ttl_seconds
        auth_id = f"auth-{secrets.token_urlsafe(24)}"

        with self._lock:
            self._cleanup_expired_pending_locked(now)
            ctx = PendingAuthorizationContext(
                authorization_id=auth_id,
                device_id=device_id,
                flow_id=flow_id,
                handshake_id=handshake_id,
                sensitivity=sensitivity,
                minimum_mode=minimum_mode,
                authorized_profile=authorized_profile,
                authorized_mode=authorized_mode,
                approved_profiles=list(approved_profiles),
                readiness_status=readiness_status,
                crypto_endpoint=crypto_endpoint,
                bridge_assisted=bridge_assisted,
                policy_version=policy_envelope.policy.policy_version,
                policy_digest=policy_envelope.policy_digest,
                policy_epoch=self._current_epoch,
                issued_at=now,
                expires_at=now + ttl,
                authenticated=False,
                challenge_nonce_hex=challenge_nonce_hex,
                s3_handshake_record=s3_handshake_record,
                status=AuthorizationStatus.PENDING,
                consumed=False,
                _session_key=session_key,
            )
            self._pending_auths[auth_id] = ctx
            return ctx

    def get_pending_authorization(self, authorization_id: str) -> Optional[PendingAuthorizationContext]:
        now = time.time()
        with self._lock:
            ctx = self._pending_auths.get(authorization_id)
            if ctx is None:
                return None
            if ctx.status == AuthorizationStatus.PENDING and ctx.is_expired(now):
                ctx.status = AuthorizationStatus.EXPIRED
                ctx.clear_secrets()
            return ctx

    def reject_pending_authorization(self, authorization_id: str) -> None:
        with self._lock:
            ctx = self._pending_auths.get(authorization_id)
            if ctx is not None:
                if ctx.status == AuthorizationStatus.PENDING:
                    ctx.status = AuthorizationStatus.REJECTED
                ctx.consumed = True
                ctx.clear_secrets()

    def validate_and_consume_authorization(
        self,
        *,
        authorization_id: str,
        device_id: str,
        flow_id: str,
        handshake_id: str,
        negotiated_profile: str,
    ) -> tuple[bool, str, Optional[PendingAuthorizationContext], Optional[bytes]]:
        """
        Atomically validates and consumes a pending authorization context.
        Returns (ok, reason, ctx, session_key_bytes).
        On permanent binding mismatch or expiry, marks consumed/rejected and clears secrets.
        """
        now = time.time()
        with self._lock:
            self._cleanup_expired_pending_locked(now)
            ctx = self._pending_auths.get(authorization_id)
            if ctx is None:
                return False, f"Unknown authorization_id '{authorization_id}'", None, None

            if ctx.consumed or ctx.status == AuthorizationStatus.ACTIVATED:
                return False, f"Authorization '{authorization_id}' has already been consumed", ctx, None

            if ctx.status == AuthorizationStatus.REJECTED:
                return False, f"Authorization '{authorization_id}' was permanently rejected", ctx, None

            if ctx.status == AuthorizationStatus.EXPIRED or ctx.is_expired(now):
                ctx.status = AuthorizationStatus.EXPIRED
                ctx.consumed = True
                ctx.clear_secrets()
                return False, f"Authorization '{authorization_id}' has expired", ctx, None

            if ctx.status != AuthorizationStatus.PENDING:
                return False, f"Authorization '{authorization_id}' is not PENDING (state={ctx.status.value})", ctx, None

            # Binding checks — fail closed and invalidate token on mismatch
            if ctx.device_id != device_id:
                ctx.status = AuthorizationStatus.REJECTED
                ctx.consumed = True
                ctx.clear_secrets()
                return False, f"Device mismatch for authorization '{authorization_id}'", ctx, None

            if ctx.flow_id != flow_id:
                ctx.status = AuthorizationStatus.REJECTED
                ctx.consumed = True
                ctx.clear_secrets()
                return False, f"Flow mismatch for authorization '{authorization_id}'", ctx, None

            if ctx.handshake_id != handshake_id:
                ctx.status = AuthorizationStatus.REJECTED
                ctx.consumed = True
                ctx.clear_secrets()
                return False, f"Handshake ID mismatch for authorization '{authorization_id}'", ctx, None

            if ctx.authorized_profile != negotiated_profile:
                ctx.status = AuthorizationStatus.REJECTED
                ctx.consumed = True
                ctx.clear_secrets()
                return (
                    False,
                    f"Profile '{negotiated_profile}' does not match authorized profile '{ctx.authorized_profile}'",
                    ctx,
                    None,
                )

            session_key = ctx._session_key
            if not session_key:
                ctx.status = AuthorizationStatus.REJECTED
                ctx.consumed = True
                ctx.clear_secrets()
                return False, "Missing server-derived session key on authorization", ctx, None

            # Atomic single-use consumption
            ctx.consumed = True
            ctx.status = AuthorizationStatus.ACTIVATED
            ctx._session_key = None
            return True, "AUTHORIZATION_CONSUMED", ctx, session_key

    def list_pending_authorizations(self) -> list[dict[str, Any]]:
        now = time.time()
        with self._lock:
            self._cleanup_expired_pending_locked(now)
            return [ctx.to_summary_dict() for ctx in self._pending_auths.values()]

    # -----------------------------------------------------------------------
    # Active Session Lifecycle
    # -----------------------------------------------------------------------

    def create_session(
        self,
        device_id: str,
        flow_id: str,
        policy_envelope: SignedPolicyEnvelopeModel,
        negotiated_profile: str,
        negotiated_mode: str,
        session_key: bytes,
        handshake_id: Optional[str] = None,
        authorization_id: Optional[str] = None,
        authenticated: bool = False,
        crypto_endpoint: str = "DEVICE",
        bridge_assisted: bool = False,
        expires_at: Optional[float] = None,
    ) -> GatewaySessionContext:
        """
        Creates and stores a context-bound session keyed authoritatively by session_id.
        Concurrent sessions for the same (device_id, flow_id) remain isolated.
        """
        now = time.time()
        session_id = str(uuid.uuid4())
        flow_policy = policy_envelope.policy.policies[flow_id]
        sensitivity = flow_policy.sensitivity.value

        context_aad = create_context_aad(
            device_id=device_id,
            flow_id=flow_id,
            sensitivity=sensitivity,
            policy_version=policy_envelope.policy.policy_version,
        )
        envelope = MessageEnvelope(session_key=session_key, context_aad=context_aad)

        # Wire S1 CryptoSession
        crypto_session = None
        try:
            from qeris.s2.crypto_adapter import establish_session
            crypto_session = establish_session(
                device_id=device_id,
                flow_id=flow_id,
                sensitivity=sensitivity,
                policy_version=policy_envelope.policy.policy_version,
                session_key=session_key,
                mode=negotiated_mode,
                handshake_id=handshake_id,
            )
        except Exception:
            crypto_session = None

        with self._lock:
            ctx = GatewaySessionContext(
                session_id=session_id,
                device_id=device_id,
                flow_id=flow_id,
                policy_version=policy_envelope.policy.policy_version,
                policy_digest=policy_envelope.policy_digest,
                policy_epoch=self._current_epoch,
                sensitivity=sensitivity,
                negotiated_profile=negotiated_profile,
                negotiated_mode=negotiated_mode,
                approved_profiles=list(flow_policy.approved_security_profiles),
                session_key=session_key,
                created_at=now,
                last_seen_at=now,
                state=SessionState.ACTIVE,
                message_envelope=envelope,
                handshake_id=handshake_id,
                authorization_id=authorization_id,
                authenticated=authenticated,
                crypto_endpoint=crypto_endpoint,
                bridge_assisted=bridge_assisted,
                expires_at=expires_at,
                crypto_session=crypto_session,
            )

            self._sessions_by_id[session_id] = ctx
            self._latest_session_by_flow[(device_id, flow_id)] = session_id
            return ctx

    def get_session(self, device_id: str, flow_id: str) -> Optional[GatewaySessionContext]:
        with self._lock:
            sid = self._latest_session_by_flow.get((device_id, flow_id))
            if sid is None:
                return None
            return self._sessions_by_id.get(sid)

    def get_session_by_id(self, session_id: str) -> Optional[GatewaySessionContext]:
        with self._lock:
            return self._sessions_by_id.get(session_id)

    def validate_and_rebind_session(
        self,
        session: GatewaySessionContext,
        active_policy_envelope: SignedPolicyEnvelopeModel,
    ) -> tuple[bool, str]:
        """
        Enforces DEC-4:
        Validates in-flight or active session against active policy.
        If the policy version/digest has changed:
        1. Checks if flow still exists.
        2. Checks if device is still in device_scope.
        3. Checks if session's negotiated_profile is still an approved profile for this flow.
        If all criteria hold: rebinds session (including active S1 decryptor/encryptor AAD)
        to the new policy version and digest.
        If any criterion fails: marks session STALE, returns False.
        """
        with self._lock:
            if session.state != SessionState.ACTIVE:
                return False, f"Session '{session.session_id}' is not ACTIVE (state={session.state.value})"

            if session.is_expired():
                session.state = SessionState.TERMINATED
                return False, f"Session '{session.session_id}' has expired"

            active_version = active_policy_envelope.policy.policy_version
            active_digest = active_policy_envelope.policy_digest

            # If versions and digests match, context is fully fresh
            if session.policy_version == active_version and session.policy_digest == active_digest:
                session.last_seen_at = time.time()
                return True, "SESSION_VALID_CURRENT_EPOCH"

            # Policy update has occurred! Evaluate new policy rules for this session
            new_policies = active_policy_envelope.policy.policies
            if session.flow_id not in new_policies:
                session.state = SessionState.STALE
                return False, f"Flow '{session.flow_id}' removed in active policy version {active_version}"

            new_flow_policy = new_policies[session.flow_id]

            # Scope check
            if "*" not in new_flow_policy.device_scope and session.device_id not in new_flow_policy.device_scope:
                session.state = SessionState.STALE
                return False, f"Device '{session.device_id}' removed from scope for flow '{session.flow_id}'"

            # Approved profile check (Strict security floor preservation)
            if session.negotiated_profile not in new_flow_policy.approved_security_profiles:
                session.state = SessionState.STALE
                return False, (
                    f"Session profile '{session.negotiated_profile}' is no longer approved under "
                    f"new policy version {active_version} (approved: {new_flow_policy.approved_security_profiles})"
                )

            # Rebind session safely to the new policy epoch
            session.policy_version = active_version
            session.policy_digest = active_digest
            session.policy_epoch = self._current_epoch
            session.sensitivity = new_flow_policy.sensitivity.value
            session.approved_profiles = list(new_flow_policy.approved_security_profiles)
            session.last_seen_at = time.time()

            # Update AAD for subsequent message protections (both S2 envelope and S1 CryptoSession)
            new_aad = create_context_aad(
                device_id=session.device_id,
                flow_id=session.flow_id,
                sensitivity=session.sensitivity,
                policy_version=active_version,
            )
            if session.message_envelope:
                session.message_envelope._context_aad = new_aad

            if session.crypto_session is not None:
                from qeris.s2.crypto_adapter import rebind_crypto_session
                rebind_crypto_session(
                    session.crypto_session,
                    sensitivity=session.sensitivity,
                    policy_version=active_version,
                )

            return True, f"SESSION_REBOUND_TO_POLICY_VERSION_{active_version}"

    def close_session(self, device_id: str, flow_id: str) -> None:
        with self._lock:
            sid = self._latest_session_by_flow.pop((device_id, flow_id), None)
            if sid:
                ctx = self._sessions_by_id.get(sid)
                if ctx:
                    ctx.state = SessionState.TERMINATED

    def close_session_by_id(self, session_id: str) -> bool:
        with self._lock:
            ctx = self._sessions_by_id.get(session_id)
            if not ctx:
                return False
            ctx.state = SessionState.TERMINATED
            return True

    def clear(self) -> None:
        """Clears all pending authorizations and session contexts for state reset."""
        with self._lock:
            for auth in self._pending_auths.values():
                auth.clear_secrets()
            self._pending_auths.clear()
            self._sessions_by_id.clear()
            self._latest_session_by_flow.clear()

    def list_active_sessions(self) -> list[dict[str, Any]]:
        with self._lock:
            return [
                ctx.to_summary_dict()
                for ctx in self._sessions_by_id.values()
                if ctx.state == SessionState.ACTIVE
            ]

    def list_all_sessions(self) -> list[dict[str, Any]]:
        with self._lock:
            return [ctx.to_summary_dict() for ctx in self._sessions_by_id.values()]
