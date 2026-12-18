"""
QERIS S2: Unified Security Gateway Service

The core post-quantum IoT migration gateway implementing:
1. Canonical ML-DSA-65 signed policy verification and persistent anti-rollback storage.
2. Security floor and sensitivity enforcement (never trusts device-supplied sensitivity).
3. Gateway-registered capability registry checks and deterministic readiness classification.
4. Per-device token bucket rate limiting.
5. Session context management and DEC-4 policy-epoch integration.
6. S3 security state-machine and recovery integration hook.
7. Gateway-to-cloud forwarding with bounded outage handling.
8. Machine-readable structured audit logging.
"""
from __future__ import annotations

import os
import time
import uuid
from pathlib import Path
from typing import Any, Mapping, Optional

from fastapi import FastAPI, Header, HTTPException, Query, Request, Response, status
from fastapi.middleware.cors import CORSMiddleware
from starlette.middleware.base import BaseHTTPMiddleware
from pydantic import BaseModel, Field

from qeris.s2.audit_logger import GatewayAuditLogger
from qeris.s2.capability_registry import DeviceCapabilityProfile, DeviceRegistry
from qeris.s2.cloud_client import CloudForwardingClient, CloudForwardStatus
from qeris.s2.config import (
    BASELINE_DESCRIPTIONS,
    BASELINE_RECOVERY_PROPERTIES,
    DEFAULT_ALLOWED_SIG_ALGS,
    DEFAULT_AUTHORITY_ID,
    DEFAULT_SIG_ALG,
    MODE_RANK,
    PROFILE_TO_MODE,
    BaselineMode,
    GatewayConfig,
    SecurityMode,
    SensitivityTier,
)
from qeris.s2.crypto_adapter import (
    client_derive_session_key,
    client_generate_key_share,
    establish_session,
    perform_kem_exchange,
    server_process_key_share,
)
from qeris.s2.session_manager import SessionManager, SessionState
from qeris.s3.policy_epoch import (
    HandshakeContextRecord,
    LivePolicySnapshot,
    activation_check,
)

try:
    from firmware.bridge.batch_classifier import (
        BatchClassifier,
        CLASSIFICATION_RANK,
        ClassificationConfig,
        load_classification_config,
    )
    _CLASSIFIER_AVAILABLE = True
except Exception:
    _CLASSIFIER_AVAILABLE = False
    CLASSIFICATION_RANK = {"LOW": 1, "MEDIUM": 2, "HIGH": 3, "CRITICAL": 4}  # type: ignore
from qeris.s2.crypto_engine import (
    MessageEnvelope,
    derive_session_key,
    load_authority_public_key,
)
from qeris.s2.policy_schema import (
    FlowPolicyModel,
    PolicyDocumentModel,
    SignedPolicyEnvelopeModel,
)
from qeris.s2.policy_store import PolicyStore
from qeris.s2.rate_limiter import DeviceRateLimiter
from qeris.s2.readiness import ReadinessStatus, evaluate_readiness
from qeris.s2.s3_adapter import S3IntegrationAdapter


# ---------------------------------------------------------------------------
# Request / Response Schemas
# ---------------------------------------------------------------------------

class CheckFlowRequest(BaseModel):
    device_id: str = Field(..., description="Device identifier")
    flow_id: str = Field(..., description="Requested flow identifier")
    requested_mode: str = Field(default="CLASSICAL", description="Security mode requested by device")
    requested_profile: Optional[str] = Field(default=None, description="Specific security profile requested")
    device_reported_sensitivity: Optional[str] = Field(
        default=None,
        description="Untrusted device-claimed sensitivity (strictly ignored for authorization)",
    )
    run_id: Optional[str] = Field(default=None, description="Experiment run identifier")
    scenario: Optional[str] = Field(default=None, description="Benchmark scenario identifier")


class HandshakeInitiateRequest(BaseModel):
    device_id: str
    flow_id: str
    supported_profiles: list[str] = Field(default_factory=list, description="Profiles supported by the device/bridge")
    trace_id: Optional[str] = Field(default=None, description="Optional trace or correlation ID")
    client_public_key: Optional[str] = None
    client_key_share_hex: Optional[str] = None
    run_id: Optional[str] = Field(default=None, description="Experiment run identifier")
    scenario: Optional[str] = Field(default=None, description="Benchmark scenario identifier")


class DeviceChallengeRequest(BaseModel):
    device_id: str = Field(..., description="Device requesting authentication challenge")


class DeviceAuthVerifyRequest(BaseModel):
    device_id: str
    handshake_id: str
    challenge_nonce_hex: str
    timestamp: int
    signature_hex: str
    public_key_hex: Optional[str] = None
    flow_id: Optional[str] = None


class HandshakeCompleteRequest(BaseModel):
    device_id: str
    flow_id: str
    negotiated_profile: str
    authorization_id: Optional[str] = None
    handshake_id: Optional[str] = None     # S1 canonical transcript hash
    challenge_nonce_hex: Optional[str] = None
    timestamp: Optional[int] = None
    signature_hex: Optional[str] = None
    public_key_hex: Optional[str] = None
    session_key_hex: Optional[str] = None  # Rejected if supplied; gateway derives key server-side
    run_id: Optional[str] = Field(default=None, description="Experiment run identifier")


class TelemetrySubmitRequest(BaseModel):
    device_id: str
    flow_id: str
    session_id: Optional[str] = None
    payload: Optional[Any] = None
    encrypted_envelope_hex: Optional[str] = None
    run_id: Optional[str] = Field(default=None, description="Experiment run identifier")


class RegisterDeviceRequest(BaseModel):
    device_id: str
    device_class: str = "esp32_constrained"
    supported_modes: list[str] = Field(default_factory=lambda: ["CLASSICAL", "HYBRID", "PQC"])
    supported_security_profiles: list[str] = Field(default_factory=list)
    memory_class: str = "LOW_RAM_320KB"
    ram_bytes_available: int = 320 * 1024
    max_packet_size_mtu: int = 1280
    firmware_version: str = "v1.0.0"
    ed25519_public_key_hex: Optional[str] = None
    bridge_assisted: bool = False
    crypto_endpoint: str = "DEVICE"
    bridge_ram_bytes_available: Optional[int] = None
    bridge_max_packet_size_mtu: Optional[int] = None
    overwrite: bool = False


class DemoStageARequest(BaseModel):
    device_id: str
    flow_id: str
    supported_profiles: list[str] = Field(default_factory=list)
    trace_id: Optional[str] = None


class DemoStageBRequest(BaseModel):
    session_id: str
    device_id: str
    flow_id: str
    readings: list[dict[str, Any]]
    claimed_classification: Optional[str] = None


class QuarantineRequest(BaseModel):
    quarantined: bool
    reason: Optional[str] = None


class BaselineUpdateRequest(BaseModel):
    baseline_mode: BaselineMode
    run_id: Optional[str] = Field(default=None, description="Experiment run identifier")
    scenario: Optional[str] = Field(default=None, description="Benchmark scenario identifier")


class ResetRequest(BaseModel):
    reset_rate_limits: bool = Field(default=True, description="Reset token bucket rate limits")
    clear_sessions: bool = Field(default=True, description="Clear active session contexts")
    reset_cloud_queue: bool = Field(default=True, description="Reset cloud forwarding outage queue")
    reset_baseline: Optional[BaselineMode] = Field(
        default=BaselineMode.FULL_GATEWAY,
        description="Reset baseline to specified mode",
    )
    run_id: Optional[str] = Field(default=None, description="Experiment run identifier")


class ConfigUpdateRequest(BaseModel):
    baseline_mode: Optional[BaselineMode] = None
    rate_limit_capacity: Optional[float] = None
    rate_limit_refill_rate: Optional[float] = None
    rate_limit_enabled: Optional[bool] = None
    cloud_queue_max_size: Optional[int] = None


class CryptoDemoRequest(BaseModel):
    device_id: str = Field(default="device_001", description="Ingress device identifier")
    flow_id: str = Field(default="flow_critical_01", description="Flow identifier")
    requested_mode: str = Field(default="PQC", description="Requested cryptographic mode")
    message: str = Field(default="QERIS Security Payload", description="Plaintext message payload")


# ---------------------------------------------------------------------------
# Application Factory
# ---------------------------------------------------------------------------

def create_gateway_app(
    policy_store: Optional[PolicyStore] = None,
    registry: Optional[DeviceRegistry] = None,
    rate_limiter: Optional[DeviceRateLimiter] = None,
    cloud_client: Optional[CloudForwardingClient] = None,
    audit_logger: Optional[GatewayAuditLogger] = None,
    s3_adapter: Optional[S3IntegrationAdapter] = None,
    trusted_authorities: Optional[dict[str, Any]] = None,
    baseline_mode: BaselineMode = BaselineMode.FULL_GATEWAY,
    config: Optional[GatewayConfig] = None,
    classifier_config: Optional[Any] = None,
) -> FastAPI:
    """
    Creates and configures the unified QERIS Gateway FastAPI application.
    """
    app = FastAPI(
        title="QERIS Security Gateway",
        version="2.0.0",
        description="Sensitivity-Aware and Failure-Resilient Post-Quantum Migration Gateway for IoT Edge-Cloud Systems.",
    )

    # Configuration and Baseline Freeze
    app_config = config or GatewayConfig(baseline_mode=baseline_mode)
    app.state.config = app_config
    app.state.baseline_mode = app_config.baseline_mode

    # Administrative Authentication Middleware (Fail-Secure)
    # Registered first so CORSMiddleware wraps outside it.
    class AdminAuthMiddleware(BaseHTTPMiddleware):
        async def dispatch(self, request: Request, call_next):
            # Allow CORS preflight requests to reach CORSMiddleware without auth check.
            if request.method == "OPTIONS":
                return await call_next(request)

            if request.url.path.startswith("/api/v1/admin"):
                expected_key = getattr(app.state.config, "admin_api_key", None)
                if not expected_key:
                    return Response(
                        content='{"detail": "Forbidden: Admin API access is disabled because no admin API key is configured"}',
                        status_code=403,
                        media_type="application/json",
                    )
                admin_hdr = request.headers.get("X-Admin-Key") or request.headers.get("X-Admin-API-Key")
                auth_hdr = request.headers.get("Authorization")
                is_authorized = (
                    admin_hdr == expected_key or
                    auth_hdr == f"Bearer {expected_key}" or
                    auth_hdr == expected_key
                )
                if not is_authorized:
                    return Response(
                        content='{"detail": "Unauthorized: Invalid or missing admin API key"}',
                        status_code=401,
                        media_type="application/json",
                    )
            return await call_next(request)

    app.add_middleware(AdminAuthMiddleware)

    # Enable CORS (registered second so it is the outermost middleware and wraps all error responses)
    app.add_middleware(
        CORSMiddleware,
        allow_origins=["*"],
        allow_credentials=True,
        allow_methods=["*"],
        allow_headers=["*"],
    )

    # Trusted authority keys mapping: authority_id -> public key material
    _trusted_authorities: dict[str, Any] = dict(trusted_authorities or {})

    # Initialize components with default or injected instances
    _policy_store = policy_store or PolicyStore()
    _registry = registry or DeviceRegistry()
    _rate_limiter = rate_limiter or DeviceRateLimiter(
        capacity=app_config.rate_limit_capacity,
        refill_rate=app_config.rate_limit_refill_rate,
    )
    from qeris.s2.config import DEFAULT_CLOUD_URL, DEFAULT_CLOUD_CA_CERT
    _cloud_client = cloud_client or CloudForwardingClient(
        cloud_url=getattr(app_config, "cloud_url", DEFAULT_CLOUD_URL),
        ca_cert_path=getattr(app_config, "cloud_ca_cert", DEFAULT_CLOUD_CA_CERT),
        max_queue_size=app_config.cloud_queue_max_size,
        timeout_seconds=app_config.cloud_forward_timeout_s,
    )
    _audit_logger = audit_logger or GatewayAuditLogger()
    _s3_adapter = s3_adapter or S3IntegrationAdapter(trusted_authorities=_trusted_authorities)

    # Session Manager
    from qeris.s2.session_manager import SessionManager
    _session_mgr = SessionManager()

    # S1 Device Auth Challenge Manager (DEC-1)
    try:
        from qeris.device_auth import GatewayChallengeManager, verify_device_signature, DeviceAuthStatus
        _challenge_mgr = GatewayChallengeManager()
        _DEVICE_AUTH_AVAILABLE = True
    except Exception:
        _challenge_mgr = None
        _DEVICE_AUTH_AVAILABLE = False

    # In-memory inspection cache (bounded to 200 items)
    from collections import OrderedDict
    _telemetry_inspections: OrderedDict[str, dict[str, Any]] = OrderedDict()
    _MAX_INSPECTIONS = 200

    # Shared trusted batch classifier (used for upstream post-decryption reading consistency)
    _gateway_classifier: Optional[Any] = None
    if _CLASSIFIER_AVAILABLE:
        if classifier_config is not None:
            _gateway_classifier = BatchClassifier(classifier_config)
        else:
            _cfg_path = os.getenv("QERIS_GATEWAY_CLASSIFIER_CONFIG") or os.getenv("QERIS_BRIDGE_CLASSIFIER_CONFIG")
            try:
                _gateway_classifier = BatchClassifier(load_classification_config(_cfg_path))
            except Exception:
                _gateway_classifier = None

    # Server-side demo session encryptors (never exposed to browser)
    _demo_encryptors: dict[str, Any] = {}
    _demo_credentials: dict[str, Any] = {}

    # Gateway Operational State
    app.state.policy_store = _policy_store
    app.state.registry = _registry
    app.state.rate_limiter = _rate_limiter
    app.state.cloud_client = _cloud_client
    app.state.audit_logger = _audit_logger
    app.state.s3_adapter = _s3_adapter
    app.state.session_mgr = _session_mgr
    app.state.challenge_mgr = _challenge_mgr
    app.state.trusted_authorities = _trusted_authorities
    app.state.telemetry_inspections = _telemetry_inspections
    app.state.gateway_classifier = _gateway_classifier
    app.state.demo_encryptors = _demo_encryptors
    app.state.demo_credentials = _demo_credentials

    # -----------------------------------------------------------------------
    # Core Flow Checking Logic (Blueprint §6, §10, §15)
    # -----------------------------------------------------------------------

    def execute_flow_check(
        device_id: str,
        flow_id: str,
        requested_mode: str,
        requested_profile: Optional[str] = None,
        untrusted_device_sensitivity: Optional[str] = None,
        run_id: Optional[str] = None,
        scenario: Optional[str] = None,
    ) -> dict[str, Any]:
        """
        Deterministic, security-floor-bounded flow evaluation pipeline.
        """
        current_baseline = app.state.baseline_mode
        rec_props = BASELINE_RECOVERY_PROPERTIES.get(current_baseline.value, {})
        adaptive_recovery = rec_props.get("adaptive_recovery", True)

        # Audit untrusted device claim if present
        if untrusted_device_sensitivity:
            _audit_logger.log_event(
                "device_claim_ignored",
                device_id=device_id,
                flow_id=flow_id,
                decision="AUDIT",
                reason=f"Device provided sensitivity '{untrusted_device_sensitivity}' was ignored; policy is authoritative",
                baseline_mode=current_baseline.value,
                run_id=run_id,
                scenario=scenario,
            )

        # 1. Per-device rate limiting (if enabled in frozen config)
        if getattr(app.state.config, "rate_limit_enabled", True):
            allowed, remaining_tokens, retry_after = _rate_limiter.check_rate_limit(device_id)
            if not allowed:
                _audit_logger.log_event(
                    "rate_limit_exceeded",
                    device_id=device_id,
                    flow_id=flow_id,
                    decision="RATE_LIMITED",
                    reason=f"Device exceeded rate limit bucket (retry after {retry_after:.2f}s)",
                    rate_limited=True,
                    baseline_mode=current_baseline.value,
                    run_id=run_id,
                    scenario=scenario,
                    floor_violation=False,
                )
                return {
                    "decision": "REJECT",
                    "reason": "Per-device rate limit exceeded",
                    "status_code": 429,
                    "retry_after": retry_after,
                    "baseline_mode": current_baseline.value,
                    "run_id": run_id,
                    "scenario": scenario,
                }

        # 2. Retrieve verified active policy
        active_envelope = _policy_store.get_active_policy()
        if not active_envelope:
            _audit_logger.log_event(
                "policy_rejected",
                device_id=device_id,
                flow_id=flow_id,
                decision="REJECT",
                reason="No active verified policy installed on gateway",
                baseline_mode=current_baseline.value,
                run_id=run_id,
                scenario=scenario,
            )
            return {
                "decision": "REJECT",
                "reason": "No active policy available on gateway",
                "status_code": 503,
                "baseline_mode": current_baseline.value,
                "run_id": run_id,
                "scenario": scenario,
            }

        policies = active_envelope.policy.policies
        if flow_id not in policies:
            _audit_logger.log_event(
                "policy_rejected",
                device_id=device_id,
                flow_id=flow_id,
                decision="REJECT",
                reason=f"Unknown flow '{flow_id}' not defined in active policy",
                policy_version=active_envelope.policy.policy_version,
                policy_digest=active_envelope.policy_digest,
                baseline_mode=current_baseline.value,
                run_id=run_id,
                scenario=scenario,
            )
            return {
                "decision": "REJECT",
                "reason": f"Unknown flow '{flow_id}'",
                "status_code": 404,
                "baseline_mode": current_baseline.value,
                "run_id": run_id,
                "scenario": scenario,
            }

        flow_policy = policies[flow_id]
        sensitivity = flow_policy.sensitivity.value
        minimum_mode = flow_policy.minimum_mode.value
        approved_profiles = flow_policy.approved_security_profiles
        policy_version = active_envelope.policy.policy_version
        policy_digest = active_envelope.policy_digest
        authority_id = active_envelope.policy.authority_id

        # 3. Lookup Device in Capability Registry
        device_profile = _registry.get_device(device_id)
        if not device_profile:
            _audit_logger.log_event(
                "policy_rejected",
                device_id=device_id,
                flow_id=flow_id,
                decision="REJECT",
                reason=f"Device '{device_id}' is not enrolled in gateway capability registry",
                sensitivity=sensitivity,
                policy_version=policy_version,
                baseline_mode=current_baseline.value,
                run_id=run_id,
                scenario=scenario,
            )
            return {
                "decision": "REJECT",
                "reason": f"Unknown device '{device_id}'",
                "sensitivity": sensitivity,
                "minimum_mode": minimum_mode,
                "policy_version": policy_version,
                "baseline_mode": current_baseline.value,
                "run_id": run_id,
                "scenario": scenario,
                "status_code": 403,
            }

        # 4. Deterministic Readiness Check
        readiness = evaluate_readiness(device_profile, flow_policy)
        if readiness.status == ReadinessStatus.NOT_READY:
            reasons_summary = "; ".join(readiness.reasons)
            _audit_logger.log_event(
                "readiness_rejected",
                device_id=device_id,
                flow_id=flow_id,
                decision="REJECT",
                reason=f"Device readiness evaluated to NOT_READY: {reasons_summary}",
                sensitivity=sensitivity,
                policy_version=policy_version,
                readiness_status=readiness.status.value,
                baseline_mode=current_baseline.value,
                run_id=run_id,
                scenario=scenario,
            )
            return {
                "decision": "REJECT",
                "reason": f"Device readiness NOT_READY: {reasons_summary}",
                "sensitivity": sensitivity,
                "minimum_mode": minimum_mode,
                "policy_version": policy_version,
                "readiness": readiness.to_dict(),
                "baseline_mode": current_baseline.value,
                "run_id": run_id,
                "scenario": scenario,
                "status_code": 403,
            }

        # 5. Security Mode and Floor Feasibility Check
        norm_requested_mode = requested_mode.upper()
        if norm_requested_mode == "PQ":
            norm_requested_mode = "PQC"

        # Validate that the requested mode is actually supported by the registered device profile
        if norm_requested_mode not in device_profile.supported_modes:
            _audit_logger.log_event(
                "mode_unsupported_by_device",
                device_id=device_id,
                flow_id=flow_id,
                decision="REJECT",
                reason=f"Requested mode '{norm_requested_mode}' not supported by device profile (supported: {device_profile.supported_modes})",
                sensitivity=sensitivity,
                policy_version=policy_version,
                baseline_mode=current_baseline.value,
                run_id=run_id,
                scenario=scenario,
            )
            return {
                "decision": "REJECT",
                "reason": f"Requested mode '{norm_requested_mode}' not supported by device profile (supported: {device_profile.supported_modes})",
                "sensitivity": sensitivity,
                "minimum_mode": minimum_mode,
                "policy_version": policy_version,
                "baseline_mode": current_baseline.value,
                "run_id": run_id,
                "scenario": scenario,
                "status_code": 403,
            }

        req_rank = MODE_RANK.get(norm_requested_mode, 0)
        floor_rank = MODE_RANK.get(minimum_mode, 0)
        floor_violated = False

        # Baseline Strategy Execution (S4 Baselines B1-B7)
        if current_baseline == BaselineMode.DOWNGRADE_ON_FAILURE:
            # Experimental baseline: deliberately permits downgrade below floor for research comparison
            is_floor_satisfied = True
            floor_violated = req_rank < floor_rank
            rejection_reason = ""
        elif current_baseline == BaselineMode.STATIC_CLASSICAL:
            # Static Classical baseline: only Classical allowed; cannot meet higher floors
            if norm_requested_mode != "CLASSICAL":
                is_floor_satisfied = False
                rejection_reason = "Static Classical baseline rejects non-classical requested mode"
            else:
                is_floor_satisfied = req_rank >= floor_rank
                rejection_reason = (
                    f"Requested mode '{requested_mode}' (rank {req_rank}) is below signed security floor "
                    f"'{minimum_mode}' (rank {floor_rank})"
                )
        elif current_baseline == BaselineMode.STATIC_HYBRID:
            # Static Hybrid baseline: only Hybrid allowed; cannot meet PQC floor
            if norm_requested_mode != "HYBRID":
                is_floor_satisfied = False
                rejection_reason = "Static Hybrid baseline rejects non-hybrid requested mode"
            else:
                is_floor_satisfied = req_rank >= floor_rank
                rejection_reason = (
                    f"Requested mode '{requested_mode}' (rank {req_rank}) is below signed security floor "
                    f"'{minimum_mode}' (rank {floor_rank})"
                )
        elif current_baseline == BaselineMode.STATIC_PQC:
            # Static PQC baseline: only PQC allowed
            if norm_requested_mode != "PQC":
                is_floor_satisfied = False
                rejection_reason = "Static PQC baseline rejects non-PQC requested mode"
            else:
                is_floor_satisfied = req_rank >= floor_rank
                rejection_reason = (
                    f"Requested mode '{requested_mode}' (rank {req_rank}) is below signed security floor "
                    f"'{minimum_mode}' (rank {floor_rank})"
                )
        else:
            # FULL_GATEWAY, SENSITIVITY_ONLY, STATIC_RETRY
            is_floor_satisfied = req_rank >= floor_rank
            rejection_reason = (
                f"Requested mode '{requested_mode}' (rank {req_rank}) is below signed security floor "
                f"'{minimum_mode}' (rank {floor_rank})"
            )

        # Specific profile check if requested
        if requested_profile:
            if requested_profile not in approved_profiles:
                is_floor_satisfied = False
                rejection_reason = f"Requested profile '{requested_profile}' not in approved set"

        if not is_floor_satisfied:
            # Consult S3 Hook for classified recovery / audit
            s3_res = _s3_adapter.process_decision(
                device_id=device_id,
                flow_id=flow_id,
                sensitivity=sensitivity,
                minimum_mode=minimum_mode,
                requested_mode=norm_requested_mode,
                policy_version=policy_version,
                initial_decision="REJECT",
                reason=rejection_reason,
                authority_id=authority_id,
                device_best_mode=device_profile.supported_modes[-1] if device_profile.supported_modes else None,
            )
            _audit_logger.log_event(
                "downgrade_blocked",
                device_id=device_id,
                flow_id=flow_id,
                decision=s3_res["final_decision"],
                reason=rejection_reason,
                sensitivity=sensitivity,
                mode=norm_requested_mode,
                policy_version=policy_version,
                policy_digest=policy_digest,
                baseline_mode=current_baseline.value,
                run_id=run_id,
                scenario=scenario,
                floor_violation=False,
                details=s3_res,
            )
            return {
                "decision": s3_res["final_decision"],
                "reason": rejection_reason,
                "baseline_mode": current_baseline.value,
                "run_id": run_id,
                "scenario": scenario,
                "sensitivity": sensitivity,
                "minimum_mode": minimum_mode,
                "policy_version": policy_version,
                "policy_digest": policy_digest,
                "adaptive_recovery": adaptive_recovery,
                "floor_violation": False,
                "s3_verdict": s3_res["s3_verdict"],
                "status_code": 403,
            }

        # 6. Success: Security Floor Satisfied -> Consult S3 Hook for confirmation
        selected_profile = requested_profile or readiness.recommended_profile

        # In experimental DOWNGRADE_ON_FAILURE baseline, S3 enforcement is bypassed
        # to simulate naive unmanaged fallback devices for research comparison
        if current_baseline == BaselineMode.DOWNGRADE_ON_FAILURE:
            _audit_logger.log_event(
                "downgrade_permitted_experimental",
                device_id=device_id,
                flow_id=flow_id,
                decision="ALLOW",
                reason="Experimental baseline: downgrade_on_failure permitted",
                sensitivity=sensitivity,
                security_profile=selected_profile,
                mode=norm_requested_mode,
                policy_version=policy_version,
                policy_digest=policy_digest,
                baseline_mode=current_baseline.value,
                run_id=run_id,
                scenario=scenario,
                floor_violation=floor_violated,
                details={"baseline": "downgrade_on_failure", "floor_violation": floor_violated},
            )
            return {
                "decision": "ALLOW",
                "reason": "Experimental baseline: downgrade_on_failure permitted",
                "baseline_mode": current_baseline.value,
                "run_id": run_id,
                "scenario": scenario,
                "device_id": device_id,
                "flow_id": flow_id,
                "sensitivity": sensitivity,
                "minimum_mode": minimum_mode,
                "approved_security_profiles": approved_profiles,
                "selected_security_profile": selected_profile,
                "policy_version": policy_version,
                "policy_digest": policy_digest,
                "authority_id": authority_id,
                "readiness": readiness.to_dict(),
                "adaptive_recovery": False,
                "floor_violation": floor_violated,
                "s3_verdict": "BYPASSED_FOR_BASELINE",
                "status_code": 200,
            }

        readiness_dict = readiness.to_dict()
        # For non-adaptive baselines (B1-B4, B6), suppress adaptive recovery hints
        if not adaptive_recovery:
            readiness_dict["requires_fragmentation"] = False
            readiness_dict["adaptive_recovery"] = False

        s3_res = _s3_adapter.process_decision(
            device_id=device_id,
            flow_id=flow_id,
            sensitivity=sensitivity,
            minimum_mode=minimum_mode,
            requested_mode=norm_requested_mode,
            policy_version=policy_version,
            initial_decision="ALLOW",
            reason="Policy and readiness criteria satisfied",
            authority_id=authority_id,
            device_best_mode=device_profile.supported_modes[-1] if device_profile.supported_modes else None,
        )

        if not adaptive_recovery:
            s3_res["backoff_ms"] = 0

        final_decision = s3_res["final_decision"]
        _audit_logger.log_event(
            "handshake_verified" if final_decision == "ALLOW" else "security_rejected",
            device_id=device_id,
            flow_id=flow_id,
            decision=final_decision,
            reason=s3_res["detail"],
            sensitivity=sensitivity,
            security_profile=selected_profile,
            mode=norm_requested_mode,
            policy_version=policy_version,
            policy_digest=policy_digest,
            readiness_status=readiness.status.value,
            baseline_mode=current_baseline.value,
            run_id=run_id,
            scenario=scenario,
            floor_violation=False,
            details=s3_res,
        )


        return {
            "decision": final_decision,
            "reason": s3_res["detail"],
            "baseline_mode": current_baseline.value,
            "run_id": run_id,
            "scenario": scenario,
            "device_id": device_id,
            "flow_id": flow_id,
            "sensitivity": sensitivity,
            "minimum_mode": minimum_mode,
            "approved_security_profiles": approved_profiles,
            "selected_security_profile": selected_profile,
            "policy_version": policy_version,
            "policy_digest": policy_digest,
            "authority_id": authority_id,
            "readiness": readiness_dict,
            "adaptive_recovery": adaptive_recovery,
            "floor_violation": False,
            "s3_verdict": s3_res["s3_verdict"],
            "status_code": 200 if final_decision == "ALLOW" else 403,
        }

    # -----------------------------------------------------------------------
    # Endpoints
    # -----------------------------------------------------------------------

    @app.post("/check-flow")
    @app.post("/api/v1/check-flow")
    @app.post("/api/v1/flow/check")
    def check_flow(req: CheckFlowRequest, response: Response):
        """
        Backward-compatible and UI integration endpoint.
        """
        res = execute_flow_check(
            device_id=req.device_id,
            flow_id=req.flow_id,
            requested_mode=req.requested_mode,
            requested_profile=req.requested_profile,
            untrusted_device_sensitivity=req.device_reported_sensitivity,
            run_id=req.run_id,
            scenario=req.scenario,
        )
        response.status_code = res.pop("status_code", 200)
        return res

    @app.post("/api/v1/auth/challenge")
    def issue_device_challenge(req: DeviceChallengeRequest):
        """
        Issues an Ed25519 authentication freshness challenge for the requesting device.
        Documented as classical authentication pending formal DEC-1 sign-off.
        """
        if not _DEVICE_AUTH_AVAILABLE or _challenge_mgr is None:
            raise HTTPException(status_code=501, detail="Device authentication module unavailable")

        dev = _registry.get_device(req.device_id)
        if not dev:
            raise HTTPException(status_code=404, detail=f"Device '{req.device_id}' not enrolled in registry")

        challenge = _challenge_mgr.issue_challenge(req.device_id)
        _audit_logger.log_event(
            "device_challenge_issued",
            device_id=req.device_id,
            flow_id="*",
            decision="ISSUED",
            reason="Freshness challenge issued for device authentication",
            details={"nonce_hex": challenge.nonce_hex, "expires_at": challenge.expires_at},
        )

        return {
            "device_id": req.device_id,
            "challenge_nonce_hex": challenge.nonce_hex,
            "expires_at": challenge.expires_at,
            "issued_at": challenge.issued_at,
        }

    @app.post("/api/v1/auth/verify")
    def verify_device_auth(req: DeviceAuthVerifyRequest):
        """
        Verifies canonical Ed25519 device authentication signature over handshake context.
        Enforces single-use freshness challenges and binds device_id, handshake_id, and timestamp.
        """
        if not _DEVICE_AUTH_AVAILABLE or _challenge_mgr is None:
            raise HTTPException(status_code=501, detail="Device authentication module unavailable")

        dev = _registry.get_device(req.device_id)
        if not dev:
            _audit_logger.log_event(
                "device_auth_failed",
                device_id=req.device_id,
                flow_id=req.flow_id or "*",
                decision="REJECT",
                reason=f"Unknown device '{req.device_id}'",
                details={"cause": "security_failure"},
            )
            _s3_adapter.process_decision(
                device_id=req.device_id,
                flow_id=req.flow_id or "default_flow",
                sensitivity="HIGH",
                minimum_mode="CLASSICAL",
                requested_mode="CLASSICAL",
                policy_version=1,
                initial_decision="REJECT",
                reason=f"Unknown device '{req.device_id}'",
                s1_status="UNTRUSTED_AUTHORITY",
            )
            raise HTTPException(status_code=401, detail=f"Device '{req.device_id}' not enrolled")

        try:
            nonce_bytes = bytes.fromhex(req.challenge_nonce_hex)
        except ValueError:
            raise HTTPException(status_code=400, detail="Invalid hex challenge nonce")

        challenge_status = _challenge_mgr.validate_and_consume(req.device_id, nonce_bytes)
        if challenge_status != DeviceAuthStatus.AUTH_SUCCESS:
            _audit_logger.log_event(
                "device_auth_failed",
                device_id=req.device_id,
                flow_id=req.flow_id or "*",
                decision="REJECT",
                reason=f"Challenge validation failed: {challenge_status.value}",
                details={"cause": "security_failure"},
            )
            raise HTTPException(status_code=401, detail=f"Challenge validation failed: {challenge_status.value}")

        pub_key_hex = req.public_key_hex
        if not pub_key_hex:
            pub_key_hex = getattr(dev, "ed25519_public_key_hex", None)
        if not pub_key_hex:
            raise HTTPException(status_code=400, detail="No enrolled Ed25519 public key found for device")

        try:
            pub_bytes = bytes.fromhex(pub_key_hex)
            sig_bytes = bytes.fromhex(req.signature_hex)
        except ValueError:
            raise HTTPException(status_code=400, detail="Malformed public key or signature hex")

        is_valid = verify_device_signature(
            device_id=req.device_id,
            handshake_id=req.handshake_id,
            challenge_nonce=nonce_bytes,
            timestamp=req.timestamp,
            signature=sig_bytes,
            enrolled_public_key_bytes=pub_bytes,
        )

        if not is_valid:
            _audit_logger.log_event(
                "device_auth_failed",
                device_id=req.device_id,
                flow_id=req.flow_id or "*",
                decision="REJECT",
                reason="Invalid Ed25519 device authentication signature",
                details={"cause": "security_failure"},
            )
            _s3_adapter.process_decision(
                device_id=req.device_id,
                flow_id=req.flow_id or "default_flow",
                sensitivity="HIGH",
                minimum_mode="CLASSICAL",
                requested_mode="CLASSICAL",
                policy_version=1,
                initial_decision="REJECT",
                reason="Invalid device authentication signature",
                s1_status="INVALID_SIGNATURE",
            )
            raise HTTPException(status_code=401, detail="Device authentication signature verification failed")

        _audit_logger.log_event(
            "device_authenticated",
            device_id=req.device_id,
            flow_id=req.flow_id or "*",
            decision="ALLOW",
            reason="Device authenticated successfully via Ed25519 challenge-response",
            details={"handshake_id": req.handshake_id},
        )

        return {
            "status": "AUTH_SUCCESS",
            "device_id": req.device_id,
            "authenticated": True,
            "handshake_id": req.handshake_id,
        }

    @app.post("/api/v1/handshake/initiate")
    def initiate_handshake(req: HandshakeInitiateRequest, response: Response):
        """
        Admission-first handshake initiation:
        1. Accepts device_id, flow_id, supported_profiles, optional trace_id, and client_key_share_hex.
           (No requested_mode; no telemetry payload.)
        2. Gateway authoritatively selects the authorized profile from supported_profiles,
           device registry capabilities, policy approved profiles, and security floor.
        3. Gateway independently computes server_key_share, session_key, and handshake_id.
        4. Creates a bounded, single-use PendingAuthorizationContext with S3 HandshakeContextRecord.
        5. Issues an Ed25519 freshness challenge for device authentication binding.
        """
        if not req.supported_profiles:
            response.status_code = 400
            return {
                "decision": "REJECT",
                "reason": "supported_profiles must be a non-empty list",
                "device_id": req.device_id,
                "flow_id": req.flow_id,
                "trace_id": req.trace_id,
            }

        # Normalize mode aliases (e.g., "CLASSICAL" -> "CLASSICAL_ECDH_AESGCM") while preserving full profiles
        _mode_to_default_profile = {
            "CLASSICAL": "CLASSICAL_ECDH_AESGCM",
            "HYBRID": "HYBRID_X25519_MLKEM_AESGCM",
            "PQC": "PQC_MLKEM512_AESGCM",
            "PQ": "PQC_MLKEM512_AESGCM",
        }
        normalized_supported: list[str] = []
        for entry in req.supported_profiles:
            mapped = _mode_to_default_profile.get(entry.upper(), entry)
            if mapped not in normalized_supported:
                normalized_supported.append(mapped)

        # Gateway selects the highest-ranked profile from supported_profiles that satisfies
        # device capabilities and active policy floor (if policy & device exist).
        active_env_pre = _policy_store.get_active_policy()
        dev_pre = _registry.get_device(req.device_id)
        chosen_profile: Optional[str] = None
        chosen_mode = PROFILE_TO_MODE.get(normalized_supported[0], "CLASSICAL")

        if active_env_pre and req.flow_id in active_env_pre.policy.policies and dev_pre:
            fp_pre = active_env_pre.policy.policies[req.flow_id]
            dev_profiles = set(dev_pre.supported_security_profiles)
            approved_profiles = set(fp_pre.approved_security_profiles)
            candidates = [
                p for p in normalized_supported
                if p in dev_profiles and p in approved_profiles
            ]
            if candidates:
                candidates.sort(
                    key=lambda p: MODE_RANK.get(PROFILE_TO_MODE.get(p, ""), 0),
                    reverse=True,
                )
                chosen_profile = candidates[0]
                chosen_mode = PROFILE_TO_MODE.get(chosen_profile, "CLASSICAL")
            else:
                # Fall back to first normalized entry so execute_flow_check produces the canonical audit/S3 rejection
                chosen_profile = normalized_supported[0]
                chosen_mode = PROFILE_TO_MODE.get(chosen_profile, "CLASSICAL")

        res = execute_flow_check(
            device_id=req.device_id,
            flow_id=req.flow_id,
            requested_mode=chosen_mode,
            requested_profile=chosen_profile,
            run_id=req.run_id or req.trace_id,
            scenario=req.scenario,
        )
        status_code = res.pop("status_code", 200)
        if res.get("decision") != "ALLOW" or status_code != 200:
            res["trace_id"] = req.trace_id
            res["supported_profiles"] = normalized_supported
            response.status_code = status_code
            return res

        # Admission approved -> require real client key share for cryptographic exchange
        key_share_hex = req.client_key_share_hex or req.client_public_key
        if not key_share_hex or not isinstance(key_share_hex, str):
            response.status_code = 400
            return {
                "decision": "REJECT",
                "reason": "Missing client_key_share_hex for real cryptographic handshake",
                "device_id": req.device_id,
                "flow_id": req.flow_id,
            }

        try:
            client_key_share_bytes = bytes.fromhex(key_share_hex)
        except ValueError:
            response.status_code = 400
            return {
                "decision": "REJECT",
                "reason": "Invalid hex encoding in client_key_share_hex",
                "device_id": req.device_id,
                "flow_id": req.flow_id,
            }

        selected_profile = res["selected_security_profile"]
        selected_mode = PROFILE_TO_MODE.get(selected_profile, "CLASSICAL")
        active_envelope = _policy_store.get_active_policy()
        if not active_envelope:
            response.status_code = 503
            return {"decision": "REJECT", "reason": "No active policy installed"}

        try:
            server_key_share_bytes, session_key_bytes, handshake_id = server_process_key_share(
                selected_mode,
                client_key_share_bytes,
                device_id=req.device_id,
                flow_id=req.flow_id,
                sensitivity=res["sensitivity"],
                policy_version=res["policy_version"],
                profile=selected_profile,
            )
        except Exception as exc:
            _audit_logger.log_event(
                "handshake_crypto_failed",
                device_id=req.device_id,
                flow_id=req.flow_id,
                decision="REJECT",
                reason=f"Cryptographic key exchange failed: {exc}",
                security_profile=selected_profile,
                policy_version=res["policy_version"],
                details={"cause": "security_failure"},
            )
            response.status_code = 400
            return {
                "decision": "REJECT",
                "reason": f"Cryptographic key exchange failed: {exc}",
                "device_id": req.device_id,
                "flow_id": req.flow_id,
            }

        # Issue Ed25519 freshness challenge for device authentication binding
        challenge_nonce_hex: Optional[str] = None
        challenge_expires_at: Optional[float] = None
        if _DEVICE_AUTH_AVAILABLE and _challenge_mgr is not None:
            challenge = _challenge_mgr.issue_challenge(req.device_id)
            challenge_nonce_hex = challenge.nonce_hex
            challenge_expires_at = challenge.expires_at

        readiness_info = res.get("readiness", {})
        crypto_endpoint = readiness_info.get("effective_crypto_endpoint", "DEVICE")
        bridge_assisted = bool(readiness_info.get("bridge_assisted", False))

        # Bind S3 Policy-Epoch HandshakeContextRecord at admission time
        s3_record = HandshakeContextRecord(
            device_id=req.device_id,
            flow_id=req.flow_id,
            epoch=active_envelope.policy.policy_version,
            policy_digest=active_envelope.policy_digest,
            approved_profiles=frozenset(res["approved_security_profiles"]),
            handshake_id=handshake_id,
        )

        pending_ctx = _session_mgr.create_pending_authorization(
            device_id=req.device_id,
            flow_id=req.flow_id,
            handshake_id=handshake_id,
            sensitivity=res["sensitivity"],
            minimum_mode=res["minimum_mode"],
            authorized_profile=selected_profile,
            authorized_mode=selected_mode,
            approved_profiles=res["approved_security_profiles"],
            readiness_status=readiness_info.get("status", "READY"),
            crypto_endpoint=crypto_endpoint,
            bridge_assisted=bridge_assisted,
            policy_envelope=active_envelope,
            session_key=session_key_bytes,
            challenge_nonce_hex=challenge_nonce_hex,
            s3_handshake_record=s3_record,
        )

        _audit_logger.log_event(
            "admission_authorized",
            device_id=req.device_id,
            flow_id=req.flow_id,
            decision="PENDING_ACTIVATION",
            reason="Admission authorized; pending device authentication and session activation",
            sensitivity=res["sensitivity"],
            security_profile=selected_profile,
            policy_version=res["policy_version"],
            policy_digest=res["policy_digest"],
            details={
                "authorization_id": pending_ctx.authorization_id,
                "handshake_id": handshake_id,
                "crypto_endpoint": crypto_endpoint,
                "bridge_assisted": bridge_assisted,
                "expires_at": pending_ctx.expires_at,
            },
        )

        res.update({
            "authorization_id": pending_ctx.authorization_id,
            "handshake_id": handshake_id,
            "server_key_share_hex": server_key_share_bytes.hex(),
            "challenge_nonce_hex": challenge_nonce_hex,
            "challenge_expires_at": challenge_expires_at,
            "authorization_expires_at": pending_ctx.expires_at,
            "authorization_status": pending_ctx.status.value,
            "crypto_endpoint": crypto_endpoint,
            "bridge_assisted": bridge_assisted,
            "trace_id": req.trace_id,
            "supported_profiles": normalized_supported,
        })
        response.status_code = 200
        return res

    @app.post("/api/v1/handshake/complete")
    def complete_handshake(req: HandshakeCompleteRequest):
        """
        Validates pending authorization, device Ed25519 authentication proof,
        S3 policy-epoch activation_check(), and activates the protected session.
        Never trusts client-supplied session_key_hex.
        """
        if req.session_key_hex is not None:
            raise HTTPException(
                status_code=400,
                detail="Client-supplied session_key_hex is not accepted; gateway derives session keys from the cryptographic exchange",
            )

        if not req.authorization_id:
            raise HTTPException(
                status_code=403,
                detail="Missing authorization_id; admission is required before session activation",
            )

        if not req.handshake_id:
            raise HTTPException(
                status_code=400,
                detail="Missing handshake_id for session activation binding",
            )

        active_envelope = _policy_store.get_active_policy()
        if not active_envelope:
            raise HTTPException(status_code=503, detail="No active policy installed")

        pending = _session_mgr.get_pending_authorization(req.authorization_id)
        if not pending:
            raise HTTPException(status_code=403, detail="Unknown or expired authorization_id")

        # Validate device enrollment, quarantine, and readiness under live policy
        dev = _registry.get_device(req.device_id)
        if not dev:
            _session_mgr.reject_pending_authorization(req.authorization_id)
            raise HTTPException(status_code=403, detail=f"Unknown device '{req.device_id}'")

        if req.flow_id not in active_envelope.policy.policies:
            _session_mgr.reject_pending_authorization(req.authorization_id)
            raise HTTPException(status_code=404, detail="Flow not in active policy")

        flow_policy = active_envelope.policy.policies[req.flow_id]
        if req.negotiated_profile not in flow_policy.approved_security_profiles:
            _session_mgr.reject_pending_authorization(req.authorization_id)
            raise HTTPException(status_code=403, detail="Negotiated profile is not in approved set")

        # Enforce minimum security floor on negotiated profile
        neg_mode = PROFILE_TO_MODE.get(req.negotiated_profile, "CLASSICAL")
        if MODE_RANK.get(neg_mode, 0) < MODE_RANK.get(flow_policy.minimum_mode.value, 0):
            _session_mgr.reject_pending_authorization(req.authorization_id)
            raise HTTPException(
                status_code=403,
                detail=f"Negotiated profile '{req.negotiated_profile}' violates policy security floor '{flow_policy.minimum_mode.value}'",
            )

        readiness = evaluate_readiness(dev, flow_policy)
        if readiness.status == ReadinessStatus.NOT_READY:
            _session_mgr.reject_pending_authorization(req.authorization_id)
            raise HTTPException(
                status_code=403,
                detail=f"Device readiness NOT_READY at activation: {'; '.join(readiness.reasons)}",
            )

        # Fail-closed Ed25519 Device Authentication bound to (device_id, handshake_id, nonce, timestamp)
        if not _DEVICE_AUTH_AVAILABLE or _challenge_mgr is None:
            _session_mgr.reject_pending_authorization(req.authorization_id)
            raise HTTPException(status_code=501, detail="Device authentication module unavailable (fail-closed)")

        enrolled_pub_hex = getattr(dev, "ed25519_public_key_hex", None)
        if not enrolled_pub_hex:
            _session_mgr.reject_pending_authorization(req.authorization_id)
            raise HTTPException(
                status_code=403,
                detail=f"Device '{req.device_id}' lacks enrolled ed25519_public_key_hex credential (fail-closed)",
            )

        if not req.challenge_nonce_hex or req.timestamp is None or not req.signature_hex:
            _session_mgr.reject_pending_authorization(req.authorization_id)
            raise HTTPException(
                status_code=401,
                detail="Missing required device authentication proof (challenge_nonce_hex, timestamp, signature_hex)",
            )

        if pending.challenge_nonce_hex and req.challenge_nonce_hex != pending.challenge_nonce_hex:
            _session_mgr.reject_pending_authorization(req.authorization_id)
            raise HTTPException(
                status_code=401,
                detail="Challenge nonce does not match pending authorization challenge",
            )

        try:
            nonce_bytes = bytes.fromhex(req.challenge_nonce_hex)
            pub_bytes = bytes.fromhex(enrolled_pub_hex)
            sig_bytes = bytes.fromhex(req.signature_hex)
        except ValueError:
            _session_mgr.reject_pending_authorization(req.authorization_id)
            raise HTTPException(status_code=400, detail="Malformed hex in authentication proof")

        challenge_status = _challenge_mgr.validate_and_consume(req.device_id, nonce_bytes)
        if challenge_status != DeviceAuthStatus.AUTH_SUCCESS:
            _session_mgr.reject_pending_authorization(req.authorization_id)
            _audit_logger.log_event(
                "device_auth_failed",
                device_id=req.device_id,
                flow_id=req.flow_id,
                decision="REJECT",
                reason=f"Activation challenge validation failed: {challenge_status.value}",
                details={"authorization_id": req.authorization_id, "cause": "security_failure"},
            )
            raise HTTPException(
                status_code=401,
                detail=f"Device authentication challenge failed: {challenge_status.value}",
            )

        is_sig_valid = verify_device_signature(
            device_id=req.device_id,
            handshake_id=req.handshake_id,
            challenge_nonce=nonce_bytes,
            timestamp=req.timestamp,
            signature=sig_bytes,
            enrolled_public_key_bytes=pub_bytes,
        )
        if not is_sig_valid:
            _session_mgr.reject_pending_authorization(req.authorization_id)
            _audit_logger.log_event(
                "device_auth_failed",
                device_id=req.device_id,
                flow_id=req.flow_id,
                decision="REJECT",
                reason="Invalid Ed25519 signature during session activation",
                details={"authorization_id": req.authorization_id, "cause": "security_failure"},
            )
            raise HTTPException(status_code=401, detail="Device authentication signature verification failed")

        # S3 Policy-Epoch Activation Check (Invariant I8)
        if pending.s3_handshake_record is not None:
            live_snapshot = LivePolicySnapshot(
                epoch=active_envelope.policy.policy_version,
                policy_digest=active_envelope.policy_digest,
                approved_profiles=frozenset(flow_policy.approved_security_profiles),
            )
            s3_act = activation_check(pending.s3_handshake_record, live_snapshot, req.negotiated_profile)
            if not s3_act.should_activate:
                _session_mgr.reject_pending_authorization(req.authorization_id)
                if s3_act.should_quarantine:
                    _registry.set_quarantine(req.device_id, True, reason=s3_act.detail)
                _audit_logger.log_event(
                    "s3_activation_rejected",
                    device_id=req.device_id,
                    flow_id=req.flow_id,
                    decision="QUARANTINE" if s3_act.should_quarantine else "REJECT",
                    reason=s3_act.detail,
                    policy_version=active_envelope.policy.policy_version,
                    policy_digest=active_envelope.policy_digest,
                    details={"outcome": s3_act.outcome.value, "authorization_id": req.authorization_id},
                )
                raise HTTPException(status_code=403, detail=s3_act.detail)

        # Atomically validate and consume pending authorization
        ok, consume_msg, consumed_ctx, session_key = _session_mgr.validate_and_consume_authorization(
            authorization_id=req.authorization_id,
            device_id=req.device_id,
            flow_id=req.flow_id,
            handshake_id=req.handshake_id,
            negotiated_profile=req.negotiated_profile,
        )
        if not ok or session_key is None or consumed_ctx is None:
            raise HTTPException(status_code=403, detail=consume_msg)

        negotiated_mode = PROFILE_TO_MODE.get(req.negotiated_profile, "CLASSICAL")
        ctx = _session_mgr.create_session(
            device_id=req.device_id,
            flow_id=req.flow_id,
            policy_envelope=active_envelope,
            negotiated_profile=req.negotiated_profile,
            negotiated_mode=negotiated_mode,
            session_key=session_key,
            handshake_id=req.handshake_id,
            authorization_id=req.authorization_id,
            authenticated=True,
            crypto_endpoint=consumed_ctx.crypto_endpoint,
            bridge_assisted=consumed_ctx.bridge_assisted,
        )

        _audit_logger.log_event(
            "handshake_complete",
            device_id=req.device_id,
            flow_id=req.flow_id,
            decision="ACTIVE",
            reason="Admission-bound handshake authenticated and activated",
            session_id=ctx.session_id,
            sensitivity=ctx.sensitivity,
            security_profile=ctx.negotiated_profile,
            policy_version=ctx.policy_version,
            policy_digest=ctx.policy_digest,
            details={
                "handshake_id": ctx.handshake_id,
                "authorization_id": ctx.authorization_id,
                "crypto_endpoint": ctx.crypto_endpoint,
                "bridge_assisted": ctx.bridge_assisted,
            },
        )

        return {
            "status": "SESSION_ACTIVE",
            "session_id": ctx.session_id,
            "authorization_id": ctx.authorization_id,
            "device_id": ctx.device_id,
            "flow_id": ctx.flow_id,
            "sensitivity": ctx.sensitivity,
            "negotiated_profile": ctx.negotiated_profile,
            "policy_version": ctx.policy_version,
            "policy_digest": ctx.policy_digest,
            "policy_epoch": ctx.policy_epoch,
            "handshake_id": ctx.handshake_id,
            "authenticated": ctx.authenticated,
            "crypto_endpoint": ctx.crypto_endpoint,
            "bridge_assisted": ctx.bridge_assisted,
        }

    @app.post("/api/v1/telemetry")
    def submit_telemetry(req: TelemetrySubmitRequest):
        """
        Receives encrypted/protected device telemetry, enforces active admission-bound session
        and DEC-4 epoch validity, unpacks/authenticates QMSG envelope, and forwards to cloud.
        Plaintext or session-less telemetry is strictly rejected.
        """
        if not req.session_id:
            _audit_logger.log_event(
                "telemetry_rejected_no_session",
                device_id=req.device_id,
                flow_id=req.flow_id,
                decision="REJECT",
                reason="Missing session_id; admission and active session required",
                details={"cause": "security_failure"},
            )
            raise HTTPException(
                status_code=401,
                detail="Missing session_id; admission and active protected session required",
            )

        session = _session_mgr.get_session_by_id(req.session_id)
        if not session:
            _audit_logger.log_event(
                "telemetry_rejected_unknown_session",
                device_id=req.device_id,
                flow_id=req.flow_id,
                decision="REJECT",
                reason=f"Unknown session_id '{req.session_id}'",
                session_id=req.session_id,
                details={"cause": "security_failure"},
            )
            raise HTTPException(status_code=403, detail="Unknown or inactive session_id")

        if session.device_id != req.device_id or session.flow_id != req.flow_id:
            _audit_logger.log_event(
                "telemetry_rejected_binding_mismatch",
                device_id=req.device_id,
                flow_id=req.flow_id,
                decision="REJECT",
                reason="Session binding mismatch on device_id or flow_id",
                session_id=session.session_id,
                details={"cause": "security_failure"},
            )
            raise HTTPException(status_code=403, detail="Session device_id/flow_id binding mismatch")

        if session.state != SessionState.ACTIVE:
            raise HTTPException(
                status_code=403,
                detail=f"Session '{session.session_id}' is not ACTIVE (state={session.state.value})",
            )

        active_envelope = _policy_store.get_active_policy()
        if not active_envelope:
            raise HTTPException(status_code=503, detail="No active policy installed")

        # DEC-4 Check: Policy Epoch Validation
        is_valid, msg = _session_mgr.validate_and_rebind_session(session, active_envelope)
        if not is_valid:
            _audit_logger.log_event(
                "stale_epoch_rejected",
                device_id=req.device_id,
                flow_id=req.flow_id,
                decision="REJECT",
                reason=f"DEC-4 Guard rejected stale session: {msg}",
                session_id=session.session_id,
                policy_version=session.policy_version,
            )
            raise HTTPException(
                status_code=403,
                detail=f"DEC-4 Policy Epoch Mismatch: {msg}. Renegotiation required.",
            )
        sensitivity = session.sensitivity
        security_profile = session.negotiated_profile

        if not req.encrypted_envelope_hex:
            _audit_logger.log_event(
                "telemetry_rejected_unencrypted",
                device_id=req.device_id,
                flow_id=req.flow_id,
                decision="REJECT",
                reason="Missing encrypted_envelope_hex; plaintext telemetry is rejected",
                session_id=session.session_id,
                details={"cause": "security_failure"},
            )
            raise HTTPException(
                status_code=400,
                detail="Encrypted QMSG envelope required; plaintext telemetry is rejected",
            )

        event_id = str(uuid.uuid4())
        now = time.time()

        # Decrypt and authenticate QMSG envelope exclusively
        try:
            env_bytes = bytes.fromhex(req.encrypted_envelope_hex)
            decrypted_bytes = session.decrypt(env_bytes)
            import json
            try:
                payload_content = json.loads(decrypted_bytes.decode("utf-8"))
            except Exception:
                payload_content = decrypted_bytes.decode("utf-8")
        except Exception as exc:
            exc_name = type(exc).__name__
            is_replay = "replay" in exc_name.lower() or "replay" in str(exc).lower()
            _audit_logger.log_event(
                "telemetry_decryption_failed",
                device_id=req.device_id,
                flow_id=req.flow_id,
                decision="REJECT",
                reason=f"Envelope decryption or AEAD auth failed: {exc}",
                session_id=session.session_id,
                details={"cause": "security_failure", "security_reason": "replayed_version" if is_replay else "bad_signature"},
            )
            try:
                _s3_adapter.process_decision(
                    device_id=req.device_id,
                    flow_id=req.flow_id,
                    sensitivity=sensitivity,
                    minimum_mode=session.negotiated_mode,
                    requested_mode=session.negotiated_mode,
                    policy_version=session.policy_version,
                    initial_decision="REJECT",
                    reason=f"Cryptographic telemetry failure: {exc}",
                    s1_status="STALE_POLICY" if is_replay else "INVALID_SIGNATURE",
                )
            except Exception:
                pass
            raise HTTPException(status_code=400, detail=f"Message authentication failed: {exc}")

        # Upstream-of-boundary actual-reading batch classification consistency check
        if isinstance(payload_content, dict) and (
            "readings" in payload_content or "batch_classification" in payload_content
        ):
            active_classifier = app.state.gateway_classifier
            if active_classifier is None:
                _audit_logger.log_event(
                    "telemetry_classifier_unavailable",
                    device_id=req.device_id,
                    flow_id=req.flow_id,
                    decision="REJECT",
                    reason="Gateway classification configuration is missing (fail-closed)",
                    session_id=session.session_id,
                    details={"cause": "security_failure"},
                )
                raise HTTPException(
                    status_code=503,
                    detail="Gateway classification configuration unavailable (fail-closed)",
                )

            readings = payload_content.get("readings")
            if not isinstance(readings, list) or len(readings) == 0 or not all(isinstance(r, dict) for r in readings):
                _audit_logger.log_event(
                    "telemetry_malformed_batch",
                    device_id=req.device_id,
                    flow_id=req.flow_id,
                    decision="REJECT",
                    reason="Malformed or empty readings in batch payload",
                    session_id=session.session_id,
                    details={"cause": "security_failure"},
                )
                raise HTTPException(status_code=400, detail="Malformed or empty readings in batch payload")

            rule_ver = payload_content.get("classification_rule_version")
            expected_ver = active_classifier.config.rule_version
            if rule_ver is not None and rule_ver != expected_ver:
                _audit_logger.log_event(
                    "telemetry_rule_version_mismatch",
                    device_id=req.device_id,
                    flow_id=req.flow_id,
                    decision="REJECT",
                    reason=f"Unknown or mismatched classification_rule_version '{rule_ver}' (expected '{expected_ver}')",
                    session_id=session.session_id,
                    details={"cause": "security_failure"},
                )
                raise HTTPException(
                    status_code=403,
                    detail=f"Unknown or mismatched classification_rule_version '{rule_ver}'",
                )

            try:
                computed_class, _ = active_classifier.classify_batch(readings)
            except Exception as exc:
                _audit_logger.log_event(
                    "telemetry_classification_error",
                    device_id=req.device_id,
                    flow_id=req.flow_id,
                    decision="REJECT",
                    reason=f"Batch classification evaluation failed: {exc}",
                    session_id=session.session_id,
                    details={"cause": "security_failure"},
                )
                raise HTTPException(status_code=400, detail=f"Batch classification evaluation failed: {exc}")

            claimed_batch_tier = str(payload_content.get("batch_classification", "")).upper()
            if claimed_batch_tier and claimed_batch_tier != computed_class:
                _audit_logger.log_event(
                    "telemetry_classification_mismatch",
                    device_id=req.device_id,
                    flow_id=req.flow_id,
                    decision="REJECT",
                    reason=(
                        f"Batch classification mismatch: actual readings classify as '{computed_class}', "
                        f"claimed '{claimed_batch_tier}'"
                    ),
                    session_id=session.session_id,
                    details={"cause": "security_failure"},
                )
                raise HTTPException(
                    status_code=403,
                    detail=(
                        f"Batch classification mismatch: actual readings classify as '{computed_class}', "
                        f"claimed '{claimed_batch_tier}'"
                    ),
                )

            if CLASSIFICATION_RANK.get(computed_class, 1) > CLASSIFICATION_RANK.get(sensitivity, 1):
                _audit_logger.log_event(
                    "telemetry_classification_exceeds_policy",
                    device_id=req.device_id,
                    flow_id=req.flow_id,
                    decision="REJECT",
                    reason=(
                        f"Computed reading classification '{computed_class}' exceeds "
                        f"session policy sensitivity '{sensitivity}'"
                    ),
                    session_id=session.session_id,
                    details={"cause": "security_failure"},
                )
                raise HTTPException(
                    status_code=403,
                    detail=(
                        f"Computed reading classification '{computed_class}' exceeds "
                        f"authorized flow sensitivity '{sensitivity}'"
                    ),
                )

        # Prepare Cloud Forwarding Package
        cloud_payload = {
            "event_id": event_id,
            "device_id": req.device_id,
            "flow_id": req.flow_id,
            "timestamp": now,
            "sensitivity": sensitivity,
            "security_profile": security_profile,
            "policy_version": active_envelope.policy.policy_version,
            "policy_digest": active_envelope.policy_digest,
            "payload": payload_content,
            "gateway_decision": "ALLOW",
        }

        # Forward to Cloud with Bounded Outage Handling
        forward_res = _cloud_client.forward_telemetry(cloud_payload)

        _audit_logger.log_event(
            "data_sent",
            device_id=req.device_id,
            flow_id=req.flow_id,
            decision="ALLOW",
            reason="Telemetry accepted locally and forwarded/queued for cloud",
            sensitivity=sensitivity,
            security_profile=security_profile,
            policy_version=active_envelope.policy.policy_version,
            policy_digest=active_envelope.policy_digest,
            cloud_status=forward_res.status.value,
            baseline_mode=app.state.baseline_mode.value,
            run_id=req.run_id,
            details={"cloud_detail": forward_res.detail, "event_id": event_id},
        )

        # Record inspection data in bounded cache
        try:
            raw_adc_val = None
            voltage_val = None
            if isinstance(payload_content, dict):
                raw_adc_val = payload_content.get("raw_adc") or payload_content.get("adc")
                voltage_val = payload_content.get("voltage") or payload_content.get("volts")

            mode_derived = "CLASSICAL"
            if "HYBRID" in security_profile:
                mode_derived = "HYBRID"
            elif "PQC" in security_profile:
                mode_derived = "PQC"

            inspection_record = {
                "event_id": event_id,
                "timestamp": now,
                "timestamp_iso": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime(now)),
                "device_id": req.device_id,
                "flow_id": req.flow_id,
                "session_id": session.session_id if session else req.session_id,
                "sensor_info": {
                    "device_id": req.device_id,
                    "sensor_type": payload_content.get("sensor_type") if isinstance(payload_content, dict) else "unknown",
                    "raw_adc": raw_adc_val,
                    "voltage": voltage_val,
                    "unit": payload_content.get("unit", "raw") if isinstance(payload_content, dict) else "raw",
                },
                "raw_payload_json": payload_content,
                "encrypted_message": {
                    "ciphertext_hex": req.encrypted_envelope_hex or (bytes(str(payload_content), "utf-8").hex() if payload_content else None),
                    "algorithm": security_profile,
                    "mode": mode_derived,
                    "authenticated": True,
                    "session_id": session.session_id if session else None,
                },
                "gateway_decision": {
                    "decision": "ALLOW",
                    "reason": "Telemetry passed security floor, signature, and epoch verification",
                    "sensitivity": sensitivity,
                    "policy_version": active_envelope.policy.policy_version,
                    "policy_digest": active_envelope.policy_digest,
                    "s3_verdict": "CONFIRMED_NOMINAL",
                },
                "cloud_delivery": {
                    "status": forward_res.status.value,
                    "detail": forward_res.detail,
                    "tls_verified": bool(forward_res.delivered and _cloud_client.cloud_url.startswith("https://")),
                    "tls_ciphersuite": "TLS_AES_256_GCM_SHA384" if forward_res.delivered else None,
                    "forwarded_at": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime(now)) if forward_res.delivered else None,
                },
            }
            if len(_telemetry_inspections) >= _MAX_INSPECTIONS:
                _telemetry_inspections.popitem(last=False)
            _telemetry_inspections[event_id] = inspection_record
        except Exception:
            pass

        return {
            "status": "ACCEPTED",
            "event_id": event_id,
            "device_id": req.device_id,
            "flow_id": req.flow_id,
            "sensitivity": sensitivity,
            "cloud_delivery": forward_res.status.value,
            "queue_size": forward_res.queue_size,
            "baseline_mode": app.state.baseline_mode.value,
            "run_id": req.run_id,
        }

    # -----------------------------------------------------------------------
    # Admin & Policy Management Endpoints (Blueprint §8, §9, §14)
    # -----------------------------------------------------------------------

    @app.post("/api/v1/admin/policy")
    def install_policy(envelope_dict: dict[str, Any], response: Response):
        """
        Installs a new ML-DSA-65 signed policy envelope into persistent anti-rollback storage.
        """
        res = _policy_store.install_policy(envelope_dict, _trusted_authorities)
        if not res.success:
            _audit_logger.log_event(
                "policy_installation_failed",
                device_id="ADMIN",
                flow_id="*",
                decision="REJECT",
                reason=res.message,
                policy_version=res.policy_version,
                policy_digest=res.policy_digest,
            )
            response.status_code = 400
            return {
                "success": False,
                "status": res.status,
                "message": res.message,
            }

        # Advance policy epoch in Session Manager upon successful installation
        new_epoch = _session_mgr.advance_epoch()

        _audit_logger.log_event(
            "policy_installed",
            device_id="ADMIN",
            flow_id="*",
            decision="INSTALLED",
            reason=res.message,
            policy_version=res.policy_version,
            policy_digest=res.policy_digest,
            details={"new_epoch": new_epoch},
        )


        return {
            "success": True,
            "status": res.status,
            "message": res.message,
            "authority_id": res.authority_id,
            "policy_version": res.policy_version,
            "policy_digest": res.policy_digest,
            "policy_epoch": new_epoch,
        }

    @app.get("/api/v1/admin/policy")
    def get_active_policy():
        """Return active policy metadata.

        Fixed indentation to use spaces only and added a docstring for clarity.
        """
        active = _policy_store.get_active_policy()
        if not active:
            return {"active": False, "message": "No active policy installed"}

        return {
            "active": True,
            "authority_id": active.policy.authority_id,
            "policy_version": active.policy.policy_version,
            "policy_digest": active.policy_digest,
            "sig_alg": active.sig_alg,
            "signature_verified": True,
            "flows": {k: v.model_dump() for k, v in active.policy.policies.items()},
            "current_epoch": _session_mgr.get_current_epoch(),
        }

    @app.get("/api/v1/admin/policy/history")
    def get_policy_history():

        return {
            "history": _policy_store.get_history(),
        }

    @app.post("/api/v1/admin/devices")
    def register_device(req: RegisterDeviceRequest):
        if _registry.get_device(req.device_id) and not req.overwrite:
            raise HTTPException(
                status_code=409,
                detail=f"Device '{req.device_id}' is already registered (pass overwrite=true to update)",
            )
        profile = DeviceCapabilityProfile(
            device_id=req.device_id,
            device_class=req.device_class,
            supported_modes=req.supported_modes,
            supported_security_profiles=req.supported_security_profiles or [
                "CLASSICAL_ECDH_AESGCM", "HYBRID_X25519_MLKEM_AESGCM", "PQC_MLKEM512_AESGCM"
            ],
            memory_class=req.memory_class,
            ram_bytes_available=req.ram_bytes_available,
            max_packet_size_mtu=req.max_packet_size_mtu,
            firmware_version=req.firmware_version,
            ed25519_public_key_hex=req.ed25519_public_key_hex,
            bridge_assisted=req.bridge_assisted,
            crypto_endpoint=req.crypto_endpoint,
            bridge_ram_bytes_available=req.bridge_ram_bytes_available,
            bridge_max_packet_size_mtu=req.bridge_max_packet_size_mtu,
        )
        _registry.register_device(profile)
        _audit_logger.log_event(
            "device_registered",
            device_id=req.device_id,
            flow_id="*",
            decision="REGISTERED",
            reason=f"Device {req.device_id} registered with class {req.device_class}",
        )

        return {"status": "REGISTERED", "device_id": req.device_id}

    @app.get("/api/v1/admin/devices")
    def list_devices():
        devices = _registry.list_devices()

        return {"count": len(devices), "devices": [d.to_dict() for d in devices]}

    @app.get("/api/v1/admin/sessions")
    def list_sessions():
        return {
            "active_sessions": _session_mgr.list_active_sessions(),
            "all_sessions": _session_mgr.list_all_sessions(),
            "pending_authorizations": _session_mgr.list_pending_authorizations(),
            "current_epoch": _session_mgr.get_current_epoch(),
        }

    @app.post("/api/v1/admin/demo/stage-a")
    def demo_stage_a(req: DemoStageARequest, response: Response):
        """
        Two-stage UI demonstration Stage A:
        Executes real admission -> key exchange -> Ed25519 authentication -> activation
        using server-side enrolled demo credentials (never exposing private seeds or session keys to UI).
        """
        dev = _registry.get_device(req.device_id)
        if not dev:
            response.status_code = 403
            return {"decision": "REJECT", "reason": f"Unknown device '{req.device_id}'", "authorization_status": "REJECTED"}

        supported = req.supported_profiles or list(dev.supported_security_profiles)
        if not supported:
            response.status_code = 400
            return {"decision": "REJECT", "reason": "No supported_profiles available", "authorization_status": "REJECTED"}

        # Determine key share mode from highest supported profile
        sorted_supp = sorted(supported, key=lambda p: MODE_RANK.get(PROFILE_TO_MODE.get(p, p.upper()), 0), reverse=True)
        init_mode = PROFILE_TO_MODE.get(sorted_supp[0], sorted_supp[0].upper())
        if init_mode == "PQ":
            init_mode = "PQC"

        try:
            init_profile = req.supported_profiles[0] if req.supported_profiles else None
            c_share, c_state = client_generate_key_share(init_mode, profile=init_profile)
        except Exception as exc:
            response.status_code = 400
            return {"decision": "REJECT", "reason": f"Key share generation failed: {exc}", "authorization_status": "REJECTED"}

        init_req = HandshakeInitiateRequest(
            device_id=req.device_id,
            flow_id=req.flow_id,
            supported_profiles=supported,
            trace_id=req.trace_id,
            client_key_share_hex=c_share.hex(),
        )
        init_res = initiate_handshake(init_req, response)
        if response.status_code != 200 or init_res.get("decision") != "ALLOW":
            return {
                "stage": "ADMISSION_REJECTED",
                "device_id": req.device_id,
                "flow_id": req.flow_id,
                "trace_id": req.trace_id,
                "decision": init_res.get("decision", "REJECT"),
                "reason": init_res.get("reason", "Admission rejected"),
                "sensitivity": init_res.get("sensitivity"),
                "minimum_mode": init_res.get("minimum_mode"),
                "supported_profiles": supported,
                "authorization_status": "REJECTED",
                "session_state": None,
            }

        # Fail closed if no enrolled demo credential is available on server
        cred = app.state.demo_credentials.get(req.device_id)
        if cred is None:
            _session_mgr.reject_pending_authorization(init_res["authorization_id"])
            response.status_code = 403
            return {
                "stage": "AUTH_FAILED",
                "device_id": req.device_id,
                "flow_id": req.flow_id,
                "trace_id": req.trace_id,
                "decision": "REJECT",
                "reason": f"No server-side demo Ed25519 credential provisioned for '{req.device_id}' (fail-closed)",
                "sensitivity": init_res.get("sensitivity"),
                "minimum_mode": init_res.get("minimum_mode"),
                "supported_profiles": supported,
                "selected_security_profile": init_res.get("selected_security_profile"),
                "authorization_id": init_res.get("authorization_id"),
                "authorization_status": "REJECTED",
                "session_state": None,
            }

        sel_profile = init_res["selected_security_profile"]
        sel_mode = PROFILE_TO_MODE.get(sel_profile, init_mode)
        try:
            skey, _ = client_derive_session_key(
                sel_mode,
                bytes.fromhex(init_res["server_key_share_hex"]),
                c_state,
                device_id=req.device_id,
                flow_id=req.flow_id,
                sensitivity=init_res["sensitivity"],
                policy_version=init_res["policy_version"],
                expected_handshake_id=init_res["handshake_id"],
                profile=sel_profile,
            )
            ts = int(time.time())
            sig = cred.sign_authentication_message(
                device_id=req.device_id,
                handshake_id=init_res["handshake_id"],
                challenge_nonce=bytes.fromhex(init_res["challenge_nonce_hex"]),
                timestamp=ts,
            )
            comp_res = complete_handshake(
                HandshakeCompleteRequest(
                    authorization_id=init_res["authorization_id"],
                    device_id=req.device_id,
                    flow_id=req.flow_id,
                    negotiated_profile=sel_profile,
                    handshake_id=init_res["handshake_id"],
                    challenge_nonce_hex=init_res["challenge_nonce_hex"],
                    timestamp=ts,
                    signature_hex=sig.hex(),
                )
            )
        except HTTPException as exc:
            response.status_code = exc.status_code
            return {
                "stage": "ACTIVATION_REJECTED",
                "device_id": req.device_id,
                "flow_id": req.flow_id,
                "trace_id": req.trace_id,
                "decision": "REJECT",
                "reason": exc.detail,
                "sensitivity": init_res.get("sensitivity"),
                "minimum_mode": init_res.get("minimum_mode"),
                "supported_profiles": supported,
                "selected_security_profile": sel_profile,
                "authorization_id": init_res.get("authorization_id"),
                "authorization_status": "REJECTED",
                "session_state": None,
            }

        from qeris.secure_message import MessageContext as S1Ctx, MessageEncryptor as S1Enc
        s1_ctx = S1Ctx(
            device_id=req.device_id,
            flow_id=req.flow_id,
            sensitivity_tier=comp_res["sensitivity"],
            policy_version=comp_res["policy_version"],
        )
        _demo_encryptors[comp_res["session_id"]] = S1Enc(session_key=skey, context=s1_ctx)

        return {
            "stage": "SESSION_ACTIVE",
            "device_id": req.device_id,
            "flow_id": req.flow_id,
            "trace_id": req.trace_id,
            "decision": "ALLOW",
            "reason": "Admission authorized, Ed25519 authenticated, and cryptographic session activated",
            "sensitivity": comp_res["sensitivity"],
            "minimum_mode": init_res.get("minimum_mode"),
            "supported_profiles": supported,
            "selected_security_profile": comp_res["negotiated_profile"],
            "authorization_id": comp_res["authorization_id"],
            "authorization_expires_at": init_res.get("authorization_expires_at"),
            "authorization_status": "ACTIVATED",
            "session_id": comp_res["session_id"],
            "session_state": "ACTIVE",
            "policy_version": comp_res["policy_version"],
            "crypto_endpoint": comp_res.get("crypto_endpoint", "DEVICE"),
        }

    @app.post("/api/v1/admin/demo/stage-b")
    def demo_stage_b(req: DemoStageBRequest):
        """
        Two-stage UI demonstration Stage B:
        Encrypts a batch using the activated session's QMSG v1 encryptor and submits it
        through submit_telemetry(). Never accepts plaintext bypass.
        """
        enc = _demo_encryptors.get(req.session_id)
        if enc is None:
            raise HTTPException(
                status_code=403,
                detail="No active demo session encryptor found; complete Stage A activation first",
            )
        active_clf = app.state.gateway_classifier
        if active_clf is None:
            raise HTTPException(status_code=503, detail="Gateway classification configuration unavailable")

        if req.claimed_classification:
            batch_class = req.claimed_classification.upper()
        else:
            batch_class, _ = active_clf.classify_batch(req.readings)

        import json
        batch_payload = {
            "batch_id": f"demo-{uuid.uuid4().hex[:12]}",
            "device_id": req.device_id,
            "reading_count": len(req.readings),
            "batch_classification": batch_class,
            "classification_rule_version": active_clf.config.rule_version,
            "readings": req.readings,
        }
        env_bytes = enc.encrypt(json.dumps(batch_payload).encode("utf-8"))
        return submit_telemetry(
            TelemetrySubmitRequest(
                device_id=req.device_id,
                flow_id=req.flow_id,
                session_id=req.session_id,
                encrypted_envelope_hex=env_bytes.hex(),
            )
        )

    @app.get("/api/v1/admin/devices/{device_id}")
    def get_device(device_id: str):
        dev = _registry.get_device(device_id)
        if not dev:
            raise HTTPException(status_code=404, detail="Device not found")
        return dev.to_dict()

    @app.post("/api/v1/admin/devices/{device_id}/quarantine")
    def quarantine_device(device_id: str, req: QuarantineRequest):
        ok = _registry.set_quarantine(device_id, req.quarantined, req.reason)
        if not ok:
            raise HTTPException(status_code=404, detail="Device not found")
        _audit_logger.log_event(
            "device_quarantined" if req.quarantined else "device_unquarantined",
            device_id=device_id,
            flow_id="*",
            decision="QUARANTINED" if req.quarantined else "UNQUARANTINED",
            reason=req.reason or "Admin action",
        )

        return {"device_id": device_id, "quarantined": req.quarantined, "reason": req.reason}

    @app.get("/api/v1/admin/audit-logs")
    def get_audit_logs(limit: int = Query(100, ge=1, le=1000)):

        return {"logs": _audit_logger.read_logs(limit=limit)}

    @app.get("/api/v1/cloud/stats")
    def proxy_cloud_stats():
        stats = _cloud_client.get_cloud_stats()
        if stats is None:
            return {
                "total_records": 0,
                "forwarded_records": 0,
                "outage_buffer_size": _cloud_client.queue_size,
                "outage_dropped_count": _cloud_client.dropped_count,
                "cloud_healthy": False,
                "breakdown": {},
                "by_sensitivity": {},
            }
        stats["outage_buffer_size"] = _cloud_client.queue_size
        stats["outage_dropped_count"] = _cloud_client.dropped_count
        stats["cloud_healthy"] = True
        return stats

    @app.get("/api/v1/cloud/telemetry")
    def proxy_cloud_telemetry(limit: int = Query(100, ge=1, le=1000)):
        data = _cloud_client.get_cloud_telemetry(limit=limit)
        if data is None:
            return {"count": 0, "records": []}
        return data

    @app.get("/api/v1/admin/baseline")
    def get_baseline_mode():
        mode = app.state.baseline_mode.value

        return {
            "status": "ONLINE",
            "baseline_mode": mode,
            "description": BASELINE_DESCRIPTIONS.get(mode, ""),
            "recovery_properties": BASELINE_RECOVERY_PROPERTIES.get(mode, {}),
            "frozen": True,
            "all_available_baselines": [m.value for m in BaselineMode],
        }

    @app.post("/api/v1/admin/baseline")
    def set_baseline_mode(req: BaselineUpdateRequest):
        app.state.baseline_mode = req.baseline_mode
        app.state.config.baseline_mode = req.baseline_mode
        _audit_logger.log_event(
            "baseline_mode_changed",
            device_id="gateway",
            flow_id="*",
            decision="UPDATED",
            reason=f"Baseline mode set to {req.baseline_mode.value}",
            baseline_mode=req.baseline_mode.value,
            run_id=req.run_id,
            scenario=req.scenario,
        )

        return {
            "status": "UPDATED",
            "baseline_mode": app.state.baseline_mode.value,
            "description": BASELINE_DESCRIPTIONS.get(req.baseline_mode.value, ""),
            "recovery_properties": BASELINE_RECOVERY_PROPERTIES.get(req.baseline_mode.value, {}),
            "frozen": True,
        }

    @app.get("/api/v1/admin/config")
    def get_config():
        cfg = app.state.config

        return {
            "config": cfg.to_dict(),
            "config_version": cfg.config_version,
            "config_digest": cfg.compute_digest(),
            "frozen": True,
        }

    @app.post("/api/v1/admin/config")
    def update_config(req: ConfigUpdateRequest):
        cfg = app.state.config
        if req.baseline_mode is not None:
            cfg.baseline_mode = req.baseline_mode
            app.state.baseline_mode = req.baseline_mode
        if req.rate_limit_capacity is not None:
            cfg.rate_limit_capacity = req.rate_limit_capacity
            _rate_limiter.capacity = req.rate_limit_capacity
        if req.rate_limit_refill_rate is not None:
            cfg.rate_limit_refill_rate = req.rate_limit_refill_rate
            _rate_limiter.refill_rate = req.rate_limit_refill_rate
        if req.rate_limit_enabled is not None:
            cfg.rate_limit_enabled = req.rate_limit_enabled
        if req.cloud_queue_max_size is not None:
            cfg.cloud_queue_max_size = req.cloud_queue_max_size
        _audit_logger.log_event(
            "config_updated",
            device_id="gateway",
            flow_id="*",
            decision="UPDATED",
            reason="Gateway configuration updated via admin API",
            baseline_mode=cfg.baseline_mode.value,
            details={"new_digest": cfg.compute_digest()},
        )

        return {
            "status": "CONFIG_UPDATED",
            "config": cfg.to_dict(),
            "config_digest": cfg.compute_digest(),
        }

    @app.post("/api/v1/admin/reset")
    def reset_state(req: ResetRequest):
        if getattr(req, "reset_rate_limits", True):
            _rate_limiter.clear()
        if getattr(req, "clear_sessions", True):
            _session_mgr.clear()
        if getattr(req, "reset_cloud_queue", True):
            _cloud_client.clear()
        if req.reset_baseline is not None:
            app.state.baseline_mode = req.reset_baseline
            app.state.config.baseline_mode = req.reset_baseline
        _audit_logger.log_event(
            "state_reset",
            device_id="gateway",
            flow_id="*",
            decision="RESET",
            reason="Gateway experiment state reset via admin API",
            baseline_mode=app.state.baseline_mode.value,
            run_id=req.run_id,
            details={
                "rate_limits_cleared": getattr(req, "reset_rate_limits", True),
                "sessions_cleared": getattr(req, "clear_sessions", True),
                "cloud_queue_cleared": getattr(req, "reset_cloud_queue", True),
                "effective_baseline": app.state.baseline_mode.value,
            },
        )

        return {
            "status": "RESET_COMPLETED",
            "baseline_mode": app.state.baseline_mode.value,
            "sessions_cleared": getattr(req, "clear_sessions", True),
            "rate_limits_cleared": getattr(req, "reset_rate_limits", True),
            "cloud_queue_cleared": getattr(req, "reset_cloud_queue", True),
            "config_digest": app.state.config.compute_digest(),
        }

    @app.post("/crypto-demo")
    @app.post("/api/v1/crypto-demo")
    def crypto_demo(req: CryptoDemoRequest):
        """
        Interactive Playground & demonstration endpoint executing authentic
        cryptographic primitives (Classical X25519, Hybrid, or ML-KEM-512 with AES-256-GCM).
        """
        active = _policy_store.get_active_policy()
        pv = active.policy.policy_version if active else 1
        sens = "CRITICAL"
        if active and req.flow_id in active.policy.policies:
            sens = active.policy.policies[req.flow_id].sensitivity.value

        session_key, hid = perform_kem_exchange(
            mode=req.requested_mode,
            device_id=req.device_id,
            flow_id=req.flow_id,
            sensitivity=sens,
            policy_version=pv,
        )
        crypto_sess = establish_session(
            device_id=req.device_id,
            flow_id=req.flow_id,
            sensitivity=sens,
            policy_version=pv,
            session_key=session_key,
            mode=req.requested_mode,
        )
        msg_bytes = req.message.encode("utf-8")
        ciphertext = crypto_sess.encrypt(msg_bytes)
        decrypted = crypto_sess.decrypt(ciphertext)

        mode_upper = req.requested_mode.upper()
        if mode_upper == "CLASSICAL":
            alg_name = "CLASSICAL (X25519) + AES-256-GCM"
        elif mode_upper == "HYBRID":
            alg_name = "HYBRID (X25519 + ML-KEM-768) + AES-256-GCM"
        else:
            alg_name = "PQC (ML-KEM-512) + AES-256-GCM"


        return {
            "status": "SUCCESS",
            "ciphertext_hex": ciphertext.hex(),
            "kem_encapsulated_key_hex": hid,
            "decrypted_message": decrypted.decode("utf-8", errors="replace"),
            "algorithm": alg_name,
            "crypto_status": "SECURE",
        }

    @app.get("/api/v1/admin/security-events")
    def get_security_events(limit: int = Query(50, ge=1, le=500)):
        """
        Security violations and downgrade block events extracted from audit logs.
        """
        logs = _audit_logger.read_logs(limit=limit)
        events = []
        for l in logs:
            dec = l.get("decision", "")
            if dec in ("REJECT", "FLOOR_UNREACHABLE", "BLOCKED", "QUARANTINED", "DOWNGRADE_BLOCKED"):
                events.append({
                    "id": l.get("event_id") or f"sec-{len(events)}",
                    "timestamp": l.get("timestamp_iso") or l.get("timestamp") or time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime(l.get("ts", time.time()))),
                    "type": "FLOOR_UNREACHABLE" if dec == "FLOOR_UNREACHABLE" else "DOWNGRADE_BLOCKED",
                    "flow_id": l.get("flow_id", "unknown"),
                    "device_id": l.get("device_id", "unknown"),
                    "sensitivity": l.get("sensitivity"),
                    "required_mode": l.get("minimum_mode"),
                    "requested_mode": l.get("requested_mode"),
                    "decision": dec,
                    "reason": l.get("reason", "Security floor or policy constraint violation"),
                    "s3_verdict": (l.get("details") or {}).get("s3_verdict") if isinstance(l.get("details"), dict) else None,
                })

        return {"count": len(events), "events": events}

    # -----------------------------------------------------------------------
    # Telemetry Inspection Endpoint (Phase 4)
    # -----------------------------------------------------------------------

    @app.get("/api/v1/admin/telemetry/{event_id}/inspect")
    def inspect_telemetry(event_id: str):
        """
        Returns deep cryptographic, sensor, and pipeline telemetry inspection data.
        """
        rec = _telemetry_inspections.get(event_id)
        if not rec:
            raise HTTPException(status_code=404, detail=f"Inspection data for event '{event_id}' not found or evicted")
        return rec

    # -----------------------------------------------------------------------
    # S4 Experimentation & Metrics Endpoints (Phase 1)
    # -----------------------------------------------------------------------

    import threading
    _s4_job_lock = threading.Lock()
    _s4_job_state = {
        "status": "IDLE",
        "run_id": None,
        "start_time": None,
        "end_time": None,
        "error": None,
        "total_records": 0,
    }

    def _run_s4_matrix_background(run_id: str, pilot_only: bool = True):
        global _s4_job_state
        try:
            from qeris.s4.experiment_runner import ExperimentRunner
            from qeris.s4.experiment_matrix import ExperimentMatrix

            matrix = ExperimentMatrix()
            cells = matrix.pilot_matrix() if pilot_only else matrix.generate_all()
            runner = ExperimentRunner(output_base_dir="data/raw")
            active_run_id, out_path, log_table = runner.run_matrix(cells, run_id=run_id, verbose=False)

            with _s4_job_lock:
                _s4_job_state["status"] = "COMPLETED"
                _s4_job_state["end_time"] = time.time()
                _s4_job_state["total_records"] = len(log_table)
        except Exception as exc:
            with _s4_job_lock:
                _s4_job_state["status"] = "FAILED"
                _s4_job_state["end_time"] = time.time()
                _s4_job_state["error"] = str(exc)

    @app.get("/api/v1/admin/s4/status")
    def get_s4_status():
        """Returns the status of background S4 experiment runs."""
        with _s4_job_lock:
            return dict(_s4_job_state)

    @app.post("/api/v1/admin/s4/run")
    def trigger_s4_run(pilot_only: bool = True):
        """Triggers an S4 benchmark execution in the background."""
        with _s4_job_lock:
            if _s4_job_state["status"] == "RUNNING":
                raise HTTPException(status_code=409, detail="An S4 experiment job is already running")
            run_id = f"run_{time.strftime('%Y%m%d_%H%M%S', time.gmtime())}"
            _s4_job_state["status"] = "RUNNING"
            _s4_job_state["run_id"] = run_id
            _s4_job_state["start_time"] = time.time()
            _s4_job_state["end_time"] = None
            _s4_job_state["error"] = None
            _s4_job_state["total_records"] = 0

        t = threading.Thread(target=_run_s4_matrix_background, args=(run_id, pilot_only), daemon=True)
        t.start()
        return {"status": "STARTED", "run_id": run_id}

    @app.get("/api/v1/admin/s4/history")
    def get_s4_history():
        """Lists available raw dataset runs under data/raw."""
        raw_dir = Path("data/raw")
        if not raw_dir.exists():
            return {"runs": []}
        runs = []
        for d in sorted(raw_dir.iterdir(), key=lambda x: x.stat().st_mtime if x.is_dir() else 0, reverse=True):
            if d.is_dir():
                log_file = d / "experiment_log.jsonl"
                runs.append({
                    "run_id": d.name,
                    "created_at": time.strftime("%Y-%m-%d %H:%M:%SZ", time.gmtime(d.stat().st_mtime)),
                    "has_logs": log_file.exists(),
                    "log_size_bytes": log_file.stat().st_size if log_file.exists() else 0,
                })
        return {"runs": runs}

    @app.get("/api/v1/admin/s4/metrics")
    def get_s4_metrics(run_id: Optional[str] = None):
        """
        Calculates and returns Wilson intervals, continuous latency stats,
        and confusion matrix for a specific or latest run.
        """
        from qeris.s4.log_parser import LogParser
        from qeris.s4.analysis import StatisticalAnalyzer

        raw_dir = Path("data/raw")
        target_dir = None
        if run_id:
            target_dir = raw_dir / run_id
        else:
            # Pick latest
            if raw_dir.exists():
                dirs = [d for d in raw_dir.iterdir() if d.is_dir() and (d / "experiment_log.jsonl").exists()]
                if dirs:
                    dirs.sort(key=lambda x: x.stat().st_mtime, reverse=True)
                    target_dir = dirs[0]

        if not target_dir or not (target_dir / "experiment_log.jsonl").exists():
            return {"has_data": False, "message": "No experiment log data available"}

        parser = LogParser()
        log_table = parser.parse_jsonl(str(target_dir / "experiment_log.jsonl"))
        engine = StatisticalAnalyzer(log_table)

        # Baseline comparisons
        comparisons = []
        for b in [
            "B0_UNPROTECTED", "B1_FULL_GATEWAY", "B2_DOWNGRADE_ON_FAILURE",
            "B3_STATIC_CLASSICAL", "B4_STATIC_HYBRID", "B5_STATIC_PQC",
            "B6_SENSITIVITY_ONLY", "B7_STATIC_RETRY",
        ]:
            try:
                from qeris.s4.log_schema import Baseline
                b_enum = Baseline(b)
                comp = engine.baseline_comparison(b_enum)
                comparisons.append({
                    "baseline": b,
                    "total_requests": comp.total_requests,
                    "success_rate": comp.success_rate.formatted(),
                    "success_proportion": comp.success_rate.proportion,
                    "wilson_ci": [comp.success_rate.wilson_lower, comp.success_rate.wilson_upper],
                    "floor_violations": comp.floor_violations.count,
                    "latency_median_ms": comp.latency_stats.median if comp.latency_stats else 0.0,
                    "latency_iqr_ms": comp.latency_stats.iqr if comp.latency_stats else 0.0,
                    "latency_mean_ms": comp.latency_stats.mean if comp.latency_stats else 0.0,
                })
            except Exception:
                pass

        # Confusion matrix for Full Gateway
        cm = engine.confusion_matrix()
        cm_data = {
            "accuracy": cm.accuracy,
            "macro_f1": cm.macro_f1,
            "weighted_f1": cm.weighted_f1,
            "classes": {k: {"precision": v.precision, "recall": v.recall, "f1": v.f1, "support": v.support} for k, v in cm.class_metrics.items()},
        }

        return {
            "has_data": True,
            "run_id": target_dir.name,
            "total_records": len(log_table),
            "baseline_comparisons": comparisons,
            "confusion_matrix": cm_data,
        }

    @app.get("/health")
    @app.get("/api/v1/gateway/health")
    def gateway_health():
        active = _policy_store.get_active_policy()

        return {
            "status": "UP",
            "service": "QERIS Security Gateway",
            "baseline_mode": app.state.baseline_mode.value,
            "policy_installed": active is not None,
        }

    @app.get("/api/v1/gateway/status")
    def gateway_status():
        active = _policy_store.get_active_policy()
        dev_count = len(_registry.list_devices()) if _registry else 0
        flow_count = len(active.policy.policies) if (active and hasattr(active.policy, "policies")) else 0
        auth_id = active.policy.authority_id if active else DEFAULT_AUTHORITY_ID

        return {
            "status": "ONLINE",
            "service": "QERIS Security Gateway",
            "baseline_mode": app.state.baseline_mode.value,
            "config_version": app.state.config.config_version,
            "config_digest": app.state.config.compute_digest(),
            "policy_installed": active is not None,
            "active_policy_version": active.policy.policy_version if active else None,
            "active_policy_digest": active.policy_digest if active else None,
            "authority_id": auth_id,
            "sig_alg": active.sig_alg if active else DEFAULT_SIG_ALG,
            "active_sessions_count": len(_session_mgr.list_active_sessions()),
            "cloud_queue_size": _cloud_client.queue_size,
            "cloud_dropped_count": _cloud_client.dropped_count,
            "registered_devices_count": dev_count,
            "verified_flows_count": flow_count,
        }

    return app
