
from __future__ import annotations
from urllib.error import HTTPError

import argparse
import json
import os
import sys
import threading
import time
from http.server import BaseHTTPRequestHandler, HTTPServer, ThreadingHTTPServer
from typing import Any, Dict, Optional, Tuple

try:
    import requests
except ImportError:
    requests = None

import urllib.request

_PROJECT_ROOT = os.path.abspath(
    os.path.join(os.path.dirname(__file__), "..", "..")
)
if _PROJECT_ROOT not in sys.path:
    sys.path.insert(0, _PROJECT_ROOT)

import qeris
_s1_pkg = os.path.join(_PROJECT_ROOT, "qeris", "s1", "qeris")
if os.path.isdir(_s1_pkg) and _s1_pkg not in getattr(qeris, "__path__", []):
    qeris.__path__.append(_s1_pkg)

import qeris_classical.session_crypto as classical_crypto
from qeris.device_auth import Ed25519DeviceCredential
from qeris.secure_message import (
    AuthenticationError as MessageAuthenticationError,
    MessageContext,
    MessageEncryptor,
    ReplayError as MessageReplayError,
)
from qeris.s2.config import PROFILE_TO_MODE
from qeris.s2.crypto_adapter import client_derive_session_key, client_generate_key_share

try:
    from firmware.bridge.batch_classifier import (
        BatchClassifier,
        ClassificationConfig,
        TelemetryBatch,
        TelemetryBatcher,
        load_batching_defaults,
        load_classification_config,
    )
except ImportError:
    from batch_classifier import (
        BatchClassifier,
        ClassificationConfig,
        TelemetryBatch,
        TelemetryBatcher,
        load_batching_defaults,
        load_classification_config,
    )


# ---------------------------------------------------------------------------
# Authoritative device-to-security-mode configuration.
# Devices cannot select or override their own mode.
# ---------------------------------------------------------------------------
DEVICE_CONFIG_MAP: Dict[str, Dict[str, Any]] = {
    "arduino_mq2_01": {
        "flow_id": "patient_telemetry",
        "assigned_mode": "HYBRID",
        "assigned_level": 2,
        "negotiated_profile": "HYBRID_X25519_MLKEM_AESGCM",
        "device_class": "arduino_uno_r3",
    },
    "esp32_mq135_01": {
        "flow_id": "temperature_01",
        "assigned_mode": "CLASSICAL",
        "assigned_level": 1,
        "negotiated_profile": "CLASSICAL_ECDH_AESGCM",
        "device_class": "esp32_devkit_v1",
    },
    "dev_esp32_constrained_01": {
        "flow_id": "flow_critical_01",
        "assigned_mode": "PQC",
        "assigned_level": 3,
        "negotiated_profile": "PQC_MLKEM512_AESGCM",
        "device_class": "esp32_constrained",
    },
}


class _SessionState:
    """
    Holds gateway session metadata and the local S1 MessageEncryptor that
    produces envelopes the gateway can verify and decrypt.

    The session key is never logged.
    """

    def __init__(
        self,
        session_id: str,
        device_id: str,
        flow_id: str,
        sensitivity: str,
        policy_version: int,
        session_key: bytes,
        negotiated_profile: str,
    ) -> None:
        self.session_id = session_id
        self.device_id = device_id
        self.flow_id = flow_id
        self.sensitivity = sensitivity
        self.policy_version = policy_version
        self.negotiated_profile = negotiated_profile
        # Build an S1 MessageContext matching what the gateway's session_manager uses.
        ctx = MessageContext(
            device_id=device_id,
            flow_id=flow_id,
            sensitivity_tier=sensitivity,
            policy_version=policy_version,
        )
        # One encryptor per session/direction.  Counter starts at 0.
        self._encryptor = MessageEncryptor(session_key=session_key, context=ctx)
        self._lock = threading.Lock()

    def encrypt(self, plaintext: bytes) -> bytes:
        """Thread-safe AES-256-GCM encryption via S1 MessageEncryptor."""
        with self._lock:
            return self._encryptor.encrypt(plaintext)


class SensorBridge:

    def __init__(
        self,
        gateway_url: str = "http://127.0.0.1:8000",
        admin_key: str = "qeris-admin-dev-key",
        batcher: Optional[TelemetryBatcher] = None,
        classifier: Optional[BatchClassifier] = None,
        device_credentials: Optional[Dict[str, Ed25519DeviceCredential]] = None,
        http_session: Optional[Any] = None,
        credentials_file: Optional[str] = None,
    ):
        self.gateway_url = gateway_url.rstrip("/")
        self.admin_key = admin_key
        self._http_session = http_session
        # Keyed by "device_id:flow_id" → _SessionState
        self.sessions: Dict[str, _SessionState] = {}
        self.last_sequences: Dict[str, int] = {}
        self.last_boot_epochs: Dict[str, int] = {}
        self.lock = threading.Lock()

        if batcher is not None:
            self.batcher = batcher
        else:
            default_bsize, default_win = load_batching_defaults()
            env_batch_size = int(os.getenv("QERIS_BRIDGE_BATCH_SIZE", str(default_bsize)))
            env_window = os.getenv("QERIS_BRIDGE_BATCH_WINDOW_S")
            window_s = float(env_window) if env_window else default_win
            self.batcher = TelemetryBatcher(batch_size=env_batch_size, flush_window_seconds=window_s)

        if classifier is not None:
            self.classifier = classifier
        else:
            cfg_path = os.getenv("QERIS_BRIDGE_CLASSIFIER_CONFIG")
            try:
                self.classifier = BatchClassifier(load_classification_config(cfg_path))
            except Exception:
                self.classifier = BatchClassifier()

        self.device_credentials: Dict[str, Ed25519DeviceCredential] = {
            str(k).strip(): v for k, v in (device_credentials or {}).items()
        }
        self.credentials_file = credentials_file or os.getenv("QERIS_DEVICE_CREDENTIALS_FILE")
        self._load_credentials_file()
        self.log_credential_diagnostics()

    def _load_credentials_file(self) -> None:
        creds_file = self.credentials_file or os.getenv("QERIS_DEVICE_CREDENTIALS_FILE")
        self.credentials_file = creds_file
        if not creds_file or not os.path.isfile(creds_file):
            return
        with open(creds_file, "r", encoding="utf-8") as f:
            raw_creds = json.load(f)
        if not isinstance(raw_creds, dict):
            return
        for raw_dev_id, seed_hex in raw_creds.items():
            dev_id = str(raw_dev_id).strip()
            if dev_id and dev_id not in self.device_credentials and isinstance(seed_hex, str):
                self.device_credentials[dev_id] = Ed25519DeviceCredential.from_private_bytes(
                    bytes.fromhex(seed_hex.strip())
                )

    def log_credential_diagnostics(self) -> dict[str, Any]:
        """Log safe credential-loading diagnostics (never private seeds or file contents)."""
        creds_path = self.credentials_file
        file_exists = bool(creds_path and os.path.isfile(creds_path))
        loaded_ids = sorted(self.device_credentials.keys())
        arduino_cred = self.device_credentials.get("arduino_mq2_01")
        arduino_available = arduino_cred is not None
        esp32_cred = self.device_credentials.get("esp32_mq135_01")
        esp8266_cred = self.device_credentials.get("dev_esp32_constrained_01")

        registry_match = "UNCHECKED"
        if arduino_cred is not None:
            try:
                from qeris.s2.capability_registry import DeviceRegistry
                profile = DeviceRegistry().get_device("arduino_mq2_01")
                if profile is None or not profile.ed25519_public_key_hex:
                    registry_match = "MISSING_IN_REGISTRY"
                elif profile.ed25519_public_key_hex.lower() == arduino_cred.public_key_hex.lower():
                    registry_match = "MATCH"
                else:
                    registry_match = "MISMATCH"
            except Exception:
                registry_match = "REGISTRY_UNAVAILABLE"

        diag = {
            "credentials_file": creds_path or "<unset>",
            "file_exists": file_exists,
            "loaded_device_ids": loaded_ids,
            "arduino_mq2_01_available": arduino_available,
            "esp32_mq135_01_available": esp32_cred is not None,
            "dev_esp32_constrained_01_available": esp8266_cred is not None,
            "arduino_mq2_01_registry_match": registry_match,
        }
        print(
            f"[CREDENTIALS] file={diag['credentials_file']} exists={file_exists} "
            f"loaded={loaded_ids} arduino_mq2_01_available={arduino_available} "
            f"esp32_mq135_01_available={esp32_cred is not None} "
            f"dev_esp32_constrained_01_available={esp8266_cred is not None} "
            f"arduino_registry_match={registry_match}",
            flush=True,
        )
        try:
            import qeris.s2.crypto_adapter as _ca
            pqc_ok = _ca._MLKEM768_PQC_AVAILABLE or _ca._S1_CRYPTO_AVAILABLE
            print(
                f"[RUNTIME] python={sys.executable} classical={_ca._CLASSICAL_AVAILABLE} "
                f"hybrid={_ca._HYBRID_AVAILABLE} pqc_mlkem768={_ca._MLKEM768_PQC_AVAILABLE} "
                f"pqc_mlkem512={_ca._S1_CRYPTO_AVAILABLE} s1_msg={_ca._S1_SECURE_MESSAGE_AVAILABLE}",
                flush=True,
            )
            if not _ca._HYBRID_AVAILABLE or not pqc_ok:
                print(
                    f"[RUNTIME WARNING] Crypto modules unavailable in {sys.executable} "
                    f"(hybrid_err={getattr(_ca, '_HYBRID_IMPORT_ERROR', None)}, "
                    f"pqc_err={getattr(_ca, '_S1_CRYPTO_IMPORT_ERROR', None)}). "
                    "Use the project virtualenv Python (e.g. .venv\\Scripts\\python.exe).",
                    flush=True,
                )
        except Exception:
            pass
        return diag

    # ------------------------------------------------------------------
    # Message Validation
    # ------------------------------------------------------------------

    def validate_message(
        self, record: Dict[str, Any]
    ) -> Tuple[bool, str]:

        required_fields = [
            "device_id",
            "flow_id",
            "sensor_type",
            "raw_adc",
            "voltage",
            "sequence",
        ]

        for field in required_fields:
            if field not in record:
                return False, f"Missing required telemetry field: {field}"

        device_id = str(record["device_id"]).strip()
        record["device_id"] = device_id

        if device_id not in DEVICE_CONFIG_MAP:
            return False, f"Unregistered device_id: {device_id}"

        if not isinstance(record["raw_adc"], (int, float)):
            return False, "Invalid raw_adc type"

        if not 0 <= record["raw_adc"] <= 4095:
            return False, "Out-of-bounds raw_adc outside valid 12-bit range"

        if not isinstance(record["sequence"], int):
            return False, "Sequence must be an integer"

        if record["sequence"] < 0:
            return False, "Sequence cannot be negative"

        expected_flow = DEVICE_CONFIG_MAP[device_id]["flow_id"]

        if record["flow_id"] != expected_flow:
            return False, (
                f"Flow mismatch: expected {expected_flow}, "
                f"received {record['flow_id']}"
            )

        boot_epoch = record.get("boot_epoch")
        if boot_epoch is not None:
            if not isinstance(boot_epoch, int) or isinstance(boot_epoch, bool) or boot_epoch < 0:
                return False, "boot_epoch must be a non-negative integer"

        with self.lock:
            last_epoch = self.last_boot_epochs.get(device_id, -1)
            last_seq = self.last_sequences.get(device_id, -1)

            if boot_epoch is not None:
                if boot_epoch < last_epoch:
                    return False, (
                        f"Stale boot_epoch replay: current {boot_epoch} < last {last_epoch}"
                    )
                if boot_epoch > last_epoch:
                    # Legitimate device reboot/reconnect with strictly newer boot epoch:
                    # reset per-epoch sequence tracking and force a fresh gateway session.
                    self.last_boot_epochs[device_id] = boot_epoch
                    self.last_sequences[device_id] = record["sequence"]
                    for k in [key for key in self.sessions if key.startswith(f"{device_id}:")]:
                        self.sessions.pop(k, None)
                    return True, ""

            if record["sequence"] <= last_seq:
                return False, (
                    f"Sequence replay: current {record['sequence']} "
                    f"<= last {last_seq}"
                )
            self.last_sequences[device_id] = record["sequence"]

        return True, "OK"

    # ------------------------------------------------------------------
    # Session Establishment — Classical (X25519 + HKDF-SHA256)
    # ------------------------------------------------------------------

    def _derive_classical_session_key(
        self,
        device_id: str,
        flow_id: str,
        sensitivity: str,
        policy_version: int,
    ) -> bytes:
        """
        Performs a local X25519 ephemeral key exchange to derive a 32-byte
        session key using HKDF-SHA256 with the same context binding that the
        gateway uses via qeris_classical.derive_session_key.

        In the QERIS bridge model the bridge acts as BOTH sides of the
        handshake (the gateway trusts the submitted session_key_hex), so a
        single side's private key is sufficient: the bridge generates an
        ephemeral key pair, the gateway generates another, and they would
        normally exchange public keys.  Because the gateway accepts an
        explicit session_key_hex in the complete-handshake request, the bridge
        can derive the key independently and ship it to the gateway — matching
        the existing demo/prototype architecture (see HandshakeCompleteRequest
        comment: "In real flow derived via KEM; optional for demo").

        The derived key is never logged.
        """
        client_pub, client_priv = classical_crypto.generate_keypair()
        server_pub, server_priv = classical_crypto.generate_keypair()
        # Both sides compute the same shared secret.
        shared_secret = classical_crypto.derive_shared_secret(server_priv, client_pub)
        session_key = classical_crypto.derive_session_key(
            shared_secret,
            device_id=device_id,
            flow_id=flow_id,
            sensitivity_tier=sensitivity,
            policy_version=policy_version,
        )
        return session_key

    def ensure_session(
        self,
        device_id: str,
        flow_id: str,
        requested_mode: str,
    ) -> _SessionState:
        """
        Establishes or retrieves an admission-first, authenticated, cryptographically
        protected session for (device_id, flow_id).
        """
        cache_key = f"{device_id}:{flow_id}"

        with self.lock:
            if cache_key in self.sessions:
                return self.sessions[cache_key]

        device_id = str(device_id).strip()
        if device_id not in self.device_credentials:
            self._load_credentials_file()

        if device_id not in self.device_credentials:
            print(
                f"[STAGE 4: CREDENTIAL] device={device_id} flow={flow_id} status=MISSING",
                flush=True,
            )
            raise RuntimeError(
                f"Missing enrolled Ed25519DeviceCredential for '{device_id}'; "
                "fail-closed (no fake credentials generated)"
            )
        credential = self.device_credentials[device_id]
        print(
            f"[STAGE 4: CREDENTIAL] device={device_id} flow={flow_id} status=LOADED",
            flush=True,
        )

        config = DEVICE_CONFIG_MAP[device_id]
        profile = config["negotiated_profile"]
        assigned_mode = config["assigned_mode"]

        print(
            f"[STAGE 5: ADMISSION] [SESSION] Initiating admission — device={device_id}, "
            f"flow={flow_id}, mode={assigned_mode}, profile={profile}",
            flush=True,
        )

        # --- Step 1: Generate client ephemeral key share ---
        client_key_share, client_state = client_generate_key_share(assigned_mode, profile=profile)

        init_payload = {
            "device_id": device_id,
            "flow_id": flow_id,
            "supported_profiles": [profile],
            "trace_id": f"bridge-{device_id}-{int(time.time())}",
            "client_key_share_hex": client_key_share.hex(),
        }

        # --- Step 2: Admission request (contains NO telemetry) ---
        try:
            init_response = self._post_json("/api/v1/handshake/initiate", init_payload)
        except Exception as exc:
            print(
                f"[STAGE 6: ADMISSION_RESULT] device={device_id} flow={flow_id} "
                f"decision=REJECT reason={exc}",
                flush=True,
            )
            raise
        if init_response.get("decision") != "ALLOW":
            reason = init_response.get("reason", "unknown")
            print(
                f"[STAGE 6: ADMISSION_RESULT] device={device_id} flow={flow_id} "
                f"decision={init_response.get('decision')} reason={reason}",
                flush=True,
            )
            raise RuntimeError(
                f"Admission rejected: {reason}"
            )
        print(
            f"[STAGE 6: ADMISSION_RESULT] device={device_id} flow={flow_id} "
            f"decision=ALLOW profile={init_response.get('selected_profile', profile)}",
            flush=True,
        )

        authorization_id = init_response["authorization_id"]
        handshake_id = init_response["handshake_id"]
        server_key_share_hex = init_response["server_key_share_hex"]
        challenge_nonce_hex = init_response.get("challenge_nonce_hex")
        if not challenge_nonce_hex:
            ch_resp = self._post_json("/api/v1/auth/challenge", {"device_id": device_id})
            challenge_nonce_hex = ch_resp["challenge_nonce_hex"]

        sensitivity = init_response.get("sensitivity", "LOW")
        policy_version = init_response.get("policy_version", 1)
        selected_profile = init_response.get("selected_security_profile", profile)
        selected_mode = PROFILE_TO_MODE.get(selected_profile, assigned_mode)

        # --- Step 3: Independently derive client-side session key ---
        session_key, derived_hid = client_derive_session_key(
            selected_mode,
            bytes.fromhex(server_key_share_hex),
            client_state,
            device_id=device_id,
            flow_id=flow_id,
            sensitivity=sensitivity,
            policy_version=policy_version,
            expected_handshake_id=handshake_id,
            profile=selected_profile,
        )
        if derived_hid != handshake_id:
            raise RuntimeError("Handshake transcript ID mismatch between bridge and gateway")

        # --- Step 4: Sign canonical Ed25519 device authentication proof ---
        ts = int(time.time())
        sig_bytes = credential.sign_authentication_message(
            device_id=device_id,
            handshake_id=handshake_id,
            challenge_nonce=bytes.fromhex(challenge_nonce_hex),
            timestamp=ts,
        )

        # --- Step 5: Complete handshake & activate session ---
        complete_payload = {
            "authorization_id": authorization_id,
            "device_id": device_id,
            "flow_id": flow_id,
            "negotiated_profile": selected_profile,
            "handshake_id": handshake_id,
            "challenge_nonce_hex": challenge_nonce_hex,
            "timestamp": ts,
            "signature_hex": sig_bytes.hex(),
        }
        session_info = self._post_json(
            "/api/v1/handshake/complete", complete_payload
        )

        if session_info.get("status") != "SESSION_ACTIVE":
            raise RuntimeError(
                f"Handshake activation failed: {session_info}"
            )

        actual_sensitivity = session_info.get("sensitivity", sensitivity)
        actual_policy_version = session_info.get("policy_version", policy_version)

        print(
            f"[SESSION] Activated — session_id={session_info.get('session_id')}, "
            f"auth_id={authorization_id}, sensitivity={actual_sensitivity}, "
            f"policy_version={actual_policy_version}, profile={selected_profile}",
            flush=True,
        )

        # --- Step 6: Build local session state ---
        state = _SessionState(
            session_id=session_info["session_id"],
            device_id=device_id,
            flow_id=flow_id,
            sensitivity=actual_sensitivity,
            policy_version=actual_policy_version,
            session_key=session_key,
            negotiated_profile=selected_profile,
        )

        with self.lock:
            self.sessions[cache_key] = state

        return state

    # ------------------------------------------------------------------
    # HTTP helpers
    # ------------------------------------------------------------------

    def _post_json(self, endpoint: str, payload: dict) -> dict:
        """POST JSON to the gateway and return the parsed response dict."""
        if self._http_session is not None:
            resp = self._http_session.post(endpoint, json=payload)
            if resp.status_code not in (200, 201):
                raise RuntimeError(
                    f"POST {endpoint} returned HTTP {resp.status_code}: {resp.text}"
                )
            return resp.json()

        url = f"{self.gateway_url}{endpoint}"

        if requests is not None:
            resp = requests.post(url, json=payload, timeout=10)
            if resp.status_code not in (200, 201):
                raise RuntimeError(
                    f"POST {endpoint} returned HTTP {resp.status_code}: {resp.text}"
                )
            return resp.json()

        # Fallback: urllib
        data = json.dumps(payload).encode("utf-8")
        req = urllib.request.Request(
            url,
            data=data,
            headers={"Content-Type": "application/json"},
        )
        try:
            with urllib.request.urlopen(req, timeout=10) as response:
                return json.loads(response.read().decode("utf-8"))
        except urllib.error.HTTPError as exc:
            body = exc.read().decode("utf-8", errors="replace")
            raise RuntimeError(
                f"POST {endpoint} returned HTTP {exc.code}: {body}"
            ) from exc

    # ------------------------------------------------------------------
    # Telemetry Submission (Batch -> Classify -> Admit -> Encrypt -> Submit)
    # ------------------------------------------------------------------

    def submit_batch(self, batch: TelemetryBatch) -> Dict[str, Any]:
        """Classifies a flushed TelemetryBatch, ensures an active session, encrypts, and submits."""
        device_id = batch.device_id
        config = DEVICE_CONFIG_MAP[device_id]
        assigned_mode = config["assigned_mode"]
        batch_class, _ = self.classifier.classify_batch(batch.readings)
        flow_id = config["flow_id"]
        batch_payload = batch.to_payload_dict(
            batch_classification=batch_class,
            rule_version=self.classifier.config.rule_version,
        )
        payload_bytes = json.dumps(batch_payload).encode("utf-8")

        cache_key = f"{device_id}:{flow_id}"
        last_seq = batch.readings[-1].get("sequence", "unknown") if batch.readings else "unknown"
        for attempt in range(2):
            session = self.ensure_session(device_id, flow_id, assigned_mode)
            envelope_bytes = session.encrypt(payload_bytes)
            submit_data = {
                "device_id": device_id,
                "flow_id": flow_id,
                "session_id": session.session_id,
                "encrypted_envelope_hex": envelope_bytes.hex(),
            }
            try:
                print(
                    f"[STAGE 7: TELEMETRY_SUBMIT] device={device_id} flow={flow_id} "
                    f"seq={last_seq} batch={batch.batch_id}",
                    flush=True,
                )
                result = self._post_json("/api/v1/telemetry", submit_data)
                print(
                    f"[STAGE 8: GATEWAY_RESPONSE] device={device_id} flow={flow_id} "
                    f"seq={last_seq} status={result.get('status')} event_id={result.get('event_id', 'not returned')}",
                    flush=True,
                )
                print(
                    f"[STAGE 9: CLOUD_STATUS] device={device_id} flow={flow_id} "
                    f"seq={last_seq} cloud_delivery={result.get('cloud_delivery', 'UNKNOWN')} "
                    f"event_id={result.get('event_id', 'not returned')}",
                    flush=True,
                )
                print(
                    f"[GATEWAY SUCCESS] Device={device_id}, Batch={batch.batch_id}, "
                    f"Class={batch_class}, Count={batch.reading_count}, "
                    f"Event ID={result.get('event_id', 'not returned')}",
                    flush=True,
                )
                return result
            except RuntimeError as exc:
                # Re-admit on session expiry/stale/gateway restart without replaying old ciphertext
                if attempt == 0 and any(code in str(exc) for code in ("HTTP 401", "HTTP 403")):
                    with self.lock:
                        self.sessions.pop(cache_key, None)
                    continue
                raise
        raise RuntimeError("Telemetry submission failed after session renegotiation")

    def process_and_submit(
        self,
        record: Dict[str, Any],
    ) -> Dict[str, Any]:

        device_id = record.get("device_id", "unknown")
        flow_id = record.get("flow_id", "unknown")
        sequence = record.get("sequence", "unknown")

        print(
            f"\n[STAGE 1: INGRESS] [INGRESS] Device={device_id}, Flow={flow_id}, Sequence={sequence}",
            flush=True,
        )
        print(
            f"[STAGE 2: IDENTIFY] device={str(device_id).strip()} flow={flow_id} seq={sequence}",
            flush=True,
        )

        is_valid, error = self.validate_message(record)

        if not is_valid:
            raise ValueError(error)

        print(
            f"[STAGE 3: VALIDATE] device={record['device_id']} flow={record['flow_id']} seq={sequence} status=OK",
            flush=True,
        )

        batch = self.batcher.add_reading(record)
        if batch is None:
            return {
                "status": "BUFFERED",
                "device_id": device_id,
                "sequence": sequence,
            }

        try:
            return self.submit_batch(batch)
        except Exception:
            # Do not poison last_sequences or drop earlier buffered readings on upstream failure
            with self.lock:
                if isinstance(sequence, int) and self.last_sequences.get(device_id) == sequence:
                    self.last_sequences[device_id] = sequence - 1
            if len(batch.readings) > 1:
                self.batcher.restore_readings(device_id, batch.readings[:-1])
            raise


class BridgeHttpIngressHandler(BaseHTTPRequestHandler):

    bridge_instance: Optional[SensorBridge] = None

    def setup(self):
        super().setup()
        try:
            self.request.settimeout(10.0)
        except Exception:
            pass

    def do_POST(self):

        if self.path != "/ingest":
            self.send_error(404)
            return

        try:
            content_len = int(self.headers.get("Content-Length", 0))

            if content_len <= 0 or content_len > 65536:
                raise ValueError("Invalid request body size")

            body = self.rfile.read(content_len)
            record = json.loads(body.decode("utf-8"))

            if not isinstance(record, dict):
                raise ValueError("JSON body must be an object")

            if self.bridge_instance is None:
                raise RuntimeError("Bridge instance unavailable")

            print(
                f"[HTTP INGRESS] POST /ingest from {self.address_string()} "
                f"device={record.get('device_id')} seq={record.get('sequence')}",
                flush=True,
            )

            result = self.bridge_instance.process_and_submit(record)

            if result.get("status") == "BUFFERED":
                response_body = {
                    "status": "BUFFERED",
                    "device_id": result.get("device_id"),
                    "sequence": result.get("sequence"),
                }
                self.send_response(202)
            else:
                response_body = {
                    "status": "ACCEPTED",
                    "event_id": result.get("event_id"),
                }
                self.send_response(200)
            self.send_header("Content-Type", "application/json")
            self.send_header("Connection", "close")
            self.end_headers()
            self.wfile.write(json.dumps(response_body).encode("utf-8"))

        except ValueError as error:

            print(f"[VALIDATION ERROR] {error}", flush=True)

            self.send_response(400)
            self.send_header("Content-Type", "application/json")
            self.send_header("Connection", "close")
            self.end_headers()
            self.wfile.write(
                json.dumps({"error": str(error)}).encode("utf-8")
            )

        except Exception as error:

            print(f"[INGRESS ERROR] {error}", flush=True)

            self.send_response(502)
            self.send_header("Content-Type", "application/json")
            self.send_header("Connection", "close")
            self.end_headers()
            self.wfile.write(
                json.dumps({"error": str(error)}).encode("utf-8")
            )

    def log_message(self, format, *args):
        print(
            f"[HTTP] {self.address_string()} - {format % args}",
            flush=True,
        )


def start_http_ingress(
    bridge: SensorBridge,
    host: str = "0.0.0.0",
    port: int = 8080,
) -> HTTPServer:

    BridgeHttpIngressHandler.bridge_instance = bridge

    ThreadingHTTPServer.allow_reuse_address = True
    server = ThreadingHTTPServer((host, port), BridgeHttpIngressHandler)
    server.daemon_threads = True

    thread = threading.Thread(
        target=server.serve_forever,
        daemon=True,
    )

    thread.start()

    return server


def read_serial_stream(
    bridge: SensorBridge,
    port: str,
    baudrate: int = 115200,
):
    try:
        import serial
    except ImportError:
        print("[ERROR] Install pyserial: pip install pyserial", flush=True)
        return

    print(f"[*] Starting resilient serial reader on {port} (baudrate={baudrate})...", flush=True)

    while True:
        try:
            s = serial.Serial()
            s.port = port
            s.baudrate = baudrate
            s.timeout = 2
            s.dtr = False
            s.rts = False
            s.open()
            with s as serial_port:
                print(f"[+] Serial port {port} opened successfully. Listening for telemetry...", flush=True)
                while True:
                    try:
                        raw = serial_port.readline()
                        if not raw:
                            continue
                        line = raw.decode("utf-8", errors="replace").strip()
                        if not line or not line.startswith("{"):
                            if "BOOT" in line or "Wi-Fi" in line:
                                print(f"[{port} STATUS] {line}", flush=True)
                            continue

                        try:
                            record = json.loads(line)
                        except json.JSONDecodeError as jde:
                            print(f"[{port} MALFORMED] Ignored malformed line: {jde} | Raw: {line[:60]}", flush=True)
                            continue

                        if not isinstance(record, dict) or "device_id" not in record or "flow_id" not in record:
                            continue

                        bridge.process_and_submit(record)
                    except (serial.SerialException, OSError) as port_err:
                        print(f"[{port} DISCONNECT] Port error during stream read: {port_err}", flush=True)
                        break
                    except Exception as error:
                        print(f"[{port} ERROR] Error processing record: {error}", flush=True)
                        time.sleep(0.5)
        except (serial.SerialException, OSError, PermissionError) as open_err:
            print(f"[{port} RETRY] Port {port} unavailable ({open_err}). Retrying in 3s...", flush=True)
            time.sleep(3)
        except Exception as unk_err:
            print(f"[{port} RETRY] Unexpected error on {port}: {unk_err}. Retrying in 3s...", flush=True)
            time.sleep(3)


def main():

    parser = argparse.ArgumentParser(
        description="QERIS Intermediate Sensor Bridge"
    )

    parser.add_argument(
        "--gateway-url",
        default="http://127.0.0.1:8000",
    )

    parser.add_argument(
        "--ingress-port",
        type=int,
        default=8080,
    )

    parser.add_argument(
        "--serial-ports",
        nargs="+",
        default=["COM5"],
        help="Serial ports to monitor for USB-serial devices like Arduino Uno (default: COM5; NodeMCU ESP8266 uses Wi-Fi HTTP)",
    )

    parser.add_argument(
        "--serial-port",
        default=None,
        help="Single serial port override (e.g. COM5)",
    )

    parser.add_argument(
        "--no-serial",
        action="store_true",
        help="Disable USB-serial monitoring (Wi-Fi HTTP ingress only)",
    )

    parser.add_argument(
        "--credentials-file",
        default=os.getenv("QERIS_DEVICE_CREDENTIALS_FILE"),
        help="Path to JSON map of device_id -> Ed25519 private seed hex (or set QERIS_DEVICE_CREDENTIALS_FILE)",
    )

    args = parser.parse_args()

    bridge = SensorBridge(
        gateway_url=args.gateway_url,
        credentials_file=args.credentials_file,
    )

    start_http_ingress(
        bridge,
        port=args.ingress_port,
    )

    print(
        f"[*] Wi-Fi HTTP Ingress listening on "
        f"http://0.0.0.0:{args.ingress_port}/ingest (for ESP32 Wi-Fi)",
        flush=True,
    )

    # Determine serial ports to monitor
    active_ports: list[str] = []
    if not args.no_serial:
        if args.serial_port:
            active_ports.append(args.serial_port)
        elif args.serial_ports:
            active_ports.extend(args.serial_ports)

    # Start independent daemon thread per serial port
    serial_threads = []
    for port in active_ports:
        t = threading.Thread(
            target=read_serial_stream,
            args=(bridge, port),
            daemon=True,
            name=f"SerialThread-{port}",
        )
        t.start()
        serial_threads.append(t)

    print(
        f"[*] Dual Bridge active for Arduino Uno MQ-2 + MQ-135 ({active_ports}) "
        "and ESP8266 MPU6050 (Wi-Fi HTTP).",
        flush=True,
    )

    while True:
        time.sleep(1)


if __name__ == "__main__":
    main()
