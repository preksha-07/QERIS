import argparse
import json
import os
import sys
import tempfile
import urllib.request
from pathlib import Path
from dataclasses import replace
from cryptography.hazmat.primitives import serialization

# Make the project root and S1 package modules visible.
PROJECT_ROOT = Path(__file__).resolve().parent
sys.path.insert(0, str(PROJECT_ROOT))

import qeris

S1_PACKAGE_PATH = PROJECT_ROOT / "qeris" / "s1" / "qeris"
if not S1_PACKAGE_PATH.is_dir():
    raise SystemExit(f"S1 package directory not found: {S1_PACKAGE_PATH}")

qeris.__path__.append(str(S1_PACKAGE_PATH))

from qeris.device_auth import Ed25519DeviceCredential
from qeris.s2.capability_registry import DeviceRegistry


def _load_env_admin_key() -> str | None:
    if os.getenv("QERIS_ADMIN_API_KEY"):
        return os.getenv("QERIS_ADMIN_API_KEY")
    env_path = PROJECT_ROOT / ".env"
    if env_path.is_file():
        for line in env_path.read_text(encoding="utf-8").splitlines():
            line = line.strip()
            if not line or line.startswith("#") or "=" not in line:
                continue
            k, v = line.split("=", 1)
            if k.strip() == "QERIS_ADMIN_API_KEY":
                return v.strip().strip('"').strip("'")
    return None


def _sync_to_live_gateway(gateway_url: str, admin_key: str, device_id: str, public_key_hex: str) -> None:
    base = gateway_url.rstrip("/")
    headers = {"X-Admin-Key": admin_key, "Content-Type": "application/json"}
    req_get = urllib.request.Request(f"{base}/api/v1/admin/devices/{device_id}", headers={"X-Admin-Key": admin_key})
    with urllib.request.urlopen(req_get, timeout=5) as resp:
        existing = json.loads(resp.read().decode("utf-8"))

    existing_pk = existing.get("ed25519_public_key_hex")
    if existing_pk and existing_pk.lower() != public_key_hex.lower():
        raise SystemExit(
            f"STOP: Live gateway already has a different public key for '{device_id}'. "
            "Refusing to overwrite without explicit rotation."
        )
    if existing_pk and existing_pk.lower() == public_key_hex.lower():
        return

    payload = {
        "device_id": existing["device_id"],
        "device_class": existing["device_class"],
        "supported_modes": existing["supported_modes"],
        "supported_security_profiles": existing["supported_security_profiles"],
        "memory_class": existing["memory_class"],
        "ram_bytes_available": existing["ram_bytes_available"],
        "max_packet_size_mtu": existing["max_packet_size_mtu"],
        "allowed_flows": existing.get("allowed_flows", ["*"]),
        "bridge_assisted": existing.get("bridge_assisted", False),
        "crypto_endpoint": existing.get("crypto_endpoint", "DEVICE"),
        "bridge_ram_bytes_available": existing.get("bridge_ram_bytes_available"),
        "bridge_max_packet_size_mtu": existing.get("bridge_max_packet_size_mtu"),
        "ed25519_public_key_hex": public_key_hex,
        "overwrite": True,
    }
    req_post = urllib.request.Request(
        f"{base}/api/v1/admin/devices",
        data=json.dumps(payload).encode("utf-8"),
        headers=headers,
        method="POST",
    )
    with urllib.request.urlopen(req_post, timeout=5) as resp:
        if resp.status not in (200, 201):
            raise SystemExit(f"STOP: Gateway registration failed with HTTP {resp.status}")

    with urllib.request.urlopen(req_get, timeout=5) as resp:
        verified = json.loads(resp.read().decode("utf-8"))
    if (verified.get("ed25519_public_key_hex") or "").lower() != public_key_hex.lower():
        raise SystemExit("VERIFICATION FAILED: Live gateway public key does not match.")


def provision_device(
    device_id: str,
    credentials_file: Path,
    gateway_url: str | None = None,
    admin_key: str | None = None,
    rotate_key: bool = False,
) -> None:
    # Load the existing device profile.
    registry = DeviceRegistry()
    profile = registry.get_device(device_id)

    if profile is None:
        raise SystemExit(f"STOP: {device_id} is not present in the registry.")

    # Load existing credentials without changing other device entries.
    if credentials_file.exists():
        credentials = json.loads(credentials_file.read_text(encoding="utf-8"))
        if not isinstance(credentials, dict):
            raise SystemExit("STOP: Credentials file must contain a JSON object.")
    else:
        credentials = {}

    # Reuse an existing credential only if it matches the registry.
    if device_id in credentials:
        seed_hex = credentials[device_id]
        if not isinstance(seed_hex, str):
            raise SystemExit("STOP: Existing device credential is not a hex string.")
        try:
            credential = Ed25519DeviceCredential.from_private_bytes(
                bytes.fromhex(seed_hex)
            )
        except Exception as exc:
            raise SystemExit(f"STOP: Existing credential cannot be loaded: {exc}")
    else:
        # Never silently replace an already-enrolled public key unless --rotate-key is explicit.
        if profile.ed25519_public_key_hex and not rotate_key:
            raise SystemExit(
                "STOP: Registry already has a public key but the credentials file "
                "does not contain its private seed. Recover the matching seed or "
                "pass --rotate-key for an intentional key rotation."
            )

        credential = Ed25519DeviceCredential()
        seed_hex = credential._private_key.private_bytes(
            encoding=serialization.Encoding.Raw,
            format=serialization.PrivateFormat.Raw,
            encryption_algorithm=serialization.NoEncryption(),
        ).hex()

    public_key_hex = credential.public_key_hex

    if profile.ed25519_public_key_hex and not rotate_key:
        if profile.ed25519_public_key_hex.lower() != public_key_hex.lower():
            raise SystemExit(
                "STOP: Existing private credential does not match the registry public key."
            )

    # Save credentials atomically, preserving other device entries.
    if device_id not in credentials:
        credentials[device_id] = seed_hex
        credentials_file.parent.mkdir(parents=True, exist_ok=True)

        fd, temp_name = tempfile.mkstemp(
            prefix="qeris-creds-",
            suffix=".tmp",
            dir=str(credentials_file.parent)
        )

        try:
            with os.fdopen(fd, "w", encoding="utf-8") as f:
                json.dump(credentials, f, indent=2)
                f.write("\n")
            os.replace(temp_name, credentials_file)
        finally:
            if os.path.exists(temp_name):
                os.unlink(temp_name)

    # Update only the public-key field of the existing profile.
    if not profile.ed25519_public_key_hex or rotate_key:
        updated_profile = replace(
            profile,
            ed25519_public_key_hex=public_key_hex,
        )
        registry.register_device(updated_profile)

    # Reload and verify the saved credential against the registry.
    saved_credentials = json.loads(
        credentials_file.read_text(encoding="utf-8")
    )

    verified_credential = Ed25519DeviceCredential.from_private_bytes(
        bytes.fromhex(saved_credentials[device_id])
    )

    verified_profile = registry.get_device(device_id)

    if (
        verified_profile is None
        or verified_profile.ed25519_public_key_hex is None
        or verified_profile.ed25519_public_key_hex.lower()
           != verified_credential.public_key_hex.lower()
    ):
        raise SystemExit(
            "VERIFICATION FAILED: Credential and registry do not match."
        )

    if gateway_url:
        key = admin_key or _load_env_admin_key()
        if not key:
            raise SystemExit("STOP: --gateway-url specified but QERIS_ADMIN_API_KEY is not set.")
        _sync_to_live_gateway(gateway_url, key, device_id, verified_credential.public_key_hex)

    print("PROVISIONING SUCCESSFUL")
    print(f"Device: {device_id}")
    print(f"Registry database: {registry.db_path}")
    print(f"Credentials file: {credentials_file}")
    print(f"Public key: {verified_credential.public_key_hex}")
    if gateway_url:
        print(f"Live gateway synced: {gateway_url}")
    print("Private seed: saved (not displayed)")
    print("Verification: private credential matches enrolled public key")


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description="Provision a device Ed25519 credential for QERIS")
    parser.add_argument("--device-id", default="dev_esp32_constrained_01")
    parser.add_argument(
        "--credentials-file",
        default=os.getenv("QERIS_DEVICE_CREDENTIALS_FILE", r"C:\Users\sahan\qeris_demo_creds.json"),
    )
    parser.add_argument("--gateway-url", default=None, help="Optional live gateway URL (e.g. http://localhost:8000)")
    parser.add_argument("--admin-key", default=None, help="Optional admin API key (defaults to QERIS_ADMIN_API_KEY)")
    parser.add_argument("--rotate-key", action="store_true", help="Intentionally replace an orphaned registry public key")
    args = parser.parse_args()
    provision_device(
        device_id=args.device_id,
        credentials_file=Path(args.credentials_file),
        gateway_url=args.gateway_url,
        admin_key=args.admin_key,
        rotate_key=args.rotate_key,
    )
