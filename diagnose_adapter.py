import sys
from pathlib import Path

root = Path.cwd()
sys.path.insert(0, str(root))

import qeris
s1_path = str(root / "qeris" / "s1" / "qeris")
if s1_path not in qeris.__path__:
    qeris.__path__.append(s1_path)

import qeris.s2.crypto_adapter as adapter

print("_S1_CRYPTO_AVAILABLE:", adapter._S1_CRYPTO_AVAILABLE)
print("_S1_SECURE_MESSAGE_AVAILABLE:", adapter._S1_SECURE_MESSAGE_AVAILABLE)
print("_HYBRID_AVAILABLE:", adapter._HYBRID_AVAILABLE)

print("S1 generate function:", getattr(adapter, "s1_pqc_generate_keypair", None))

try:
    pub, state = adapter.client_generate_key_share("PQC")
    print("ADAPTER PQC KEY GENERATION: PASS")
    print("Public key length:", len(pub))
except Exception as exc:
    print("ADAPTER PQC KEY GENERATION: FAIL")
    print(type(exc).__name__ + ":", exc)
