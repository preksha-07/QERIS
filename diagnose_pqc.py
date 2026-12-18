import sys
import traceback
from pathlib import Path

root = Path.cwd()
sys.path.insert(0, str(root))

import qeris
s1_path = str(root / "qeris" / "s1" / "qeris")
if s1_path not in qeris.__path__:
    qeris.__path__.append(s1_path)

print("S1 package path:", s1_path)

try:
    import qeris.session_crypto as sc
    print("IMPORT SUCCESS")
    print("Module:", sc.__file__)
    print("Algorithm:", sc.KEM_ALGORITHM)

    import oqs
    print("ML-KEM-512 enabled:", "ML-KEM-512" in oqs.get_enabled_kem_mechanisms())

    public_key, secret_key = sc.generate_keypair()
    ciphertext, server_secret = sc.encapsulate(public_key)
    client_secret = sc.decapsulate(ciphertext, secret_key)

    print("Key generation: PASS")
    print("Encapsulation: PASS")
    print("Decapsulation: PASS")
    print("Shared secrets match:", server_secret == client_secret)

except Exception:
    print("S1 CRYPTO IMPORT/TEST FAILED:")
    traceback.print_exc()
