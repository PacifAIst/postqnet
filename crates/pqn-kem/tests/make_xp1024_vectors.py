#!/usr/bin/env python3
# Copyright (c) 2026 Manuel Herrador Muñoz. All rights reserved.
# Licensed under the Business Source License 1.1 (BSL-1.1).
# See LICENSE file in the repository root for full terms.

"""Independent Python implementation of both suites (kyber-py, cryptography,
hashlib). Writes xp1024.json, which the Rust tests must reproduce, and checks
itself against the X-Wing draft vectors first.

    pip install kyber-py cryptography
    python3 make_xp1024_vectors.py
"""
import hashlib, json, pathlib
from cryptography.hazmat.primitives.asymmetric.x25519 import X25519PrivateKey, X25519PublicKey
from kyber_py.ml_kem import ML_KEM_768, ML_KEM_1024

here = pathlib.Path(__file__).parent
X1, X2, XWING = b"PQN-XP1024/0 expand", b"PQN-XP1024/0 combine", bytes.fromhex("5c2e2f2f5e5c")

def expand(kem, seed, label):
    e = hashlib.shake_256(seed + label).digest(96)
    ek, dk = kem.key_derive(e[:64])
    x = X25519PrivateKey.from_private_bytes(e[64:])
    return ek, dk, x, x.public_key().public_bytes_raw()

def encaps(kem, ek, px, m, ex):
    ss_m, ct_m = kem._encaps_internal(ek, m)
    e = X25519PrivateKey.from_private_bytes(ex)
    return ss_m, ct_m, e.exchange(X25519PublicKey.from_public_bytes(px)), e.public_key().public_bytes_raw()

for v in json.loads((here / "xwing-draft-11.json").read_text()):
    seed, es = bytes.fromhex(v["seed"]), bytes.fromhex(v["eseed"])
    ek, _, _, px = expand(ML_KEM_768, seed, b"")
    assert (ek + px).hex() == v["pk"]
    ss_m, ct_m, ss_x, ct_x = encaps(ML_KEM_768, ek, px, es[:32], es[32:])
    assert (ct_m + ct_x).hex() == v["ct"]
    assert hashlib.sha3_256(ss_m + ss_x + ct_x + px + XWING).hexdigest() == v["ss"]
print("X-Wing: this script reproduces the draft-11 vectors")

out = []
for i in range(3):
    seed = hashlib.sha3_256(b"PQN-XP1024 test seed %d" % i).digest()
    m, ex = hashlib.sha3_256(b"m %d" % i).digest(), hashlib.sha3_256(b"x %d" % i).digest()
    ek, _, _, px = expand(ML_KEM_1024, seed, X1)
    ss_m, ct_m, ss_x, ct_x = encaps(ML_KEM_1024, ek, px, m, ex)
    ss = hashlib.sha3_256(ss_m + ss_x + ct_m + ct_x + ek + px + X2).digest()
    out.append(dict(seed=seed.hex(), pk=(ek + px).hex(), ct=(ct_m + ct_x).hex(), ss=ss.hex()))
license_ = json.loads((here / "xp1024.json").read_text(encoding="utf-8"))["_license"]
(here / "xp1024.json").write_text(json.dumps({"_license": license_, "vectors": out}, indent=1, ensure_ascii=False) + "\n", encoding="utf-8")
print("PQN-XP1024: wrote", len(out), "vectors")
