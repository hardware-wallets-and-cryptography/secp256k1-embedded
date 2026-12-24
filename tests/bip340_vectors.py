# Run the official BIP340 test vectors against the secp256k1 module.
# Usage: micropython tests/bip340_vectors.py PATH/TO/test-vectors.csv
# CSV: https://raw.githubusercontent.com/bitcoin/bips/master/bip-0340/test-vectors.csv
# (sha256 34c9d1d9c3a88d524bc80778540dc43f8306ec249a7485293063c376db851c2d on 2026-12-21)
# Vectors with messages that are not 32 bytes are skipped: the bindings only take 32.
import sys
import secp256k1 as s
from binascii import unhexlify as u
ok = fail = skip = 0
with open(sys.argv[1] if len(sys.argv) > 1 else "test-vectors.csv") as f:
    lines = f.read().strip().split("\n")[1:]
for line in lines:
    idx, sk, pk, aux, msg, sig, res, *_ = line.split(",")
    msg = u(msg); sig = u(sig); want = res == "TRUE"
    if len(msg) != 32:
        skip += 1; print(idx, "SKIP msg len", len(msg)); continue
    r = []
    if sk:
        got = s.schnorrsig_sign(msg, u(sk), None, u(aux))
        r.append(("sign", got == sig))
    try:
        xo = s.xonly_pubkey_from_pubkey(s.ec_pubkey_parse(b"\x02" + u(pk)))[0]
        v = s.schnorrsig_verify(sig, msg, xo)
    except ValueError:
        v = False  # public key not on curve
    r.append(("verify", v == want))
    good = all(x[1] for x in r)
    ok += good; fail += not good
    print(idx, "OK" if good else "FAIL", r)
print("passed %d failed %d skipped %d" % (ok, fail, skip))
