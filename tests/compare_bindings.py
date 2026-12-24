# Deterministic dump of every secp256k1 binding shared by the old
# (secp256k1-zkp) and new (libsecp256k1 v0.8.0) modules.
# Run it on two MicroPython binaries and diff the output.
# Usage: micropython tests/compare_bindings.py [randomize]
#   randomize: call context_randomize first; output must not change.
# Expected old-vs-new differences (libsecp256k1 v0.2.0): *.schnorr_noaux
# (BIP340 zero aux) and ECDSA/nonce lines for message m3 = 0xff..ff (>= n).
import sys
import secp256k1 as s
from binascii import hexlify

def h(b): return hexlify(b).decode()
out = []
def p(k, v):
    if callable(v):
        try:
            v = v()
        except Exception as e:
            v = "ERR:" + type(e).__name__
    if isinstance(v, (bytes, bytearray)): v = h(v)
    out.append("%s: %s" % (k, v))

if len(sys.argv) > 1 and sys.argv[1] == "randomize":
    s.context_randomize(b'\x5a' * 32)

N = 0xFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFEBAAEDCE6AF48A03BBFD25E8CD0364141
keys = [b'\x00' * 31 + b'\x01', bytes(range(1, 33)), b'\x7f' * 32,
        (N - 1).to_bytes(32, 'big'), (N - 2).to_bytes(32, 'big')]
msgs = [b'\x00' * 32, b'\x11' * 32, bytes(range(32)), b'\xff' * 32]
aux = [b'\x00' * 32, b'\xa5' * 32, bytes(range(32, 64))]
tweaks = [b'\x00' * 31 + b'\x02', b'\x33' * 32]

for i, sk in enumerate(keys):
    t = "k%d" % i
    p(t + ".seckey_verify", s.ec_seckey_verify(sk))
    pub = s.ec_pubkey_create(sk)
    p(t + ".pub_raw", pub)
    c = s.ec_pubkey_serialize(pub)
    u = s.ec_pubkey_serialize(pub, s.EC_UNCOMPRESSED)
    p(t + ".pub_c", c); p(t + ".pub_u", u)
    p(t + ".parse_c", s.ec_pubkey_parse(c) == pub)
    p(t + ".parse_u", s.ec_pubkey_parse(u) == pub)
    p(t + ".neg_sk", s.ec_privkey_negate(sk))
    p(t + ".neg_pub", s.ec_pubkey_serialize(s.ec_pubkey_negate(pub)))
    for j, tw in enumerate(tweaks):
        tt = "%s.tw%d" % (t, j)
        p(tt + ".priv_add", lambda: s.ec_privkey_add(sk, tw))
        p(tt + ".pub_add", lambda: s.ec_pubkey_serialize(s.ec_pubkey_add(pub, tw)))
        def inplace(fn, src, ser=None):
            b = bytearray(src); fn(b, tw)
            return ser(b) if ser else b
        p(tt + ".priv_tweak_add", lambda: inplace(s.ec_privkey_tweak_add, sk))
        p(tt + ".priv_tweak_mul", lambda: inplace(s.ec_privkey_tweak_mul, sk))
        p(tt + ".pub_tweak_add", lambda: inplace(s.ec_pubkey_tweak_add, pub, s.ec_pubkey_serialize))
        p(tt + ".pub_tweak_mul", lambda: inplace(s.ec_pubkey_tweak_mul, pub, s.ec_pubkey_serialize))
    xo, parity = s.xonly_pubkey_from_pubkey(pub)
    p(t + ".xonly", xo); p(t + ".parity", parity)
    kp = s.keypair_create(sk)
    p(t + ".keypair", kp)
    for m, msg in enumerate(msgs):
        tm = "%s.m%d" % (t, m)
        sig = s.ecdsa_sign(msg, sk)
        p(tm + ".ecdsa_raw", sig)
        der = s.ecdsa_signature_serialize_der(sig)
        cmp_ = s.ecdsa_signature_serialize_compact(sig)
        p(tm + ".ecdsa_der", der); p(tm + ".ecdsa_compact", cmp_)
        p(tm + ".parse_der", s.ecdsa_signature_parse_der(der) == sig)
        p(tm + ".parse_compact", s.ecdsa_signature_parse_compact(cmp_) == sig)
        p(tm + ".normalize", s.ecdsa_signature_normalize(sig))
        p(tm + ".verify", s.ecdsa_verify(sig, msg, pub))
        p(tm + ".verify_bad", s.ecdsa_verify(sig, msgs[(m + 1) % len(msgs)], pub))
        for a, ad in enumerate(aux):
            p("%s.ecdsa_extra%d" % (tm, a), s.ecdsa_signature_serialize_compact(s.ecdsa_sign(msg, sk, None, ad)))
            p("%s.recov_extra%d" % (tm, a), s.ecdsa_sign_recoverable(msg, sk, None, ad))
        p(tm + ".recov", s.ecdsa_sign_recoverable(msg, sk))
        p(tm + ".nonce_default", s.nonce_function_default(msg, sk))
        p(tm + ".nonce_rfc6979", s.nonce_function_rfc6979(msg, sk))
        for a, ad in enumerate(aux):
            for src, key in (("sk", sk), ("kp", kp)):
                ss = s.schnorrsig_sign(msg, key, None, ad)
                p("%s.schnorr_aux%d_%s" % (tm, a, src), ss)
                p("%s.schnorr_aux%d_%s.verify" % (tm, a, src), s.schnorrsig_verify(ss, msg, xo))
        ss = s.schnorrsig_sign(msg, sk)
        p(tm + ".schnorr_noaux", ss)
        p(tm + ".schnorr_noaux.verify", s.schnorrsig_verify(ss, msg, xo))

pubs = [s.ec_pubkey_create(k) for k in keys[:3]]
p("combine2", s.ec_pubkey_serialize(s.ec_pubkey_combine(pubs[0], pubs[1])))
p("combine3", s.ec_pubkey_serialize(s.ec_pubkey_combine(*pubs)))

# error paths must still raise
for name, fn in (("seckey_zero", lambda: s.ec_pubkey_create(b'\x00' * 32)),
                 ("seckey_N", lambda: s.ec_pubkey_create(N.to_bytes(32, 'big'))),
                 ("pub_bad", lambda: s.ec_pubkey_parse(b'\x02' + b'\xff' * 32)),
                 ("der_bad", lambda: s.ecdsa_signature_parse_der(b'\x30\x00')),
                 ("cancel", lambda: s.ec_pubkey_combine(pubs[0], s.ec_pubkey_negate(pubs[0])))):
    try:
        fn(); p("err." + name, "no error")
    except Exception as e:
        p("err." + name, type(e).__name__)
p("seckey_verify_zero", s.ec_seckey_verify(b'\x00' * 32))
p("seckey_verify_N", s.ec_seckey_verify(N.to_bytes(32, 'big')))

for line in out: print(line)
print("lines:", len(out))
