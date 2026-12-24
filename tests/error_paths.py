# Error-path checks for the secp256k1 module: argument validation, in-place
# tweaks, the nonce callback rule and failure behaviour.
# Usage: micropython tests/error_paths.py
# Prints one line per failed check and exits with status 1 if any failed.
import sys
import secp256k1 as s

N = 0xFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFEBAAEDCE6AF48A03BBFD25E8CD0364141
N32 = N.to_bytes(32, 'big')
ZERO32 = b'\x00' * 32
SK = bytes(range(1, 33))
MSG = b'\x11' * 32
PUB = s.ec_pubkey_create(SK)
SIG = s.ecdsa_sign(MSG, SK)
TWEAK = b'\x33' * 32

failed = 0

def fail(name, why):
    global failed
    failed += 1
    print("FAIL", name, why)

def raises(name, exc, fn):
    try:
        fn()
    except exc:
        return
    except Exception as e:
        fail(name, "raised %s, want %s" % (type(e).__name__, exc.__name__))
        return
    fail(name, "no error, want %s" % exc.__name__)

def check(name, cond):
    if not cond:
        fail(name, "condition false")

# --- in-place tweaks need a writable buffer ---
for name in ("ec_privkey_tweak_add", "ec_privkey_tweak_mul"):
    raises(name + ".bytes", TypeError, lambda: getattr(s, name)(SK, TWEAK))
for name in ("ec_pubkey_tweak_add", "ec_pubkey_tweak_mul"):
    raises(name + ".bytes", TypeError, lambda: getattr(s, name)(PUB, TWEAK))

# a rejected bytes argument is not modified, and bytearray still works
k = bytearray(SK)
s.ec_privkey_tweak_add(k, TWEAK)
check("privkey_tweak_add.bytearray_changed", bytes(k) != SK)
check("privkey_tweak_add.matches_add", bytes(k) == s.ec_privkey_add(SK, TWEAK))

# --- tweak failures: ValueError, private key zeroed, public key unchanged ---
k = bytearray(SK)
raises("privkey_tweak_add.tweak_N", ValueError, lambda: s.ec_privkey_tweak_add(k, N32))
check("privkey_tweak_add.zeroed", bytes(k) == ZERO32)

k = bytearray(b'\x00' * 31 + b'\x01')
neg_one = (N - 1).to_bytes(32, 'big')
raises("privkey_tweak_add.zero_result", ValueError, lambda: s.ec_privkey_tweak_add(k, neg_one))
check("privkey_tweak_add.zero_result_zeroed", bytes(k) == ZERO32)

k = bytearray(SK)
raises("privkey_tweak_mul.tweak_zero", ValueError, lambda: s.ec_privkey_tweak_mul(k, ZERO32))
check("privkey_tweak_mul.zeroed", bytes(k) == ZERO32)

raises("privkey_add.tweak_N", ValueError, lambda: s.ec_privkey_add(SK, N32))
raises("pubkey_add.tweak_N", ValueError, lambda: s.ec_pubkey_add(PUB, N32))

for name, bad in (("ec_pubkey_tweak_add", N32), ("ec_pubkey_tweak_mul", ZERO32)):
    p = bytearray(PUB)
    raises(name + ".bad_tweak", ValueError, lambda: getattr(s, name)(p, bad))
    check(name + ".unchanged", bytes(p) == PUB)

# --- sign functions: callback, data, argument count ---
for name in ("ecdsa_sign", "ecdsa_sign_recoverable", "schnorrsig_sign"):
    f = getattr(s, name)
    raises(name + ".callback", NotImplementedError, lambda: f(MSG, SK, lambda *a: None))
    raises(name + ".callback_data", NotImplementedError, lambda: f(MSG, SK, lambda *a: None, MSG))
    raises(name + ".data_short", ValueError, lambda: f(MSG, SK, None, b'\x00' * 31))
    raises(name + ".data_long", ValueError, lambda: f(MSG, SK, None, b'\x00' * 33))
    raises(name + ".too_many_args", TypeError, lambda: f(MSG, SK, None, MSG, 1))
    raises(name + ".one_arg", TypeError, lambda: f(MSG))
    raises(name + ".msg_short", ValueError, lambda: f(MSG[:31], SK))
    raises(name + ".key_short", ValueError, lambda: f(MSG, SK[:31]))
    check(name + ".none_none", f(MSG, SK, None, None) == f(MSG, SK))
raises("ecdsa_sign.key_zero", ValueError, lambda: s.ecdsa_sign(MSG, ZERO32))
raises("ecdsa_sign.key_N", ValueError, lambda: s.ecdsa_sign(MSG, N32))
raises("schnorrsig_sign.key_zero", ValueError, lambda: s.schnorrsig_sign(MSG, ZERO32))
raises("schnorrsig_sign.len_64", ValueError, lambda: s.schnorrsig_sign(MSG, SK + SK))
raises("ecdsa_sign.msg_not_buffer", TypeError, lambda: s.ecdsa_sign(1, SK))

# --- nonce_function_default ---
check("nonce.default_vs_rfc6979", s.nonce_function_default(MSG, SK) == s.nonce_function_rfc6979(MSG, SK))
raises("nonce.msg_short", ValueError, lambda: s.nonce_function_default(MSG[:31], SK))
raises("nonce.key_short", ValueError, lambda: s.nonce_function_default(MSG, SK[:31]))
raises("nonce.algo_short", ValueError, lambda: s.nonce_function_default(MSG, SK, b'\x00' * 15))
raises("nonce.algo_long", ValueError, lambda: s.nonce_function_default(MSG, SK, b'\x00' * 17))
raises("nonce.data_short", ValueError, lambda: s.nonce_function_default(MSG, SK, None, b'\x00' * 31))
raises("nonce.attempt_negative", ValueError, lambda: s.nonce_function_default(MSG, SK, None, None, -1))
raises("nonce.too_many_args", TypeError, lambda: s.nonce_function_default(MSG, SK, None, None, 0, 0))
check("nonce.algo16_used", s.nonce_function_default(MSG, SK, b'\x01' * 16) != s.nonce_function_default(MSG, SK))
check("nonce.data_used", s.nonce_function_default(MSG, SK, None, MSG) != s.nonce_function_default(MSG, SK))

# --- lengths and invalid values ---
raises("pubkey_create.short", ValueError, lambda: s.ec_pubkey_create(SK[:31]))
raises("pubkey_create.zero", ValueError, lambda: s.ec_pubkey_create(ZERO32))
raises("pubkey_parse.len", ValueError, lambda: s.ec_pubkey_parse(b'\x02' * 32))
raises("pubkey_parse.prefix33", ValueError, lambda: s.ec_pubkey_parse(b'\x04' + b'\x01' * 32))
raises("pubkey_parse.prefix65", ValueError, lambda: s.ec_pubkey_parse(b'\x02' + b'\x01' * 64))
raises("pubkey_serialize.len", ValueError, lambda: s.ec_pubkey_serialize(PUB[:63]))
raises("pubkey_serialize.flag", ValueError, lambda: s.ec_pubkey_serialize(PUB, 0))
raises("pubkey_serialize.zero_blob", ValueError, lambda: s.ec_pubkey_serialize(b'\x00' * 64))
raises("sig_parse_compact.len", ValueError, lambda: s.ecdsa_signature_parse_compact(b'\x01' * 63))
raises("sig_parse_der.bad", ValueError, lambda: s.ecdsa_signature_parse_der(b'\x30\x00'))
raises("sig_serialize_der.len", ValueError, lambda: s.ecdsa_signature_serialize_der(SIG[:63]))
raises("sig_serialize_compact.len", ValueError, lambda: s.ecdsa_signature_serialize_compact(SIG[:63]))
raises("sig_normalize.len", ValueError, lambda: s.ecdsa_signature_normalize(SIG[:63]))
raises("verify.sig_len", ValueError, lambda: s.ecdsa_verify(SIG[:63], MSG, PUB))
raises("verify.msg_len", ValueError, lambda: s.ecdsa_verify(SIG, MSG[:31], PUB))
raises("verify.pub_len", ValueError, lambda: s.ecdsa_verify(SIG, MSG, PUB[:63]))
raises("seckey_verify.len", ValueError, lambda: s.ec_seckey_verify(SK[:31]))
raises("privkey_negate.len", ValueError, lambda: s.ec_privkey_negate(SK[:31]))
raises("pubkey_negate.len", ValueError, lambda: s.ec_pubkey_negate(PUB[:63]))
raises("pubkey_combine.one", TypeError, lambda: s.ec_pubkey_combine(PUB))
raises("pubkey_combine.len", ValueError, lambda: s.ec_pubkey_combine(PUB, PUB[:63]))
raises("pubkey_combine.cancel", ValueError, lambda: s.ec_pubkey_combine(PUB, s.ec_pubkey_negate(PUB)))
raises("context_randomize.len", ValueError, lambda: s.context_randomize(b'\x01' * 31))
raises("xonly.len", ValueError, lambda: s.xonly_pubkey_from_pubkey(PUB[:63]))
raises("keypair.len", ValueError, lambda: s.keypair_create(SK[:31]))
raises("keypair.zero", ValueError, lambda: s.keypair_create(ZERO32))
xo = s.xonly_pubkey_from_pubkey(PUB)[0]
raises("schnorr_verify.sig_len", ValueError, lambda: s.schnorrsig_verify(b'\x00' * 63, MSG, xo))
raises("schnorr_verify.msg_len", ValueError, lambda: s.schnorrsig_verify(b'\x00' * 64, MSG[:31], xo))
raises("schnorr_verify.pub_len", ValueError, lambda: s.schnorrsig_verify(b'\x00' * 64, MSG, xo[:63]))

# --- a failed call must leave the module usable ---
check("still_works", s.ecdsa_verify(s.ecdsa_sign(MSG, SK), MSG, PUB))

print("failed %d" % failed)
sys.exit(1 if failed else 0)
