// Replacements for libsecp256k1's default callbacks (USE_EXTERNAL_DEFAULT_CALLBACKS).
// The upstream defaults print to stderr and abort(), which is not available
// on bare-metal targets.
#include "py/runtime.h"

#ifndef MP_ERROR_TEXT
#define MP_ERROR_TEXT(x) (x)
#endif

// Illegal argument. The library contract is that the failing call returns 0
// afterwards, and the bindings turn that into ValueError. Do nothing here.
void secp256k1_default_illegal_callback_fn(const char *str, void *data) {
    (void)str;
    (void)data;
}

// Internal consistency check failed. The library requires that this callback
// does not return: continuing could produce wrong signatures or keys. Raise
// instead of returning. The context is statically allocated and the library
// holds no locks or heap memory, so unwinding past it leaves nothing to clean.
void secp256k1_default_error_callback_fn(const char *str, void *data) {
    (void)str;
    (void)data;
    mp_raise_msg(&mp_type_RuntimeError, MP_ERROR_TEXT("libsecp256k1 internal error"));
}
