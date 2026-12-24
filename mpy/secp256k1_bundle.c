// libsecp256k1 as a single translation unit for MicroPython builds.
//
// The library configuration lives here, not in CFLAGS_USERMOD, so it does
// not leak into the rest of the firmware.

/******************************* config *******************************/

// ECDH is deliberately not enabled: the bindings in libsecp256k1.c do not
// expose it, so it would only add unused code to the firmware. To use it,
// add a binding first, then define ENABLE_MODULE_ECDH 1 here.
#define ENABLE_MODULE_RECOVERY 1
#define ENABLE_MODULE_EXTRAKEYS 1
#define ENABLE_MODULE_SCHNORRSIG 1

// Verification table (secp256k1_pre_g): 2^(ECMULT_WINDOW_SIZE-2) points.
#define ECMULT_WINDOW_SIZE 4

// Signing table: COMB_BLOCKS=11, COMB_TEETH=6 is the 22 kB table
// (ECMULT_GEN_KB=22 in upstream build systems).
#define COMB_BLOCKS 11
#define COMB_TEETH 6

// Default callbacks are defined in config/ext_callbacks.c.
#define USE_EXTERNAL_DEFAULT_CALLBACKS 1

/*************************** allocator ********************************/

// Only secp256k1_context_create/clone/destroy allocate. The bindings use a
// preallocated context, but redirect to the GC heap in case they are used.
// System headers must come first so their prototypes are not rewritten.
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#include "py/mpconfig.h"
#include "py/misc.h"
#include "py/mpstate.h"

#if MICROPY_ENABLE_GC
#include "py/gc.h"
#undef malloc
#undef free
#undef realloc
#define malloc(b) gc_alloc((b), false)
#define free gc_free
#define realloc(ptr, n) gc_realloc(ptr, n, true)
#endif

/**************************** library *********************************/

#include "../secp256k1/src/secp256k1.c"
#include "../secp256k1/src/precomputed_ecmult.c"
#include "../secp256k1/src/precomputed_ecmult_gen.c"
