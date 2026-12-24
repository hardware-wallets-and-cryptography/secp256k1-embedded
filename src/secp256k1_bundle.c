// a hack for Arduino build system: it only compiles sources under src/,
// so libsecp256k1 is built here as a single translation unit.

#define ENABLE_MODULE_ECDH 1
#define ENABLE_MODULE_RECOVERY 1

// Verification table (secp256k1_pre_g): 2^(ECMULT_WINDOW_SIZE-2) points.
#define ECMULT_WINDOW_SIZE 4

// Signing table: COMB_BLOCKS=11, COMB_TEETH=6 is the 22 kB table
// (ECMULT_GEN_KB=22 in upstream build systems).
#define COMB_BLOCKS 11
#define COMB_TEETH 6

#include "../secp256k1/src/secp256k1.c"
#include "../secp256k1/src/precomputed_ecmult.c"
#include "../secp256k1/src/precomputed_ecmult_gen.c"
