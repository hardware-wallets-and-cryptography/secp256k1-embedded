SECP256K1_MODULE_DIR := $(USERMOD_DIR)

# libsecp256k1 (single translation unit, configured in the file itself)
SRC_USERMOD += $(SECP256K1_MODULE_DIR)/mpy/secp256k1_bundle.c
SRC_USERMOD += $(SECP256K1_MODULE_DIR)/mpy/config/ext_callbacks.c
# MicroPython bindings
SRC_USERMOD += $(SECP256K1_MODULE_DIR)/mpy/libsecp256k1.c

# Public headers for the bindings (#include "include/secp256k1.h")
CFLAGS_USERMOD += -I$(SECP256K1_MODULE_DIR)/secp256k1 -Wno-unused-function
