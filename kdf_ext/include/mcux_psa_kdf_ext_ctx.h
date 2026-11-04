/*
 * Copyright 2026 NXP
 * SPDX-License-Identifier: BSD-3-Clause
 *
 * Context type for the vendor key-derivation extension (kdf_ext).
 *
 * Included from psa/crypto_driver_contexts_key_derivation.h (mbedtls3x and
 * the TF-M interface mirror) under PSA_CRYPTO_DRIVER_VENDOR_KDF, at a point
 * where the full PSA key-derivation API is not yet declared. It becomes the
 * kdf_ext member of psa_driver_key_derivation_context_t, so the generic
 * psa_key_derivation_s structure needs no vendor fields.
 */

#ifndef MCUX_PSA_KDF_EXT_CTX_H
#define MCUX_PSA_KDF_EXT_CTX_H

#include <stdint.h>

#if defined(PSA_CRYPTO_DRIVER_SGI_NBU)
#include "mcux_psa_sgi_ble_kdf.h"
#endif /* PSA_CRYPTO_DRIVER_SGI_NBU */

#ifdef __cplusplus
extern "C" {
#endif

/* Size in bytes of the staging buffer for inputs supplied before the first
 * secret (sandbox "buffer -> setup -> replay" model). Each record takes a
 * 4-byte header plus the data padded to 4 bytes, plus 8 bytes for a key
 * input. 64 bytes hold one BLE F5 INFO (50 bytes). Must be a multiple of 4. */
#ifndef MCUX_PSA_KDF_EXT_INPUT_BUFFER_SIZE
#define MCUX_PSA_KDF_EXT_INPUT_BUFFER_SIZE 64u
#endif

/*! @brief Per-driver state of the registered vendor KDF drivers. */
typedef union {
    unsigned dummy; /*!< Keeps the union non-empty. */
#if defined(PSA_CRYPTO_DRIVER_SGI_NBU)
    mcux_psa_sgi_ble_kdf_operation_t sgi_ble_kdf; /*!< SGI BLE F5 / ESK. */
#endif /* PSA_CRYPTO_DRIVER_SGI_NBU */
} mcux_psa_kdf_ext_drv_ctx_t;

/*! @brief kdf_ext bookkeeping plus the vendor driver state. */
typedef struct {
    unsigned int setup : 1; /*!< Driver setup done (first secret seen). */
    uint16_t input_len;     /*!< Bytes used in input[]. */
    uint32_t input[MCUX_PSA_KDF_EXT_INPUT_BUFFER_SIZE / 4u]; /*!< Staged inputs. */
    mcux_psa_kdf_ext_drv_ctx_t drv; /*!< Vendor driver state. */
} mcux_psa_kdf_ext_ctx_t;

#ifdef __cplusplus
}
#endif

#endif /* MCUX_PSA_KDF_EXT_CTX_H */
