/*
 * Copyright 2026 NXP
 * SPDX-License-Identifier: BSD-3-Clause
 */

/*
 * @file  psa_crypto_driver_wrappers_kdf.c
 * @brief PSA key-derivation driver-wrapper dispatch (standard PSA naming).
 *
 * Concentrates every vendor-specific key-derivation decision in one place so
 * the PSA core stays free of NXP driver coupling, following the PSA
 * driver-wrapper dispatch model. The PSA core calls the standard
 * psa_driver_wrapper_key_derivation_* entry points; the SGI driver dispatch
 * lives under them here.
 *
 * The prototypes match the upstream/ proposed sandbox psa-api-sandbox-oberon dispatch
 * layer (dispatch/psa_crypto_driver_wrappers.h) so this file can converge onto
 * the common wrapper set without a second interface change.
 *
 * Registered vendor KDF drivers:
 *   - SGI BLE KDF opaque driver: PSA_ALG_BLE_F5, PSA_ALG_BLE_NXP_ESK.
 *
 * The SGI BLE vendor KDFs implement setup / input_bytes / input_key /
 * output_bytes / abort. _input_key is dispatched because the BLE Advanced
 * Secure Mode flow requires the derivation secret (the LTK) to be supplied as
 * a key object rather than plaintext bytes; the driver decides which key
 * locations it accepts. The remaining entry points (_set_capacity,
 * _input_integer, _output_key, _verify_key) exist for sandbox signature parity
 * and return PSA_ERROR_NOT_SUPPORTED for the registered vendor algorithms.
 *
 * To register another vendor KDF driver, extend the predicate and each of the
 * dispatch statements below; no change to the PSA core is required.
 */

/* Access the MBEDTLS_PRIVATE() members of the PSA operation objects. */
#ifndef MBEDTLS_ALLOW_PRIVATE_ACCESS
#define MBEDTLS_ALLOW_PRIVATE_ACCESS
#endif

#include <string.h>

#include "psa/crypto.h"
#include "psa_crypto_driver_wrappers_kdf.h"

#if defined(PSA_CRYPTO_DRIVER_SGI_NBU)
#include "mcux_psa_sgi_ble_kdf.h"
#endif /* PSA_CRYPTO_DRIVER_SGI_NBU */

int psa_driver_wrapper_key_derivation_is_vendor_alg(psa_algorithm_t alg)
{
#if defined(PSA_CRYPTO_DRIVER_SGI_NBU)
    if (MCUX_PSA_SGI_IS_BLE_KDF_ALG(alg)) {
        return 1;
    }
#else
    (void) alg;
#endif /* PSA_CRYPTO_DRIVER_SGI_NBU */
    return 0;
}

psa_status_t psa_driver_wrapper_key_derivation_setup(
    psa_key_derivation_operation_t *operation,
    const psa_key_attributes_t *key_attributes,
    psa_algorithm_t alg)
{
    /* key_attributes is accepted for sandbox parity; the SGI BLE vendor KDFs
     * are keyed by their input steps, not by a key object at setup time. */
    (void) key_attributes;

#if defined(PSA_CRYPTO_DRIVER_SGI_NBU)
    if (MCUX_PSA_SGI_IS_BLE_KDF_ALG(alg)) {
        psa_status_t status;

        /* The wrapper owns the driver-context union member and the capacity
         * policy for its algorithms; the PSA core sees only neutral calls. */
        (void) memset(&operation->ctx.kdf_ext.drv, 0,
                     sizeof(operation->ctx.kdf_ext.drv));
        status = mcux_psa_sgi_ble_kdf_setup(&operation->ctx.kdf_ext.drv.sgi_ble_kdf, alg);
        if (status == PSA_SUCCESS) {
            /* Upper bound on derivable output: F5 yields MacKey||LTK
             * (32 bytes), ESK yields SK (16 bytes). The exact per-alg limit is
             * enforced by the driver output_bytes entry point. */
            operation->capacity = 2u * SGI_BLE_KEY_SIZE;
        }
        return status;
    }
#else
    (void) operation;
    (void) alg;
#endif /* PSA_CRYPTO_DRIVER_SGI_NBU */
    return PSA_ERROR_NOT_SUPPORTED;
}

psa_status_t psa_driver_wrapper_key_derivation_set_capacity(
    psa_key_derivation_operation_t *operation,
    size_t capacity)
{
    /* Sandbox-parity stub: the SGI BLE vendor KDFs fix their own output policy
     * at setup time; no externally set capacity is honored. */
    (void) operation;
    (void) capacity;
    return PSA_ERROR_NOT_SUPPORTED;
}

psa_status_t psa_driver_wrapper_key_derivation_input_bytes(
    psa_key_derivation_operation_t *operation,
    psa_key_derivation_step_t step,
    const uint8_t *data,
    size_t data_length)
{
#if defined(PSA_CRYPTO_DRIVER_SGI_NBU)
    if (MCUX_PSA_SGI_IS_BLE_KDF_ALG(operation->alg)) {
        return mcux_psa_sgi_ble_kdf_input_bytes(&operation->ctx.kdf_ext.drv.sgi_ble_kdf,
                                                step, data, data_length);
    }
#else
    (void) operation;
    (void) step;
    (void) data;
    (void) data_length;
#endif /* PSA_CRYPTO_DRIVER_SGI_NBU */
    return PSA_ERROR_BAD_STATE;
}

psa_status_t psa_driver_wrapper_key_derivation_input_key(
    psa_key_derivation_operation_t *operation,
    psa_key_derivation_step_t step,
    const psa_key_attributes_t *key_attributes,
    const uint8_t *key,
    size_t key_length)
{
#if defined(PSA_CRYPTO_DRIVER_SGI_NBU)
    if (MCUX_PSA_SGI_IS_BLE_KDF_ALG(operation->alg)) {
        /* The driver, not the core, decides which key locations are acceptable
         * as a derivation secret; see mcux_psa_sgi_ble_kdf_input_key(). This is
         * what lets an opaque LTK feed the ESK derivation without the caller
         * ever holding it in plaintext. */
        return mcux_psa_sgi_ble_kdf_input_key(&operation->ctx.kdf_ext.drv.sgi_ble_kdf,
                                              step, key_attributes,
                                              key, key_length);
    }
#else
    (void) operation;
    (void) step;
    (void) key_attributes;
    (void) key;
    (void) key_length;
#endif /* PSA_CRYPTO_DRIVER_SGI_NBU */
    return PSA_ERROR_BAD_STATE;
}

psa_status_t psa_driver_wrapper_key_derivation_input_integer(
    psa_key_derivation_operation_t *operation,
    psa_key_derivation_step_t step,
    uint64_t value)
{
    /* Sandbox-parity stub: the SGI BLE vendor KDFs take no integer input. */
    (void) operation;
    (void) step;
    (void) value;
    return PSA_ERROR_NOT_SUPPORTED;
}

psa_status_t psa_driver_wrapper_key_derivation_output_bytes(
    psa_key_derivation_operation_t *operation,
    uint8_t *output,
    size_t output_length)
{
#if defined(PSA_CRYPTO_DRIVER_SGI_NBU)
    if (MCUX_PSA_SGI_IS_BLE_KDF_ALG(operation->alg)) {
        return mcux_psa_sgi_ble_kdf_output_bytes(&operation->ctx.kdf_ext.drv.sgi_ble_kdf,
                                                 output, output_length);
    }
#else
    (void) operation;
    (void) output;
    (void) output_length;
#endif /* PSA_CRYPTO_DRIVER_SGI_NBU */
    return PSA_ERROR_BAD_STATE;
}

psa_status_t psa_driver_wrapper_key_derivation_output_key(
    psa_key_derivation_operation_t *operation,
    const psa_key_attributes_t *key_attributes,
    uint8_t *key,
    size_t key_size,
    size_t *key_length)
{
    /* Sandbox-parity stub: no opaque key-object output path is wired for the
     * SGI BLE vendor KDFs yet (DUK/NBU blob export paths are separate). */
    (void) operation;
    (void) key_attributes;
    (void) key;
    (void) key_size;
    (void) key_length;
    return PSA_ERROR_NOT_SUPPORTED;
}

psa_status_t psa_driver_wrapper_key_derivation_verify_key(
    psa_key_derivation_operation_t *operation,
    const psa_key_attributes_t *key_attributes,
    const uint8_t *key,
    size_t key_length)
{
    /* Sandbox-parity stub: not used by the SGI BLE vendor KDFs. */
    (void) operation;
    (void) key_attributes;
    (void) key;
    (void) key_length;
    return PSA_ERROR_NOT_SUPPORTED;
}

psa_status_t psa_driver_wrapper_key_derivation_abort(
    psa_key_derivation_operation_t *operation)
{
#if defined(PSA_CRYPTO_DRIVER_SGI_NBU)
    if (MCUX_PSA_SGI_IS_BLE_KDF_ALG(operation->alg)) {
        return mcux_psa_sgi_ble_kdf_abort(&operation->ctx.kdf_ext.drv.sgi_ble_kdf);
    }
#else
    (void) operation;
#endif /* PSA_CRYPTO_DRIVER_SGI_NBU */
    return PSA_ERROR_BAD_STATE;
}
