/*
 * Copyright 2026 NXP
 * SPDX-License-Identifier: BSD-3-Clause
 *
 * Renames the PSA key-derivation entry points of the PSA core, inside the
 * core's psa_crypto.c only (middleware/mbedtls3x/library/psa_crypto.c or
 * middleware/mbedtls/tf-psa-crypto/core/psa_crypto.c), so that kdf_ext can
 * provide the public psa_key_derivation_* functions instead. kdf_ext handles
 * the vendor key-derivation algorithms itself (via the
 * psa_driver_wrapper_key_derivation_* dispatch) and forwards every other
 * algorithm to these renamed, otherwise unmodified core implementations.
 *
 * Must be included by psa_crypto.c right before its key-derivation section
 * and nowhere else except mcux_psa_kdf_ext.c (for the prototypes).
 */

#ifndef MCUX_PSA_KDF_EXT_CORE_RENAME_H
#define MCUX_PSA_KDF_EXT_CORE_RENAME_H

#include "psa/crypto.h"
#include "psa_crypto_core.h"

/* The deprecated psa_key_derivation_output_key_ext() and its
 * psa_key_production_parameters_t only exist in the Mbed TLS 3.x PSA core;
 * TF-PSA-Crypto 1.x removed both. PSA_KEY_PRODUCTION_PARAMETERS_INIT is
 * defined exactly when the type is. */
#if defined(PSA_KEY_PRODUCTION_PARAMETERS_INIT) && !defined(__cplusplus)
#define MCUX_PSA_KDF_EXT_HAVE_OUTPUT_KEY_EXT
#endif

/* The rename is only applied inside the PSA core translation unit, which
 * defines MCUX_PSA_KDF_EXT_CORE_TU before including this header. kdf_ext
 * itself needs the prototypes below but must keep the public names.
 *
 * In the TF-M secure build (MBEDTLS_PSA_CRYPTO_SPM), crypto_platform.h pulls
 * in TF-M's crypto_spe.h, which already maps most psa_key_derivation_* names
 * to their PSA_FUNCTION_NAME() (tfpsacrypto__*) forms. The core
 * implementations must still get the mbedtls_psa_core_* names here, so drop
 * any earlier mapping first. kdf_ext's own public definitions keep the
 * crypto_spe.h mapping because kdf_ext does not define MCUX_PSA_KDF_EXT_CORE_TU. */
#if defined(MCUX_PSA_KDF_EXT_CORE_TU)
#undef psa_key_derivation_setup
#undef psa_key_derivation_input_bytes
#undef psa_key_derivation_input_integer
#undef psa_key_derivation_input_key
#undef psa_key_derivation_output_bytes
#undef psa_key_derivation_output_key
#undef psa_key_derivation_output_key_ext
#undef psa_key_derivation_output_key_custom
#undef psa_key_derivation_abort
#define psa_key_derivation_setup             mbedtls_psa_core_key_derivation_setup
#define psa_key_derivation_input_bytes       mbedtls_psa_core_key_derivation_input_bytes
#define psa_key_derivation_input_integer     mbedtls_psa_core_key_derivation_input_integer
#define psa_key_derivation_input_key         mbedtls_psa_core_key_derivation_input_key
#define psa_key_derivation_output_bytes      mbedtls_psa_core_key_derivation_output_bytes
#define psa_key_derivation_output_key        mbedtls_psa_core_key_derivation_output_key
#if defined(MCUX_PSA_KDF_EXT_HAVE_OUTPUT_KEY_EXT)
#define psa_key_derivation_output_key_ext    mbedtls_psa_core_key_derivation_output_key_ext
#endif
#define psa_key_derivation_output_key_custom mbedtls_psa_core_key_derivation_output_key_custom
#define psa_key_derivation_abort             mbedtls_psa_core_key_derivation_abort
#endif /* MCUX_PSA_KDF_EXT_CORE_TU */

#ifdef __cplusplus
extern "C" {
#endif

psa_status_t mbedtls_psa_core_key_derivation_setup(
    psa_key_derivation_operation_t *operation,
    psa_algorithm_t alg);
psa_status_t mbedtls_psa_core_key_derivation_input_bytes(
    psa_key_derivation_operation_t *operation,
    psa_key_derivation_step_t step,
    const uint8_t *data,
    size_t data_length);
psa_status_t mbedtls_psa_core_key_derivation_input_integer(
    psa_key_derivation_operation_t *operation,
    psa_key_derivation_step_t step,
    uint64_t value);
psa_status_t mbedtls_psa_core_key_derivation_input_key(
    psa_key_derivation_operation_t *operation,
    psa_key_derivation_step_t step,
    mbedtls_svc_key_id_t key);
psa_status_t mbedtls_psa_core_key_derivation_output_bytes(
    psa_key_derivation_operation_t *operation,
    uint8_t *output,
    size_t output_length);
psa_status_t mbedtls_psa_core_key_derivation_output_key(
    const psa_key_attributes_t *attributes,
    psa_key_derivation_operation_t *operation,
    mbedtls_svc_key_id_t *key);
#if defined(MCUX_PSA_KDF_EXT_HAVE_OUTPUT_KEY_EXT)
psa_status_t mbedtls_psa_core_key_derivation_output_key_ext(
    const psa_key_attributes_t *attributes,
    psa_key_derivation_operation_t *operation,
    const psa_key_production_parameters_t *params,
    size_t params_data_length,
    mbedtls_svc_key_id_t *key);
#endif /* MCUX_PSA_KDF_EXT_HAVE_OUTPUT_KEY_EXT */
psa_status_t mbedtls_psa_core_key_derivation_output_key_custom(
    const psa_key_attributes_t *attributes,
    psa_key_derivation_operation_t *operation,
    const psa_custom_key_parameters_t *custom,
    const uint8_t *custom_data,
    size_t custom_data_length,
    mbedtls_svc_key_id_t *key);
psa_status_t mbedtls_psa_core_key_derivation_abort(
    psa_key_derivation_operation_t *operation);

/* NXP: forwarders to psa_crypto.c's private, static key-slot helpers, with
 * external linkage and an "mcux_psa_core_" prefix, defined in psa_crypto.c.
 * Same names and signatures as the pake_ext layer uses, so both extensions
 * share one forwarder set: psa_crypto.c defines it exactly once, under
 * "PSA_USE_MCUX_SPAKE2P_DRIVER || PSA_CRYPTO_DRIVER_VENDOR_KDF", and a
 * duplicate declaration here and in mcux_psa_pake_ext_core_rename.h is
 * harmless.
 *   - get_and_lock_key_slot_with_policy: lets a vendor KDF take its secret
 *     from a key in a vendor (opaque) location; the vendor driver, not the
 *     core, decides which locations it accepts.
 *   - start/finish/fail_key_creation: psa_key_derivation_output_key() for
 *     vendor KDFs. */
psa_status_t mcux_psa_core_get_and_lock_key_slot_with_policy(
    mbedtls_svc_key_id_t key,
    psa_key_slot_t **p_slot,
    psa_key_usage_t usage,
    psa_algorithm_t alg);
psa_status_t mcux_psa_core_start_key_creation(
    const psa_key_attributes_t *attributes,
    psa_key_slot_t **p_slot);
psa_status_t mcux_psa_core_finish_key_creation(
    psa_key_slot_t *slot,
    mbedtls_svc_key_id_t *key);
void mcux_psa_core_fail_key_creation(psa_key_slot_t *slot);

#ifdef __cplusplus
}
#endif

#endif /* MCUX_PSA_KDF_EXT_CORE_RENAME_H */
