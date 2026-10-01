/*
 * Copyright 2026 NXP
 * SPDX-License-Identifier: BSD-3-Clause
 *
 * NXP SPAKE2+ PAKE driver for the PSA Crypto Driver Interface, over the
 * sgi_pkc mcuxClSpake2p component. Reached through pake_ext/ (see its
 * README.md) until tf-psa-crypto supports the revised PAKE driver model
 * natively.
 *
 * Supported algorithms:
 *   PSA_ALG_SPAKE2P_MATTER                -> MCUXCLSPAKE2P_VARIANT_MATTER
 *   PSA_ALG_SPAKE2P_HMAC(PSA_ALG_SHA_256)  -> MCUXCLSPAKE2P_VARIANT_RFC9383_HMAC_SHA256
 *   PSA_ALG_SPAKE2P_CMAC(PSA_ALG_SHA_256)  -> MCUXCLSPAKE2P_VARIANT_RFC9383_CMAC_AES128
 *
 * The component's CCC Digital Key variant has no PSA algorithm identifier
 * and is therefore not reachable through this driver.
 *
 * This driver does not implement SPAKE2+ registration (deriving w0/w1/L from
 * a password); it consumes already-derived key material in the PSA SPAKE2+
 * key export format.
 */

#ifndef MCUX_PSA_SGI_SPAKE2P_H
#define MCUX_PSA_SGI_SPAKE2P_H

#include <psa/crypto_driver_common.h>

#include "mcux_psa_sgi_spake2p_ctx.h"
#include "mcuxClSpake2p_Functions.h"

#ifdef __cplusplus
extern "C" {
#endif

/*! @brief Set up a SPAKE2+ operation. Maps to mcuxClSpake2p_init.
 *
 * @param password SPAKE2+ key material (prover: w0 || w1, verifier: w0 ||
 *                  L), not a raw password.
 */
psa_status_t mcux_psa_spake2p_pake_setup(
    mcux_psa_spake2p_operation_t *operation,
    const psa_key_attributes_t *attributes,
    const uint8_t *password, size_t password_length,
    const psa_pake_cipher_suite_t *cipher_suite);

/*! @brief Confirm the protocol role. Validation only; makes no mcuxCl call. */
psa_status_t mcux_psa_spake2p_pake_set_role(
    mcux_psa_spake2p_operation_t *operation,
    psa_pake_role_t role);

/*! @brief Set the local participant identity. Maps to mcuxClSpake2p_setIdentity. */
psa_status_t mcux_psa_spake2p_pake_set_user(
    mcux_psa_spake2p_operation_t *operation,
    const uint8_t *user_id, size_t user_id_length);

/*! @brief Set the peer participant identity. Maps to mcuxClSpake2p_setIdentity. */
psa_status_t mcux_psa_spake2p_pake_set_peer(
    mcux_psa_spake2p_operation_t *operation,
    const uint8_t *peer_id, size_t peer_id_length);

/*! @brief Set the protocol context. Maps to mcuxClSpake2p_setContext. */
psa_status_t mcux_psa_spake2p_pake_set_context(
    mcux_psa_spake2p_operation_t *operation,
    const uint8_t *context, size_t context_length);

/*! @brief Produce the next protocol message (shareP/V, confirmP/V). */
psa_status_t mcux_psa_spake2p_pake_output(
    mcux_psa_spake2p_operation_t *operation,
    psa_pake_step_t step,
    uint8_t *output, size_t output_size, size_t *output_length);

/*! @brief Consume the next protocol message. A failed key confirmation is
 *  reported as PSA_ERROR_INVALID_SIGNATURE. */
psa_status_t mcux_psa_spake2p_pake_input(
    mcux_psa_spake2p_operation_t *operation,
    psa_pake_step_t step,
    const uint8_t *input, size_t input_length);

/*! @brief Export the shared secret. Maps to mcuxClSpake2p_getSharedKey. */
psa_status_t mcux_psa_spake2p_pake_get_shared_key(
    mcux_psa_spake2p_operation_t *operation,
    const psa_key_attributes_t *attributes,
    uint8_t *key_buffer, size_t key_buffer_size, size_t *key_buffer_length);

/*! @brief Import SPAKE2+ key material into a transparent key slot.
 *
 * Needed because the core's builtin import fallback only handles
 * unstructured key types, and SPAKE2+ key types are not unstructured.
 * Expected formats (P-256): key pair w0 || w1 (64 bytes), public key
 * w0 || L (97 bytes).
 *
 * @retval PSA_ERROR_NOT_SUPPORTED if the key type is not a P-256 SPAKE2+
 *         type, so the dispatch layer falls through to other drivers.
 */
psa_status_t mcux_psa_spake2p_import_key(
    const psa_key_attributes_t *attributes,
    const uint8_t *data, size_t data_length,
    uint8_t *key_buffer, size_t key_buffer_size, size_t *key_buffer_length,
    size_t *bits);

/* The generator always emits mcux_spake2p_transparent_import_key for this
 * entry point, regardless of the "names" JSON key. */
#define mcux_spake2p_transparent_import_key mcux_psa_spake2p_import_key

/*! @brief Release the operation. Maps to mcuxClSpake2p_abort. */
psa_status_t mcux_psa_spake2p_pake_abort(
    mcux_psa_spake2p_operation_t *operation);

#ifdef __cplusplus
}
#endif

#endif /* MCUX_PSA_SGI_SPAKE2P_H */
