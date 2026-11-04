/*
 * Copyright 2026 NXP
 * SPDX-License-Identifier: BSD-3-Clause
 */

#ifndef PSA_CRYPTO_DRIVER_WRAPPERS_KDF_H
#define PSA_CRYPTO_DRIVER_WRAPPERS_KDF_H

/*
 * @file  psa_crypto_driver_wrappers_kdf.h
 * @brief PSA key-derivation driver-wrapper dispatch (standard PSA naming).
 *
 * This header provides the PSA "driver wrapper" dispatch entry points for key
 * derivation, using the standard psa_driver_wrapper_key_derivation_* naming and
 * the same prototypes as the upstream/oberon proposal psa-api-sandbox-oberon dispatch
 * layer (dispatch/psa_crypto_driver_wrappers.h).
 *
 * Only registered vendor KDF driver is the SGI BLE KDF opaque
 * driver (PSA_ALG_BLE_F5, PSA_ALG_BLE_NXP_ESK). Additional vendor KDF drivers
 * can be added here without touching the PSA core again.
 *
 * The dispatch is compiled only when a vendor KDF driver is present
 * (PSA_CRYPTO_DRIVER_SGI). When absent, the PSA core guards these calls out
 * and behaves exactly as upstream Mbed TLS.
 *
 * Sandbox-parity note: the SGI BLE vendor KDFs (F5, NXP ESK) implement
 * setup / input_bytes / input_key / output_bytes / abort. The remaining entry
 * points (_set_capacity, _input_integer, _output_key, _verify_key) are
 * declared for signature parity with the oberon sandbox dispatch layer, but currently
 * return PSA_ERROR_NOT_SUPPORTED for the registered vendor algorithms.
 */

#include "psa/crypto.h"

#ifdef __cplusplus
extern "C" {
#endif

/*
 * @brief Test whether alg is a vendor key-derivation algorithm that must be
 *        dispatched to an NXP KDF driver rather than a builtin KDF.
 *
 * @param[in] alg  A PSA key-derivation (KDF) algorithm identifier.
 *
 * @return 1 if alg is handled by a vendor KDF driver, 0 otherwise.
 */
int psa_driver_wrapper_key_derivation_is_vendor_alg(psa_algorithm_t alg);

/*
 * @brief Set up a vendor key-derivation operation.
 *
 * Selects the appropriate vendor driver for alg, zero-initializes the driver
 * context union member it owns inside operation, invokes the driver setup,
 * and applies the vendor capacity policy on success.
 *
 * @param[in,out] operation       The PSA key-derivation operation being set up.
 * @param[in]     key_attributes  Attributes of the key that triggered setup, or
 *                                a default-initialized attributes object when
 *                                the driver is set up without a key object.
 *                                Present for sandbox parity; unused by the SGI
 *                                BLE vendor KDFs.
 * @param[in]     alg             A vendor KDF algorithm (see is_vendor_alg()).
 *
 * @return PSA_SUCCESS on success.
 * @return PSA_ERROR_NOT_SUPPORTED if alg is not a registered vendor KDF.
 * @return Any error returned by the underlying driver setup.
 */
psa_status_t psa_driver_wrapper_key_derivation_setup(
    psa_key_derivation_operation_t *operation,
    const psa_key_attributes_t *key_attributes,
    psa_algorithm_t alg);

/*
 * @brief Set the requested output capacity of a vendor key-derivation
 *        operation.
 *
 * Declared for sandbox parity. The SGI BLE vendor KDFs enforce their own fixed
 * output policy in setup/output_bytes, so this returns PSA_ERROR_NOT_SUPPORTED
 * for the registered vendor algorithms.
 *
 * @param[in,out] operation  The vendor KDF operation.
 * @param[in]     capacity   Requested capacity in bytes.
 *
 * @return PSA_ERROR_NOT_SUPPORTED for the registered vendor algorithms.
 */
psa_status_t psa_driver_wrapper_key_derivation_set_capacity(
    psa_key_derivation_operation_t *operation,
    size_t capacity);

/*
 * @brief Feed a byte input step to a vendor key-derivation operation.
 *
 * @param[in,out] operation    The vendor KDF operation.
 * @param[in]     step         The PSA key-derivation input step.
 * @param[in]     data         Input bytes for this step.
 * @param[in]     data_length  Length of data in bytes.
 *
 * @return PSA_SUCCESS on success, or an error from the underlying driver.
 */
psa_status_t psa_driver_wrapper_key_derivation_input_bytes(
    psa_key_derivation_operation_t *operation,
    psa_key_derivation_step_t step,
    const uint8_t *data,
    size_t data_length);

/*
 * @brief Feed a key input step to a vendor key-derivation operation.
 *
 * Dispatched for the SGI BLE vendor KDFs. Supplying the derivation secret as a
 * key object (rather than plaintext bytes) is what allows the BLE Advanced
 * Secure Mode LTK to stay inside the secure processing environment, and it is
 * also what makes the PSA core grant permission for a later
 * psa_key_derivation_output_key(). The concrete driver entry point decides
 * which key locations are acceptable as a secret.
 *
 * @param[in,out] operation       The vendor KDF operation.
 * @param[in]     step            The PSA key-derivation input step.
 * @param[in]     key_attributes  Attributes of the input key, including the
 *                                lifetime that carries the key location.
 * @param[in]     key             Key material bytes.
 * @param[in]     key_length      Length of key in bytes.
 *
 * @return PSA_SUCCESS on success, or an error from the underlying driver.
 * @return PSA_ERROR_NOT_SUPPORTED if the step or key location is not accepted.
 */
psa_status_t psa_driver_wrapper_key_derivation_input_key(
    psa_key_derivation_operation_t *operation,
    psa_key_derivation_step_t step,
    const psa_key_attributes_t *key_attributes,
    const uint8_t *key,
    size_t key_length);

/*
 * @brief Feed an integer input step to a vendor key-derivation operation.
 *
 * Declared for sandbox parity. The SGI BLE vendor KDFs take no integer input
 * (e.g. no PBKDF2 cost), so this returns PSA_ERROR_NOT_SUPPORTED for the
 * registered vendor algorithms.
 *
 * @param[in,out] operation  The vendor KDF operation.
 * @param[in]     step       The PSA key-derivation input step.
 * @param[in]     value      Integer value.
 *
 * @return PSA_ERROR_NOT_SUPPORTED for the registered vendor algorithms.
 */
psa_status_t psa_driver_wrapper_key_derivation_input_integer(
    psa_key_derivation_operation_t *operation,
    psa_key_derivation_step_t step,
    uint64_t value);

/*
 * @brief Read derived output bytes from a vendor key-derivation operation.
 *
 * @param[in,out] operation      The vendor KDF operation.
 * @param[out]    output         Buffer receiving derived output.
 * @param[in]     output_length  Number of bytes to produce.
 *
 * @return PSA_SUCCESS on success, or an error from the underlying driver.
 */
psa_status_t psa_driver_wrapper_key_derivation_output_bytes(
    psa_key_derivation_operation_t *operation,
    uint8_t *output,
    size_t output_length);

/*
 * @brief Derive a key object output from a vendor key-derivation operation.
 *
 * Declared for sandbox parity. No opaque key-object output path is wired for
 * the SGI BLE vendor KDFs yet (the DUK/NBU blob export paths are separate), so
 * this returns PSA_ERROR_NOT_SUPPORTED for the registered vendor algorithms.
 *
 * @param[in,out] operation       The vendor KDF operation.
 * @param[in]     key_attributes  Attributes of the key to derive.
 * @param[out]    key             Buffer receiving the derived key.
 * @param[in]     key_size        Size of key in bytes.
 * @param[out]    key_length      Number of bytes written to key.
 *
 * @return PSA_ERROR_NOT_SUPPORTED for the registered vendor algorithms.
 */
psa_status_t psa_driver_wrapper_key_derivation_output_key(
    psa_key_derivation_operation_t *operation,
    const psa_key_attributes_t *key_attributes,
    uint8_t *key,
    size_t key_size,
    size_t *key_length);

/*
 * @brief Verify a key against a vendor key-derivation operation output.
 *
 * Declared for sandbox parity. Not used by the SGI BLE vendor KDFs, so this
 * returns PSA_ERROR_NOT_SUPPORTED for the registered vendor algorithms.
 *
 * @param[in,out] operation       The vendor KDF operation.
 * @param[in]     key_attributes  Attributes of the key to verify.
 * @param[in]     key             Key material to compare against.
 * @param[in]     key_length      Length of key in bytes.
 *
 * @return PSA_ERROR_NOT_SUPPORTED for the registered vendor algorithms.
 */
psa_status_t psa_driver_wrapper_key_derivation_verify_key(
    psa_key_derivation_operation_t *operation,
    const psa_key_attributes_t *key_attributes,
    const uint8_t *key,
    size_t key_length);

/*
 * @brief Abort and clear a vendor key-derivation operation.
 *
 * @param[in,out] operation  The vendor KDF operation.
 *
 * @return PSA_SUCCESS on success, or an error from the underlying driver.
 */
psa_status_t psa_driver_wrapper_key_derivation_abort(
    psa_key_derivation_operation_t *operation);

#ifdef __cplusplus
}
#endif

#endif /* PSA_CRYPTO_DRIVER_WRAPPERS_KDF_H */
