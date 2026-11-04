/*
 *  Copyright The Mbed TLS Contributors
 *  SPDX-License-Identifier: Apache-2.0
 *
 * NOTICE: This file has been modified by Oberon microsystems AG.
 *
 * NOTICE: This file has been modified by NXP.
 *
 * Copyright 2026 NXP
 * SPDX-License-Identifier: Apache-2.0
 *
 * PROVENANCE: The "buffer -> setup on first secret -> replay" input model,
 * the input record format and the derived-key creation flow in this file are
 * adapted from the key-derivation section of Oberon microsystems AG's PSA
 * Crypto sandbox core (originally Copyright Mbed TLS Contributors, modified
 * by Oberon microsystems AG), as published at:
 *   https://github.com/ARM-software/psa-api/tree/sandbox/oberon
 *   commit 91ac0aa6643123045de728fe0513daf0457b8e44 ("Release 2.1.1")
 *   core/psa_crypto.c, psa_key_derivation_insert_input(),
 *   psa_key_derivation_apply_inputs(), psa_key_derivation_input_internal()
 *   and psa_key_derivation_output_key_custom()
 * trimmed to vendor (driver-only) KDF algorithms. Every builtin algorithm
 * (HKDF, TLS 1.2 PRF, PBKDF2, ...) falls through to the PSA core's own,
 * unmodified implementation (mbedtls3x or TF-PSA-Crypto), renamed to
 * mbedtls_psa_core_key_derivation_*.
 */

/*
 * kdf_ext - temporary vendor key-derivation support for the PSA core
 * (mbedtls3x or TF-PSA-Crypto; the same sources serve both).
 *
 * Provides the public psa_key_derivation_{setup, input_bytes, input_integer,
 * input_key, output_bytes, output_key, output_key_ext, output_key_custom,
 * abort} functions. output_key_ext is the deprecated Mbed TLS 3.x API and is
 * only provided when MCUX_PSA_KDF_EXT_HAVE_OUTPUT_KEY_EXT is defined, as
 * TF-PSA-Crypto 1.x removed it. For algorithms claimed by
 * psa_driver_wrapper_key_derivation_is_vendor_alg() it runs the sandbox
 * state machine and dispatches to psa_driver_wrapper_key_derivation_*; for
 * everything else it forwards to the renamed core implementation.
 *
 * Not handled here, so served unchanged by the core:
 *   psa_key_derivation_get_capacity / _set_capacity (generic, alg agnostic),
 *   psa_key_derivation_key_agreement (vendor KDFs are not key-agreement
 *   KDFs; the core setup rejects such combinations),
 *   psa_key_derivation_verify_bytes / _verify_key (not supported for vendor
 *   KDFs; they end in the core's BAD_STATE path, which wipes the operation).
 */

#if defined(PSA_CRYPTO_DRIVER_VENDOR_KDF)

/* Access the MBEDTLS_PRIVATE() members of the PSA operation objects. Must
 * precede the first PSA/Mbed TLS header. */
#ifndef MBEDTLS_ALLOW_PRIVATE_ACCESS
#define MBEDTLS_ALLOW_PRIVATE_ACCESS
#endif

#include <string.h>

#include "psa/crypto.h"

#include "mbedtls/platform.h"
#include "mbedtls/platform_util.h"

#include "psa_crypto_core.h"
#include "psa_crypto_slot_management.h"
#include "psa_crypto_driver_wrappers.h"
#include "psa_crypto_driver_wrappers_no_static.h"

#include "psa_crypto_driver_wrappers_kdf.h"
#include "mcux_psa_kdf_ext_ctx.h"
#include "mcux_psa_kdf_ext_core_rename.h"

/* Staged input record types (bits 31..28 of the record header). */
#define KDF_EXT_INPUT_TYPE_INTEGER 1u
#define KDF_EXT_INPUT_TYPE_BYTES   2u
#define KDF_EXT_INPUT_TYPE_KEY     3u

#define KDF_EXT_WORDS(n) (((uint32_t) (n) + 3u) / 4u)

static int kdf_ext_is_vendor(const psa_key_derivation_operation_t *operation)
{
    return psa_driver_wrapper_key_derivation_is_vendor_alg(operation->alg);
}

/* Same step/key-type compatibility rules as the core applies to builtin
 * KDFs (psa_key_derivation_check_input_type in psa_crypto.c). */
static psa_status_t kdf_ext_check_input_type(psa_key_derivation_step_t step,
                                             psa_key_type_t key_type)
{
    if (key_type == PSA_KEY_TYPE_NONE) {
        return PSA_SUCCESS;
    }
    switch (step) {
        case PSA_KEY_DERIVATION_INPUT_SECRET:
        case PSA_KEY_DERIVATION_INPUT_OTHER_SECRET:
            if (key_type == PSA_KEY_TYPE_DERIVE) {
                return PSA_SUCCESS;
            }
            break;
        case PSA_KEY_DERIVATION_INPUT_LABEL:
        case PSA_KEY_DERIVATION_INPUT_SALT:
        case PSA_KEY_DERIVATION_INPUT_INFO:
        case PSA_KEY_DERIVATION_INPUT_SEED:
            if (key_type == PSA_KEY_TYPE_RAW_DATA) {
                return PSA_SUCCESS;
            }
            break;
        case PSA_KEY_DERIVATION_INPUT_PASSWORD:
            if ((key_type == PSA_KEY_TYPE_PASSWORD) ||
                (key_type == PSA_KEY_TYPE_DERIVE)) {
                return PSA_SUCCESS;
            }
            break;
        default:
            break;
    }
    return PSA_ERROR_INVALID_ARGUMENT;
}

/* Stage one pre-secret input. Record layout: one 32-bit header word
 * (type << 28 | step << 16 | data_length), the data padded to a word
 * boundary and, for a key input, the key attributes. */
static psa_status_t kdf_ext_insert_input(mcux_psa_kdf_ext_ctx_t *ext,
                                         uint32_t type,
                                         psa_key_derivation_step_t step,
                                         const psa_key_attributes_t *attributes,
                                         const uint8_t *data,
                                         size_t data_length)
{
    uint32_t idx = (uint32_t) ext->input_len / 4u;
    uint32_t words = 1u + KDF_EXT_WORDS(data_length);

    if (type == KDF_EXT_INPUT_TYPE_KEY) {
        words += KDF_EXT_WORDS(sizeof(*attributes));
    }
    if ((data_length > 0xFFFFu) || (step > 0xFFFu) ||
        ((idx + words) > (uint32_t) (sizeof(ext->input) / 4u))) {
        return PSA_ERROR_INSUFFICIENT_MEMORY;
    }

    ext->input[idx] = (type << 28) | ((uint32_t) step << 16) |
                      (uint32_t) data_length;
    idx++;
    if (data_length > 0u) {
        (void) memcpy(&ext->input[idx], data, data_length);
    }
    idx += KDF_EXT_WORDS(data_length);
    if (type == KDF_EXT_INPUT_TYPE_KEY) {
        (void) memcpy(&ext->input[idx], attributes, sizeof(*attributes));
        idx += KDF_EXT_WORDS(sizeof(*attributes));
    }
    ext->input_len = (uint16_t) (idx * 4u);
    return PSA_SUCCESS;
}

/* Replay the staged inputs into the driver, in the order they were given. */
static psa_status_t kdf_ext_apply_inputs(psa_key_derivation_operation_t *operation)
{
    mcux_psa_kdf_ext_ctx_t *ext = &operation->ctx.kdf_ext;
    uint32_t idx = 0u;
    psa_status_t status = PSA_SUCCESS;

    while ((status == PSA_SUCCESS) && ((idx * 4u) < (uint32_t) ext->input_len)) {
        uint32_t header = ext->input[idx];
        uint32_t type = header >> 28;
        psa_key_derivation_step_t step =
            (psa_key_derivation_step_t) ((header >> 16) & 0xFFFu);
        size_t len = (size_t) (header & 0xFFFFu);
        const uint8_t *data = (const uint8_t *) &ext->input[idx + 1u];
        uint32_t next = idx + 1u + KDF_EXT_WORDS(len);

        switch (type) {
            case KDF_EXT_INPUT_TYPE_INTEGER: {
                uint64_t value = 0u;
                (void) memcpy(&value, data, sizeof(value));
                status = psa_driver_wrapper_key_derivation_input_integer(
                    operation, step, value);
                break;
            }
            case KDF_EXT_INPUT_TYPE_BYTES:
                status = psa_driver_wrapper_key_derivation_input_bytes(
                    operation, step, data, len);
                break;
            case KDF_EXT_INPUT_TYPE_KEY: {
                psa_key_attributes_t attributes;
                (void) memcpy(&attributes, &ext->input[next], sizeof(attributes));
                status = psa_driver_wrapper_key_derivation_input_key(
                    operation, step, &attributes, data, len);
                next += KDF_EXT_WORDS(sizeof(attributes));
                break;
            }
            default:
                status = PSA_ERROR_CORRUPTION_DETECTED;
                break;
        }
        idx = next;
    }

    /* The staged copies (which may include secret-adjacent material such as
     * nonces) are no longer needed once the driver holds them. */
    mbedtls_platform_zeroize(ext->input, sizeof(ext->input));
    ext->input_len = 0u;
    return status;
}

static int kdf_ext_is_secret_step(psa_key_derivation_step_t step,
                                  psa_key_type_t key_type)
{
    return (step == PSA_KEY_DERIVATION_INPUT_SECRET) ||
           ((step == PSA_KEY_DERIVATION_INPUT_OTHER_SECRET) &&
            (key_type != PSA_KEY_TYPE_NONE)) ||
           (step == PSA_KEY_DERIVATION_INPUT_PASSWORD);
}

/* Vendor-alg equivalent of the core's psa_key_derivation_input_internal().
 * attributes is NULL for a raw byte input. */
static psa_status_t kdf_ext_input_internal(psa_key_derivation_operation_t *operation,
                                           psa_key_derivation_step_t step,
                                           const psa_key_attributes_t *attributes,
                                           const uint8_t *data,
                                           size_t data_length)
{
    mcux_psa_kdf_ext_ctx_t *ext = &operation->ctx.kdf_ext;
    psa_key_type_t key_type =
        (attributes != NULL) ? psa_get_key_type(attributes) : PSA_KEY_TYPE_NONE;
    psa_status_t status = kdf_ext_check_input_type(step, key_type);

    if ((status == PSA_SUCCESS) && (ext->setup == 0u)) {
        if (kdf_ext_is_secret_step(step, key_type) != 0) {
            /* First secret: set up the driver now that the real key
             * attributes exist, then replay the staged pre-secret inputs.
             * A raw-byte secret has no key object; give the driver a
             * volatile/local-storage attribute set so its location policy
             * sees an ordinary transparent secret. */
            psa_key_attributes_t local = PSA_KEY_ATTRIBUTES_INIT;
            size_t requested_capacity = operation->capacity;

            status = psa_driver_wrapper_key_derivation_setup(
                operation, (attributes != NULL) ? attributes : &local,
                operation->alg);
            if (status == PSA_SUCCESS) {
                ext->setup = 1u;
                /* Honour a smaller capacity set by the caller before the
                 * driver published its own upper bound. */
                if (requested_capacity < operation->capacity) {
                    operation->capacity = requested_capacity;
                }
                status = kdf_ext_apply_inputs(operation);
            }
        } else {
            /* Pre-secret input: stage it until the driver is set up. */
            return kdf_ext_insert_input(ext,
                                        (attributes != NULL) ?
                                        KDF_EXT_INPUT_TYPE_KEY :
                                        KDF_EXT_INPUT_TYPE_BYTES,
                                        step, attributes, data, data_length);
        }
    }

    if (status == PSA_SUCCESS) {
        if (attributes != NULL) {
            status = psa_driver_wrapper_key_derivation_input_key(
                operation, step, attributes, data, data_length);
        } else {
            status = psa_driver_wrapper_key_derivation_input_bytes(
                operation, step, data, data_length);
        }
    }

    if (status != PSA_SUCCESS) {
        (void) psa_key_derivation_abort(operation);
    }
    return status;
}

static psa_status_t kdf_ext_output_bytes(psa_key_derivation_operation_t *operation,
                                         uint8_t *output,
                                         size_t output_length)
{
    psa_status_t status;

    if ((output_length == 0u) && (operation->capacity == 0u)) {
        /* Finished operation, 0 bytes requested: same answer as the core. */
        return PSA_ERROR_INSUFFICIENT_DATA;
    }

    if (operation->ctx.kdf_ext.setup == 0u) {
        /* No secret supplied yet. */
        status = PSA_ERROR_BAD_STATE;
    } else if (output_length > operation->capacity) {
        operation->capacity = 0u;
        status = PSA_ERROR_INSUFFICIENT_DATA;
    } else {
        operation->capacity -= output_length;
        status = psa_driver_wrapper_key_derivation_output_bytes(
            operation, output, output_length);
    }

    if (status != PSA_SUCCESS) {
        /* Preserve the algorithm upon errors but clear all sensitive state,
         * so a later call reports an exhausted rather than a blank
         * operation (same contract as the core). */
        psa_algorithm_t alg = operation->alg;
        (void) psa_key_derivation_abort(operation);
        operation->alg = alg;
        if (output != NULL) {
            (void) memset(output, '!', output_length);
        }
    }
    return status;
}

/****************************************************************/
/* Public PSA key-derivation API                                */
/****************************************************************/

psa_status_t psa_key_derivation_setup(psa_key_derivation_operation_t *operation,
                                      psa_algorithm_t alg)
{
    if (psa_driver_wrapper_key_derivation_is_vendor_alg(alg) == 0) {
        return mbedtls_psa_core_key_derivation_setup(operation, alg);
    }

    if (operation->alg != 0u) {
        return PSA_ERROR_BAD_STATE;
    }

    /* Sandbox model: the driver setup is deferred to the first secret input,
     * where the real key attributes exist. Only record the algorithm here. */
    (void) memset(&operation->ctx.kdf_ext, 0, sizeof(operation->ctx.kdf_ext));
    operation->can_output_key = 0u;
    operation->capacity = PSA_KEY_DERIVATION_UNLIMITED_CAPACITY;
    operation->alg = alg;
    return PSA_SUCCESS;
}

psa_status_t psa_key_derivation_input_bytes(psa_key_derivation_operation_t *operation,
                                            psa_key_derivation_step_t step,
                                            const uint8_t *data,
                                            size_t data_length)
{
    if (kdf_ext_is_vendor(operation) == 0) {
        return mbedtls_psa_core_key_derivation_input_bytes(operation, step,
                                                           data, data_length);
    }
    return kdf_ext_input_internal(operation, step, NULL, data, data_length);
}

psa_status_t psa_key_derivation_input_integer(psa_key_derivation_operation_t *operation,
                                              psa_key_derivation_step_t step,
                                              uint64_t value)
{
    psa_status_t status;

    if (kdf_ext_is_vendor(operation) == 0) {
        return mbedtls_psa_core_key_derivation_input_integer(operation, step,
                                                             value);
    }

    if (operation->ctx.kdf_ext.setup == 0u) {
        status = kdf_ext_insert_input(&operation->ctx.kdf_ext,
                                      KDF_EXT_INPUT_TYPE_INTEGER, step, NULL,
                                      (const uint8_t *) &value, sizeof(value));
    } else {
        status = psa_driver_wrapper_key_derivation_input_integer(operation,
                                                                 step, value);
    }
    if (status != PSA_SUCCESS) {
        (void) psa_key_derivation_abort(operation);
    }
    return status;
}

psa_status_t psa_key_derivation_input_key(psa_key_derivation_operation_t *operation,
                                          psa_key_derivation_step_t step,
                                          mbedtls_svc_key_id_t key)
{
    psa_status_t status;
    psa_status_t unlock_status;
    psa_key_slot_t *slot = NULL;
    psa_key_attributes_t attributes;

    if (kdf_ext_is_vendor(operation) == 0) {
        return mbedtls_psa_core_key_derivation_input_key(operation, step, key);
    }

    /* Vendor KDFs may take their secret from a key in a vendor (opaque)
     * location, so the slot is locked without the core's transparent-only
     * restriction. The vendor driver's key_derivation_input_key entry point,
     * not the core, decides which locations it accepts; for the SGI opaque
     * locations the material is handed driver to driver inside the secure
     * side and never crosses the NSPE boundary (BLE Advanced Secure Mode).
     * Builtin KDFs keep the transparent-only check in the core. */
    status = mcux_psa_core_get_and_lock_key_slot_with_policy(
        key, &slot, PSA_KEY_USAGE_DERIVE, operation->alg);
    if (status != PSA_SUCCESS) {
        (void) psa_key_derivation_abort(operation);
        return status;
    }

    /* Passing a key object as a SECRET or PASSWORD input unlocks the
     * permission to output to a key object. */
    if ((step == PSA_KEY_DERIVATION_INPUT_SECRET) ||
        (step == PSA_KEY_DERIVATION_INPUT_PASSWORD)) {
        operation->can_output_key = 1u;
    }

    /* Hand the driver the complete slot attributes; the lifetime carries the
     * location its policy is based on. */
    attributes = slot->attr;
    status = kdf_ext_input_internal(operation, step, &attributes,
                                    slot->key.data, slot->key.bytes);

    unlock_status = psa_unregister_read_under_mutex(slot);

    return (status == PSA_SUCCESS) ? unlock_status : status;
}

psa_status_t psa_key_derivation_output_bytes(psa_key_derivation_operation_t *operation,
                                             uint8_t *output,
                                             size_t output_length)
{
    if (kdf_ext_is_vendor(operation) == 0) {
        return mbedtls_psa_core_key_derivation_output_bytes(operation, output,
                                                            output_length);
    }
    return kdf_ext_output_bytes(operation, output, output_length);
}

/* Vendor-alg equivalent of the core's psa_generate_derived_key_internal(),
 * restricted to unstructured key types (no ECC derivation). */
static psa_status_t kdf_ext_generate_derived_key(psa_key_slot_t *slot,
                                                 size_t bits,
                                                 psa_key_derivation_operation_t *operation)
{
    size_t bytes = PSA_BITS_TO_BYTES(bits);
    size_t storage_size = bytes;
    uint8_t *data;
    psa_status_t status;

    if (PSA_KEY_TYPE_IS_PUBLIC_KEY(slot->attr.type)) {
        return PSA_ERROR_INVALID_ARGUMENT;
    }
    if (!PSA_KEY_TYPE_IS_UNSTRUCTURED(slot->attr.type)) {
        return PSA_ERROR_NOT_SUPPORTED;
    }
    if ((bits % 8u) != 0u) {
        return PSA_ERROR_INVALID_ARGUMENT;
    }

    data = mbedtls_calloc(1, bytes);
    if (data == NULL) {
        return PSA_ERROR_INSUFFICIENT_MEMORY;
    }

    status = kdf_ext_output_bytes(operation, data, bytes);
    if (status == PSA_SUCCESS) {
        slot->attr.bits = (psa_key_bits_t) bits;
        if (psa_key_lifetime_is_external(slot->attr.lifetime)) {
            status = psa_driver_wrapper_get_key_buffer_size(&slot->attr,
                                                            &storage_size);
        }
    }
    if (status == PSA_SUCCESS) {
        status = psa_allocate_buffer_to_slot(slot, storage_size);
    }
    if (status == PSA_SUCCESS) {
        /* The import entry point dispatches on the target location, which is
         * how a vendor location (e.g. the SGI NBU ESK blob store) seals the
         * derived key without it ever leaving the secure side. */
        status = psa_driver_wrapper_import_key(&slot->attr,
                                               data, bytes,
                                               slot->key.data,
                                               slot->key.bytes,
                                               &slot->key.bytes, &bits);
        if ((status == PSA_SUCCESS) && (bits != slot->attr.bits)) {
            status = PSA_ERROR_INVALID_ARGUMENT;
        }
    }

    mbedtls_platform_zeroize(data, bytes);
    mbedtls_free(data);
    return status;
}

psa_status_t psa_key_derivation_output_key_custom(const psa_key_attributes_t *attributes,
                                                  psa_key_derivation_operation_t *operation,
                                                  const psa_custom_key_parameters_t *custom,
                                                  const uint8_t *custom_data,
                                                  size_t custom_data_length,
                                                  mbedtls_svc_key_id_t *key)
{
    psa_status_t status;
    psa_key_slot_t *slot = NULL;

    if (kdf_ext_is_vendor(operation) == 0) {
        return mbedtls_psa_core_key_derivation_output_key_custom(
            attributes, operation, custom, custom_data, custom_data_length, key);
    }

    *key = MBEDTLS_SVC_KEY_ID_INIT;

    /* Reject zero-length keys (avoids a malloc(0) further down). */
    if (psa_get_key_bits(attributes) == 0u) {
        return PSA_ERROR_INVALID_ARGUMENT;
    }
    (void) custom_data; /* Only 0-length custom data is accepted. */
    if (psa_custom_key_parameters_are_default(custom, custom_data_length) == 0) {
        return PSA_ERROR_INVALID_ARGUMENT;
    }
    if (operation->can_output_key == 0u) {
        return PSA_ERROR_NOT_PERMITTED;
    }

    status = mcux_psa_core_start_key_creation(attributes, &slot);
    if (status == PSA_SUCCESS) {
        status = kdf_ext_generate_derived_key(slot,
                                              psa_get_key_bits(attributes),
                                              operation);
    }
    if (status == PSA_SUCCESS) {
        status = mcux_psa_core_finish_key_creation(slot, key);
    }
    if (status != PSA_SUCCESS) {
        mcux_psa_core_fail_key_creation(slot);
    }
    return status;
}

/* Deprecated Mbed TLS 3.x entry point; TF-PSA-Crypto 1.x has no such API. */
#if defined(MCUX_PSA_KDF_EXT_HAVE_OUTPUT_KEY_EXT)
psa_status_t psa_key_derivation_output_key_ext(const psa_key_attributes_t *attributes,
                                               psa_key_derivation_operation_t *operation,
                                               const psa_key_production_parameters_t *params,
                                               size_t params_data_length,
                                               mbedtls_svc_key_id_t *key)
{
    return psa_key_derivation_output_key_custom(
        attributes, operation,
        (const psa_custom_key_parameters_t *) params,
        params->data, params_data_length,
        key);
}
#endif /* MCUX_PSA_KDF_EXT_HAVE_OUTPUT_KEY_EXT */

psa_status_t psa_key_derivation_output_key(const psa_key_attributes_t *attributes,
                                           psa_key_derivation_operation_t *operation,
                                           mbedtls_svc_key_id_t *key)
{
    static const psa_custom_key_parameters_t default_custom =
        PSA_CUSTOM_KEY_PARAMETERS_INIT;

    return psa_key_derivation_output_key_custom(attributes, operation,
                                                &default_custom, NULL, 0u,
                                                key);
}

psa_status_t psa_key_derivation_abort(psa_key_derivation_operation_t *operation)
{
    psa_status_t status = PSA_SUCCESS;

    if (kdf_ext_is_vendor(operation) == 0) {
        return mbedtls_psa_core_key_derivation_abort(operation);
    }

    if (operation->ctx.kdf_ext.setup != 0u) {
        status = psa_driver_wrapper_key_derivation_abort(operation);
    }
    mbedtls_platform_zeroize(operation, sizeof(*operation));
    return status;
}

#endif /* PSA_CRYPTO_DRIVER_VENDOR_KDF */
