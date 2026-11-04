/*
 * Copyright 2026 NXP
 *
 * SPDX-License-Identifier: BSD-3-Clause
 */

/**
 * @file  mcux_psa_sgi_opaque_key_generation.c
 * @brief PSA opaque-driver key-management entry points for
 *        multiple key locations.
 *
 * Architecture note:
 *   The crypto service runs within TF-M (SPE). Keys are stored in plaintext
 *   in Internal Trusted Storage (ITS) at runtime. Blob seal/unseal is only
 *   performed at the import/export boundary:
 *
 *   - Import: caller may provide plaintext or an encrypted blob.
 *     If blob: unseal to recover plaintext. Store plaintext in ITS.
 *   - Export: read plaintext from ITS, seal into DUK blob, return blob.
 *   - Generate: generate random key, store plaintext in ITS.
 *   - Crypto operations: key_buffer already contains plaintext.
 *
 * Dispatch model:
 *   Public entry points (sgi_opaque_import_key, sgi_opaque_export_key,
 *   sgi_opaque_generate_key, ...) are thin dispatchers that resolve the key
 *   location and delegate to the matching location-specific handler.
 *
 * Supported key types (initial set; extend as required):
 *   PSA_KEY_TYPE_AES          (128, 192, 256 bit)
 *   PSA_KEY_TYPE_HMAC         (any PSA-legal size)
 *   PSA_KEY_TYPE_RAW_DATA     (used by BLE IRK, arbitrary length)
 *   PSA_KEY_TYPE_ECC_KEY_PAIR (secp256r1 / secp384r1)
 */

#include <string.h>
#include "psa/crypto.h"

/* sgi_pkc headers */
#include <mcuxClRandom.h>
#include <mcuxClMemory_Clear.h>

/* Driver-local headers */
#include "mcux_psa_sgi_opaque_key_generation.h"
#include "mcux_psa_sgi_opaque_key_locations.h"
#include "mcux_psa_sgi_duk_blob.h"
#include "mcux_psa_sgi_nbu_blob.h"
#include "mcux_psa_sgi_builtin_keys.h"
#include "mcux_psa_sgi_common_init.h"
#include "mcux_psa_sgi_common_key_management.h" /* sgi_ecc_derive_public_key() */
#include "mcux_psa_sgi_entropy.h"     /* sgi_get_entropy() */
#include "mcux_psa_sgi_session_helper.h"

#include <mcuxClEcc.h>

/* SEC1 uncompressed point format tag (0x04 || X || Y). */
#define ECC_POINT_FORMAT_UNCOMPRESSED 0x04u

/* Workarea sizing for the on-chip public-key derivation (secured scalar
 * multiplication Q = d * G) used by sgi_opaque_export_public_key. */
#define SGI_OPAQUE_EXPORT_PUB_WACPU_SIZE                                      \
        (MCUXCLECC_ARITHMETICOPERATION_SECURESCALARMULT_WACPU_SIZE)
#define SGI_OPAQUE_EXPORT_PUB_WAPKC_SIZE                                      \
        (MCUXCLECC_ARITHMETICOPERATION_SECURESCALARMULT_WAPKC_SIZE_640)

/* Raw derived public key is X||Y, each coordinate up to
 * MCUXCLECC_WEIERECC_MAX_SIZE_PRIMEP bytes (the largest supported prime field).
 * The 0x04 SEC1 tag is prepended separately into the caller's output buffer. */
#define SGI_OPAQUE_EXPORT_MAX_RAW_POINT_SIZE (2u * MCUXCLECC_WEIERECC_MAX_SIZE_PRIMEP)

/*******************************************************************************
 * Prototypes
 ******************************************************************************/

/**
 * @brief Return the plaintext key size in bytes for supported key types.
 *
 * Converts the bit-length stored in @p attributes to bytes for unstructured
 * key types (AES, HMAC, RAW_DATA) and ECC key pairs.
 *
 * @param[in] attributes  PSA key attributes containing the key type and bit-length.
 *
 * @return Plaintext key size in bytes, or 0 if the key type is not supported.
 */
static size_t get_plain_key_size(const psa_key_attributes_t *attributes);

/**
 * @brief Extract the key location from PSA key attributes.
 *
 * Retrieves the key lifetime from @p attributes and extracts the
 * location component used to dispatch to the appropriate location-specific handler.
 *
 * @param[in] attributes  PSA key attributes containing the key lifetime.
 *
 * @return The key location identifier (psa_key_location_t).
 */
static inline psa_key_location_t get_location(const psa_key_attributes_t *attributes);
/* =========================================================================
 * Internal helpers
 * ========================================================================= */

static size_t get_plain_key_size(const psa_key_attributes_t *attributes)
{
    psa_key_type_t type = psa_get_key_type(attributes);
    size_t bits         = psa_get_key_bits(attributes);

    if (PSA_KEY_TYPE_IS_UNSTRUCTURED(type) || PSA_KEY_TYPE_IS_ECC_KEY_PAIR(type)) {
        return PSA_BITS_TO_BYTES(bits);
    }

    return 0u;
}

static inline psa_key_location_t get_location(const psa_key_attributes_t *attributes)
{
    return PSA_KEY_LIFETIME_GET_LOCATION(psa_get_key_lifetime(attributes));
}

/* =========================================================================
 * Internal: validate an unsealed blob's metadata against the caller's request
 *
 * sgi_duk_blob_unseal() authenticates the blob and decodes the attributes that
 * were sealed into it, which are the source of truth for what the key actually
 * is. The caller of psa_import_key() supplies its own attributes independently.
 * The blob's own
 * metadata cannot be "wrong", so a disagreement means the caller is wrong, and
 * the import must fail rather than silently pick a side.
 *
 * Checked: key type, key bits, and (when the caller specified one) algorithm.
 * Usage flags are deliberately NOT checked - the PSA core lets a caller import
 * with a narrower usage mask than the blob was created with, and narrowing
 * privilege is safe.
 *
 * @param[in] attributes      Attributes supplied by the caller.
 * @param[in] blob_attrs      Attributes decoded from the blob.
 * @param[in] recovered_len   Plaintext length recovered from the blob.
 * @param[in] expected_len    Plaintext length implied by @p attributes.
 *
 * @retval PSA_SUCCESS                 Consistent.
 * @retval PSA_ERROR_INVALID_ARGUMENT  Blob contradicts the caller.
 */
static psa_status_t validate_blob_attrs(const psa_key_attributes_t *attributes,
                                        const psa_key_attributes_t *blob_attrs,
                                        size_t recovered_len,
                                        size_t expected_len)
{
    psa_algorithm_t caller_alg = psa_get_key_algorithm(attributes);

    if (psa_get_key_type(blob_attrs) != psa_get_key_type(attributes)) {
        return PSA_ERROR_INVALID_ARGUMENT;
    }

    if (psa_get_key_bits(blob_attrs) != psa_get_key_bits(attributes)) {
        return PSA_ERROR_INVALID_ARGUMENT;
    }

    /* PSA_ALG_NONE from the caller means "any algorithm", so only compare when
     * the caller actually committed to one. */
    if ((caller_alg != PSA_ALG_NONE) &&
        (psa_get_key_algorithm(blob_attrs) != caller_alg)) {
        return PSA_ERROR_INVALID_ARGUMENT;
    }

    /* The recovered plaintext must also be the length the attributes imply;
     * otherwise the ciphertext length and the metadata disagree. */
    if (recovered_len != expected_len) {
        return PSA_ERROR_INVALID_ARGUMENT;
    }

    return PSA_SUCCESS;
}

/* =========================================================================
 * DUK blob location - import (dual format)
 *
 * Two input formats are accepted, distinguished by input length (PSA has no
 * format specifier for import):
 *   - plaintext key material (expected_plain bytes), or
 *   - a DUK blob, SGI_DUK_BLOB_SIZE(expected_plain) bytes, which is unsealed.
 *
 * In both cases the plaintext key is what ends up stored in ITS.
 *
 * The plaintext path is required by the PSA key-derivation output path: the PSA
 * core implements psa_key_derivation_output_key() by reading the derived bytes
 * with psa_key_derivation_output_bytes() into a temporary buffer and then
 * calling the driver import entry point with that PLAINTEXT buffer (see
 * psa_generate_derived_key_internal() in library/psa_crypto.c). Without this
 * branch, deriving an LTK directly into this location
 * fails with PSA_ERROR_INVALID_ARGUMENT.
 * ========================================================================= */

static psa_status_t sgi_opaque_duk_import_key(const psa_key_attributes_t *attributes,
                                              const uint8_t *data,
                                              size_t data_length,
                                              uint8_t *key_buffer,
                                              size_t key_buffer_size,
                                              size_t *key_buffer_length,
                                              size_t *bits)
{
    size_t expected_plain = get_plain_key_size(attributes);
    if (expected_plain == 0u) {
        return PSA_ERROR_NOT_SUPPORTED;
    }

    /* Reject keys whose bit-length exceeds the PSA key-size ceiling. The PSA
     * core enforces "bits > PSA_MAX_KEY_BITS" from the value the driver import
     * entry reports. */
    if (expected_plain > PSA_BITS_TO_BYTES((size_t) PSA_MAX_KEY_BITS)) {
        return PSA_ERROR_NOT_SUPPORTED;
    }

    if (data_length == expected_plain) {
        /* Plaintext key material: store verbatim in ITS. */
        if (key_buffer_size < expected_plain) {
            return PSA_ERROR_BUFFER_TOO_SMALL;
        }
        (void) memcpy(key_buffer, data, expected_plain);
        *key_buffer_length = expected_plain;
        if (bits != NULL) {
            *bits = psa_get_key_bits(attributes);
        }
        return PSA_SUCCESS;
    }

    if (data_length == SGI_DUK_BLOB_SIZE(expected_plain)) {
        if (key_buffer_size < expected_plain) {
            return PSA_ERROR_BUFFER_TOO_SMALL;
        }

        /* Unseal the blob to recover plaintext key, store plaintext in ITS */
        psa_status_t status;
        psa_key_attributes_t blob_attrs = PSA_KEY_ATTRIBUTES_INIT;

        status = sgi_duk_blob_unseal(&blob_attrs,
                                     data, data_length,
                                     key_buffer, key_buffer_size,
                                     key_buffer_length);
        if (PSA_SUCCESS != status) {
            return status;
        }

        /* The blob is authenticated, so its metadata is authoritative. Reject
         * the import if the caller's attributes contradict it. */
        status = validate_blob_attrs(attributes, &blob_attrs,
                                     *key_buffer_length, expected_plain);
        if (PSA_SUCCESS != status) {
            /* Do not leave recovered key material in the slot buffer on a
             * rejected import. */
            (void) memset(key_buffer, 0, expected_plain);
            *key_buffer_length = 0u;
            return status;
        }

        if (bits != NULL) {
            *bits = psa_get_key_bits(attributes);
        }
        return PSA_SUCCESS;
    }

    /* Input size doesn't match any known format */
    return PSA_ERROR_INVALID_ARGUMENT;
}

/* =========================================================================
 * DUK blob location - export
 *
 * Seal the plaintext key (from ITS) into a DUK blob and return.
 * ========================================================================= */

static psa_status_t sgi_opaque_duk_export_key(const psa_key_attributes_t *attributes,
                                              const uint8_t *key_buffer,
                                              size_t key_buffer_size,
                                              uint8_t *data,
                                              size_t data_size,
                                              size_t *data_length)
{
    /* key_buffer contains plaintext key. Seal it into a DUK blob for export. */
    return sgi_duk_blob_seal(attributes,
                             key_buffer, key_buffer_size,
                             data, data_size,
                             data_length);
}

/* =========================================================================
 * DUK blob location - generate
 *
 * Generate random key material, store plaintext in ITS.
 * ========================================================================= */

static psa_status_t sgi_opaque_duk_generate_key(const psa_key_attributes_t *attributes,
                                                uint8_t *key_buffer,
                                                size_t key_buffer_size,
                                                size_t *key_buffer_length)
{
    size_t plain_key_len = get_plain_key_size(attributes);
    if (plain_key_len == 0u) {
        return PSA_ERROR_NOT_SUPPORTED;
    }

    if (key_buffer_size < plain_key_len) {
        return PSA_ERROR_BUFFER_TOO_SMALL;
    }

    /* Generate random key directly into key_buffer (stored as plaintext in ITS) */
    size_t estimate_bits = 0u;
    psa_status_t status = sgi_get_entropy(0u, &estimate_bits, key_buffer, plain_key_len);
    if (PSA_SUCCESS != status) {
        return PSA_ERROR_INSUFFICIENT_ENTROPY;
    }

    *key_buffer_length = plain_key_len;
    return PSA_SUCCESS;
}

#if defined(PSA_CRYPTO_DRIVER_SGI_NBU)
/* =========================================================================
 * NBU EIRK location - import (dual format)
 *
 * BLE Advanced Secure Mode IRK import supports two input formats,
 * distinguished by input length (PSA has no format specifier for import):
 *   - 16-byte plaintext IRK, or
 *   - 44-byte EIRK blob (SGI_DUK_BLOB_SIZE(16)).
 *
 * In both cases the plaintext 16-byte IRK is stored in ITS.
 *
 * Import / export asymmetry (intentional, by design):
 *   The NBU_EIRK location deliberately handles two distinct blob roles that
 *   are NOT the inverse of each other:
 *
 *   - Import consumes a PERSISTENT device-unique blob: either a 44-byte
 *     DUK / ELKE-format blob (AES-CCM sealed with the DUK-derived SSRK, see
 *     mcux_psa_sgi_duk_blob.c) or a 16-byte plaintext IRK. Both paths recover
 *     the 16-byte plaintext IRK into ITS so it can be resolved / rewrapped.
 *
 *   - Export (sgi_opaque_nbu_export_key -> sgi_nbu_eirk_wrap) produces a
 *     TRANSIENT 16-byte NBU-wrapped EIRK blob = e(NBU_DKEY_IRK, IRK). This
 *     blob is consumed by the LE controller over the PKB bus and is valid
 *     only until the next reset, because NBU_DKEY_IRK is
 *     regenerated on every boot.
 *
 *   These two blobs serve different purposes (persistent host-side storage vs
 *   transient controller hand-off), so export is intentionally not re-imported.
 * ========================================================================= */


#define SGI_EIRK_PLAIN_SIZE  (16u)

static psa_status_t sgi_opaque_eirk_import_key(const psa_key_attributes_t *attributes,
                                               const uint8_t *data,
                                               size_t data_length,
                                               uint8_t *key_buffer,
                                               size_t key_buffer_size,
                                               size_t *key_buffer_length,
                                               size_t *bits)
{
    /* The EIRK location only holds a 128-bit raw IRK. Reject any other key
     * type / size so the PSA core cannot silently store a mismatched key. */
    if ((psa_get_key_type(attributes) != PSA_KEY_TYPE_RAW_DATA) ||
        (psa_get_key_bits(attributes) != PSA_BYTES_TO_BITS(SGI_EIRK_PLAIN_SIZE))) {
        return PSA_ERROR_NOT_SUPPORTED;
    }

    if (data_length == SGI_EIRK_PLAIN_SIZE) {
        /* Plaintext IRK: store verbatim in ITS. */
        if (key_buffer_size < SGI_EIRK_PLAIN_SIZE) {
            return PSA_ERROR_BUFFER_TOO_SMALL;
        }
        (void) memcpy(key_buffer, data, SGI_EIRK_PLAIN_SIZE);
        *key_buffer_length = SGI_EIRK_PLAIN_SIZE;
        if (bits != NULL) {
            *bits = PSA_BYTES_TO_BITS(SGI_EIRK_PLAIN_SIZE);
        }
        return PSA_SUCCESS;
    }

    if (data_length == SGI_DUK_BLOB_SIZE(SGI_EIRK_PLAIN_SIZE)) {
        /* EIRK blob: unseal to recover the 16-byte plaintext IRK. */
        if (key_buffer_size < SGI_EIRK_PLAIN_SIZE) {
            return PSA_ERROR_BUFFER_TOO_SMALL;
        }

        psa_key_attributes_t blob_attrs = PSA_KEY_ATTRIBUTES_INIT;
        psa_status_t status = sgi_duk_blob_unseal(&blob_attrs,
                                                  data, data_length,
                                                  key_buffer, key_buffer_size,
                                                  key_buffer_length);
        if (PSA_SUCCESS != status) {
            return status;
        }

        /* The blob is authenticated, so its metadata is authoritative. Reject
         * the import if it contradicts the caller - e.g. a blob holding an AES
         * key being imported as an IRK. */
        status = validate_blob_attrs(attributes, &blob_attrs,
                                     *key_buffer_length, SGI_EIRK_PLAIN_SIZE);
        if (PSA_SUCCESS != status) {
            (void) memset(key_buffer, 0, SGI_EIRK_PLAIN_SIZE);
            *key_buffer_length = 0u;
            return status;
        }

        if (bits != NULL) {
            *bits = PSA_BYTES_TO_BITS(SGI_EIRK_PLAIN_SIZE);
        }
        return PSA_SUCCESS;
    }

    return PSA_ERROR_INVALID_ARGUMENT;
}

/* =========================================================================
 * NBU EIRK location - generate
 *
 * Generate a random 16-byte IRK, store plaintext in ITS.
 * ========================================================================= */

static psa_status_t sgi_opaque_eirk_generate_key(const psa_key_attributes_t *attributes,
                                                 uint8_t *key_buffer,
                                                 size_t key_buffer_size,
                                                 size_t *key_buffer_length)
{
    /* The EIRK location only holds a 128-bit raw IRK. Reject any other key
     * type / size so the PSA core cannot silently store a mismatched key. */
    if ((psa_get_key_type(attributes) != PSA_KEY_TYPE_RAW_DATA) ||
        (psa_get_key_bits(attributes) != PSA_BYTES_TO_BITS(SGI_EIRK_PLAIN_SIZE))) {
        return PSA_ERROR_NOT_SUPPORTED;
    }

    if (key_buffer_size < SGI_EIRK_PLAIN_SIZE) {
        return PSA_ERROR_BUFFER_TOO_SMALL;
    }

    size_t estimate_bits = 0u;
    psa_status_t status = sgi_get_entropy(0u, &estimate_bits,
                                          key_buffer, SGI_EIRK_PLAIN_SIZE);
    if (PSA_SUCCESS != status) {
        return PSA_ERROR_INSUFFICIENT_ENTROPY;
    }

    *key_buffer_length = SGI_EIRK_PLAIN_SIZE;
    return PSA_SUCCESS;
}

/* =========================================================================
 * NBU ESK location - import (plaintext session key only)
 *
 * The ESK location holds the 128-bit session key SK produced by the
 * PSA_ALG_BLE_NXP_ESK derivation. Only key derivation
 * and export are legal operations for this location, but the PSA core reaches
 * this entry point on the derivation path: psa_key_derivation_output_key()
 * reads the derived bytes with psa_key_derivation_output_bytes() and then
 * hands that plaintext buffer to the driver import entry point.
 *
 * Consequently only the plaintext form is accepted here, and only at exactly
 * the session-key size. Importing an externally supplied ESK blob is NOT
 * supported: the blob is a transient controller hand-off wrapped with
 * NBU_DKEY_SK, which is regenerated every boot, so re-importing it is
 * meaningless. Anything other than a 16-byte plaintext SK is rejected.
 * ========================================================================= */

#define SGI_ESK_PLAIN_SIZE  (16u)

static psa_status_t sgi_opaque_esk_import_key(const psa_key_attributes_t *attributes,
                                              const uint8_t *data,
                                              size_t data_length,
                                              uint8_t *key_buffer,
                                              size_t key_buffer_size,
                                              size_t *key_buffer_length,
                                              size_t *bits)
{
    /* The ESK location only holds a 128-bit session key. Reject any other
     * key type / size so the PSA core cannot silently store a mismatched key. */
    if ((psa_get_key_type(attributes) != PSA_KEY_TYPE_AES) &&
        (psa_get_key_type(attributes) != PSA_KEY_TYPE_RAW_DATA)) {
        return PSA_ERROR_NOT_SUPPORTED;
    }
    if (psa_get_key_bits(attributes) != PSA_BYTES_TO_BITS(SGI_ESK_PLAIN_SIZE)) {
        return PSA_ERROR_NOT_SUPPORTED;
    }

    if (data_length != SGI_ESK_PLAIN_SIZE) {
        return PSA_ERROR_INVALID_ARGUMENT;
    }
    if (key_buffer_size < SGI_ESK_PLAIN_SIZE) {
        return PSA_ERROR_BUFFER_TOO_SMALL;
    }

    (void) memcpy(key_buffer, data, SGI_ESK_PLAIN_SIZE);
    *key_buffer_length = SGI_ESK_PLAIN_SIZE;
    if (bits != NULL) {
        *bits = PSA_BYTES_TO_BITS(SGI_ESK_PLAIN_SIZE);
    }
    return PSA_SUCCESS;
}

/* =========================================================================
 * NBU EIRK / ESK locations - export
 *
 * Wrap the plaintext key (from ITS) into a 16-byte blob consumable by the NBU
 * controller. The wrapping key is the corresponding NBU built-in key:
 *
 *   ESK  location -> e(NBU_DKEY_SK,  SK)
 *   EIRK location -> e(NBU_DKEY_IRK, IRK)
 *
 * @p location selects which NBU key is used.
 * ========================================================================= */

static psa_status_t sgi_opaque_nbu_export_key(psa_key_location_t location,
                                              const uint8_t *key_buffer,
                                              size_t key_buffer_size,
                                              uint8_t *data,
                                              size_t data_size,
                                              size_t *data_length)
{
    if (MCUX_PSA_SGI_IS_NBU_ESK_LOCATION(location)) {
        return sgi_nbu_esk_wrap(key_buffer, key_buffer_size,
                                data, data_size, data_length);
    }

    if (MCUX_PSA_SGI_IS_NBU_EIRK_LOCATION(location)) {
        return sgi_nbu_eirk_wrap(key_buffer, key_buffer_size,
                                 data, data_size, data_length);
    }

    return PSA_ERROR_NOT_SUPPORTED;
}

#endif /* PSA_CRYPTO_DRIVER_SGI_NBU */

/* =========================================================================
 * sgi_opaque_import_key - thin dispatch layer
 * ========================================================================= */

psa_status_t sgi_opaque_import_key(const psa_key_attributes_t *attributes,
                                   const uint8_t *data,
                                   size_t data_length,
                                   uint8_t *key_buffer,
                                   size_t key_buffer_size,
                                   size_t *key_buffer_length,
                                   size_t *bits)
{
    psa_key_location_t location = get_location(attributes);

    if (MCUX_PSA_SGI_IS_DUK_BLOB_LOCATION(location)) {
        return sgi_opaque_duk_import_key(attributes, data, data_length,
                                         key_buffer, key_buffer_size,
                                         key_buffer_length, bits);
    }

#if defined(PSA_CRYPTO_DRIVER_SGI_NBU)
    if (MCUX_PSA_SGI_IS_NBU_EIRK_LOCATION(location)) {
        return sgi_opaque_eirk_import_key(attributes, data, data_length,
                                          key_buffer, key_buffer_size,
                                          key_buffer_length, bits);
    }

    if (MCUX_PSA_SGI_IS_NBU_ESK_LOCATION(location)) {
        return sgi_opaque_esk_import_key(attributes, data, data_length,
                                         key_buffer, key_buffer_size,
                                         key_buffer_length, bits);
    }
#endif /* PSA_CRYPTO_DRIVER_SGI_NBU */

    return PSA_ERROR_NOT_SUPPORTED;
}

/* =========================================================================
 * sgi_opaque_export_key - thin dispatch layer
 * ========================================================================= */

psa_status_t sgi_opaque_export_key(const psa_key_attributes_t *attributes,
                                   const uint8_t *key_buffer,
                                   size_t key_buffer_size,
                                   uint8_t *data,
                                   size_t data_size,
                                   size_t *data_length)
{
    psa_key_location_t location = get_location(attributes);

    if (MCUX_PSA_SGI_IS_DUK_BLOB_LOCATION(location)) {
        return sgi_opaque_duk_export_key(attributes, key_buffer, key_buffer_size,
                                         data, data_size, data_length);
    }

#if defined(PSA_CRYPTO_DRIVER_SGI_NBU)
    if (MCUX_PSA_SGI_IS_NBU_EIRK_LOCATION(location) ||
        MCUX_PSA_SGI_IS_NBU_ESK_LOCATION(location)) {
        return sgi_opaque_nbu_export_key(location, key_buffer, key_buffer_size,
                                         data, data_size, data_length);
    }
#endif /* PSA_CRYPTO_DRIVER_SGI_NBU */

    return PSA_ERROR_NOT_SUPPORTED;
}

/* =========================================================================
 * sgi_opaque_export_public_key
 *
 * Key is already plaintext in ITS. Derive the public key directly.
 * ========================================================================= */

psa_status_t sgi_opaque_export_public_key(const psa_key_attributes_t *attributes,
                                          const uint8_t *key_buffer,
                                          size_t key_buffer_size,
                                          uint8_t *data,
                                          size_t data_size,
                                          size_t *data_length)
{
    psa_status_t status = PSA_ERROR_CORRUPTION_DETECTED;

    if ((NULL == attributes) || (NULL == key_buffer) || (0u == key_buffer_size) ||
        (NULL == data) || (0u == data_size) || (NULL == data_length)) {
        return PSA_ERROR_INVALID_ARGUMENT;
    }

    psa_key_type_t key_type = psa_get_key_type(attributes);

    if (!PSA_KEY_TYPE_IS_ECC(key_type)) {
        return PSA_ERROR_NOT_SUPPORTED;
    }

    /* An already-public key is stored in the PSA-standard SEC1 encoding
     * (0x04 || X || Y for Weierstrass). Copy it out unchanged. */
    if (true == PSA_KEY_TYPE_IS_PUBLIC_KEY(key_type)) {
        if (data_size < key_buffer_size) {
            return PSA_ERROR_BUFFER_TOO_SMALL;
        }
        (void) memcpy(data, key_buffer, key_buffer_size);
        *data_length = key_buffer_size;
        return PSA_SUCCESS;
    }

    if (!PSA_KEY_TYPE_IS_KEY_PAIR(key_type)) {
        return PSA_ERROR_NOT_SUPPORTED;
    }

    /* key_buffer is the plaintext private scalar d (stored in ITS). Derive
     * the public key Q = d * G on-chip via a secured scalar multiplication. */
    if (mcux_mutex_lock(&sgi_hwcrypto_mutex) != 0) {
        return PSA_ERROR_SERVICE_FAILURE;
    }

    mcuxClSession_Descriptor_t sessionDesc = { 0 };
    mcuxClSession_Handle_t session = &sessionDesc;
    MCUXCL_ALLOCATE_AND_INITIALIZE_SESSION(session,
                                           SGI_OPAQUE_EXPORT_PUB_WACPU_SIZE,
                                           SGI_OPAQUE_EXPORT_PUB_WAPKC_SIZE,
                                           status, exit);

    /* The secured scalar multiplication requires an initialized PRNG. */
    MCUXCL_INITIALIZE_PRNG(session, status, exit);

    uint8_t raw_point[SGI_OPAQUE_EXPORT_MAX_RAW_POINT_SIZE] = { 0u };
    size_t raw_point_length = 0u;

    status = sgi_ecc_derive_public_key(session,
                                       attributes,
                                       key_buffer,
                                       key_buffer_size,
                                       raw_point,
                                       sizeof(raw_point),
                                       &raw_point_length);
    if (PSA_SUCCESS != status) {
        goto exit;
    }

    if (0u == raw_point_length) {
        status = PSA_ERROR_GENERIC_ERROR;
        goto exit;
    }

    /* PSA exports Weierstrass public keys in SEC1 uncompressed form
     * 0x04 || X || Y. Prepend the tag to the derived raw X||Y. */
    if (data_size < (raw_point_length + 1u)) {
        status = PSA_ERROR_BUFFER_TOO_SMALL;
        goto exit;
    }

    data[0] = ECC_POINT_FORMAT_UNCOMPRESSED;
    (void) memcpy(&data[1], raw_point, raw_point_length);
    *data_length = raw_point_length + 1u;
    status = PSA_SUCCESS;

exit:
    /* Destroy the session */
    MCUX_CSSL_FP_FUNCTION_CALL_BEGIN(result, token, mcuxClSession_destroy(session));
    if ((MCUX_CSSL_FP_FUNCTION_CALLED(mcuxClSession_destroy) != token) ||
        (MCUXCLSESSION_STATUS_OK != result)) {
        if (PSA_SUCCESS == status) {
            status = PSA_ERROR_CORRUPTION_DETECTED;
        }
    }
    MCUX_CSSL_FP_FUNCTION_CALL_END();

    if (mcux_mutex_unlock(&sgi_hwcrypto_mutex) != 0) {
        return PSA_ERROR_SERVICE_FAILURE;
    }

    return status;
}

/* =========================================================================
 * sgi_opaque_generate_key - thin dispatch layer
 * ========================================================================= */

psa_status_t sgi_opaque_generate_key(const psa_key_attributes_t *attributes,
                                     uint8_t *key_buffer,
                                     size_t key_buffer_size,
                                     size_t *key_buffer_length)
{
    psa_key_location_t location = get_location(attributes);

    if (MCUX_PSA_SGI_IS_DUK_BLOB_LOCATION(location)) {
        return sgi_opaque_duk_generate_key(attributes, key_buffer, key_buffer_size,
                                           key_buffer_length);
    }

#if defined(PSA_CRYPTO_DRIVER_SGI_NBU)
    if (MCUX_PSA_SGI_IS_NBU_EIRK_LOCATION(location)) {
        return sgi_opaque_eirk_generate_key(attributes, key_buffer, key_buffer_size,
                                            key_buffer_length);
    }
#endif /* PSA_CRYPTO_DRIVER_SGI_NBU */

    return PSA_ERROR_NOT_SUPPORTED;
}

/* =========================================================================
 * sgi_opaque_size_function  (called by PSA core for import buffer allocation)
 *
 * Returns the key-slot buffer size needed to store the key after import.
 * Since we store plaintext in ITS, return plaintext size regardless of
 * whether the input is plaintext or a blob.
 * ========================================================================= */

size_t sgi_opaque_size_function(const psa_key_attributes_t *attributes,
                                const uint8_t *data,
                                size_t data_length)
{
    size_t plain_key_len = get_plain_key_size(attributes);
    (void) data;
    (void) data_length;

    /* Key slot stores plaintext */
    return plain_key_len;
}

/* =========================================================================
 * sgi_opaque_get_key_buffer_size  (called by PSA core for generate/derive)
 *
 * Returns the key-slot buffer size needed to store a generated key.
 * Since we store plaintext in ITS, return plaintext size.
 *
 * Built-in keys are the exception: the core calls this
 * before psa_driver_wrapper_get_builtin_key(), and that entry point emits a
 * 4-byte opaque DESCRIPTOR rather than key material, so the slot must be sized
 * for the descriptor. Sizing it for the material instead would both over-
 * allocate and imply the root key bytes are meant to live in a core-managed
 * slot, which they are not - see mcux_psa_sgi_builtin_keys.h.
 * ========================================================================= */

size_t sgi_opaque_get_key_buffer_size(const psa_key_attributes_t *attributes)
{
    psa_key_id_t key_id = MBEDTLS_SVC_KEY_ID_GET_KEY_ID(psa_get_key_id(attributes));

    if (MCUX_PSA_SGI_IS_BUILTIN_KEY_ID(key_id)) {
        return (size_t) SGI_BUILTIN_KEY_DESCRIPTOR_SIZE;
    }

    return get_plain_key_size(attributes);
}
