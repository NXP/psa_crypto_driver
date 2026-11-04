/*
 * Copyright 2026 NXP
 *
 * SPDX-License-Identifier: BSD-3-Clause
 */

/**
 * @file  mcux_psa_sgi_builtin_keys.c
 * @brief PSA built-in key identities for the three SGI opaque root keys
 *        (SSRK, NBU_DKEY_SK, NBU_DKEY_IRK).
 *
 * This file implements identity and policy only. The key MATERIAL lives in the
 * modules that own it - mcux_psa_sgi_duk_blob.c (SSRK) and
 * mcux_psa_sgi_nbu_blob.c (NBU_DKEY_SK / NBU_DKEY_IRK) - and is never copied
 * out through this entry point; see the header for the reasoning.
 *
 * The PSA core reaches this code as follows:
 *
 *   psa_get_key_attributes(builtin_id)            (or any use of the key)
 *     -> psa_get_and_lock_key_slot()
 *          -> psa_load_builtin_key_into_slot()
 *               -> mbedtls_psa_platform_get_builtin_key()   platform hook,
 *                                                           maps id -> slot
 *               -> psa_driver_wrapper_get_key_buffer_size()
 *               -> psa_driver_wrapper_get_builtin_key()     dispatch on
 *                                                           location
 *                    -> sgi_opaque_get_builtin_key()        this file
 */

#include <string.h>

#include "psa/crypto.h"

#include "mcux_psa_sgi_builtin_keys.h"
#include "mcux_psa_sgi_opaque_key_locations.h"
#include "mcux_psa_sgi_duk_blob.h"
#include "mcux_psa_sgi_nbu_blob.h"

/* =========================================================================
 * Internal: per-slot descriptor table
 *
 * One row per root key. Keeping the policy in a table rather than in a
 * switch body makes the three key identities reviewable side by side, which
 * matters because the important security property here is a NEGATIVE one:
 * none of the usage masks contains PSA_KEY_USAGE_EXPORT.
 * ========================================================================= */

typedef struct {
    psa_drv_slot_number_t slot;
    psa_key_id_t          key_id;
    psa_key_location_t    location;
    psa_key_type_t        key_type;
    size_t                key_bits;
    psa_key_usage_t       usage;
    psa_algorithm_t       alg;
} sgi_builtin_key_desc_t;

/* AES-CCM with an 8-byte tag: the DUK blob format */
#define SGI_SSRK_AEAD_ALG \
        PSA_ALG_AEAD_WITH_SHORTENED_TAG(PSA_ALG_CCM, SGI_DUK_BLOB_TAG_SIZE)

static const sgi_builtin_key_desc_t k_sgi_builtin_keys[] = {
    {
        /* SSRK - seals and unseals DUK blobs, so it
         * needs both directions. */
        .slot     = PSA_SGI_BUILTIN_SLOT_SSRK,
        .key_id   = PSA_KEY_ID_NXP_SGI_SSRK,
        .location = PSA_CRYPTO_SGI_LOCATION_DUK_BLOB_STORAGE,
        .key_type = PSA_KEY_TYPE_AES,
        .key_bits = 256u,
        .usage    = PSA_KEY_USAGE_ENCRYPT | PSA_KEY_USAGE_DECRYPT,
        .alg      = SGI_SSRK_AEAD_ALG,
    },
#if defined(PSA_CRYPTO_DRIVER_SGI_NBU)
    {
        /* NBU_DKEY_SK - only ever used to WRAP an outgoing session key
         * (ESK = e(NBU_DKEY_SK, SK)). The NBU does the unwrapping, so no
         * DECRYPT here. */
        .slot     = PSA_SGI_BUILTIN_SLOT_NBU_DKEY_SK,
        .key_id   = PSA_KEY_ID_NXP_NBU_DKEY_SK,
        .location = PSA_CRYPTO_SGI_LOCATION_NBU_ESK_BLOB_STORAGE,
        .key_type = PSA_KEY_TYPE_AES,
        .key_bits = 128u,
        .usage    = PSA_KEY_USAGE_ENCRYPT,
        .alg      = PSA_ALG_ECB_NO_PADDING,
    },
    {
        /* NBU_DKEY_IRK - same one-way role for the IRK
         * (EIRK = e(NBU_DKEY_IRK, IRK)). */
        .slot     = PSA_SGI_BUILTIN_SLOT_NBU_DKEY_IRK,
        .key_id   = PSA_KEY_ID_NXP_NBU_DKEY_IRK,
        .location = PSA_CRYPTO_SGI_LOCATION_NBU_EIRK_BLOB_STORAGE,
        .key_type = PSA_KEY_TYPE_AES,
        .key_bits = 128u,
        .usage    = PSA_KEY_USAGE_ENCRYPT,
        .alg      = PSA_ALG_ECB_NO_PADDING,
    },
#endif /* PSA_CRYPTO_DRIVER_SGI_NBU */
};

#define SGI_BUILTIN_KEY_COUNT \
        (sizeof(k_sgi_builtin_keys) / sizeof(k_sgi_builtin_keys[0]))

static const sgi_builtin_key_desc_t *find_desc_by_slot(psa_drv_slot_number_t slot)
{
    size_t i;

    for (i = 0u; i < SGI_BUILTIN_KEY_COUNT; i++) {
        if (k_sgi_builtin_keys[i].slot == slot) {
            return &k_sgi_builtin_keys[i];
        }
    }
    return NULL;
}

static const sgi_builtin_key_desc_t *find_desc_by_id(psa_key_id_t key_id)
{
    size_t i;

    for (i = 0u; i < SGI_BUILTIN_KEY_COUNT; i++) {
        if (k_sgi_builtin_keys[i].key_id == key_id) {
            return &k_sgi_builtin_keys[i];
        }
    }
    return NULL;
}

/* =========================================================================
 * Internal: has the material behind this identity actually been created.
 *
 * Reporting PSA_ERROR_BAD_STATE is better than handing back a valid-looking
 * key whose first use would fail deep inside a wrap operation. All three keys
 * are produced by psa_sgi_transparent_init() (see mcux_psa_sgi_init.c).
 * ========================================================================= */

static bool desc_material_is_ready(const sgi_builtin_key_desc_t *desc)
{
    if (desc->slot == PSA_SGI_BUILTIN_SLOT_SSRK) {
        return sgi_ssrk_is_ready();
    }

#if defined(PSA_CRYPTO_DRIVER_SGI_NBU)
    /* Both NBU keys are generated together by a single entropy step. */
    return sgi_nbu_keys_are_ready();
#else
    return false;
#endif /* PSA_CRYPTO_DRIVER_SGI_NBU */
}

/* =========================================================================
 * sgi_platform_get_builtin_key
 *
 * Key ID -> (lifetime, slot). Split out of the Mbed TLS platform hook so a
 * platform that supplies its own mbedtls_psa_platform_get_builtin_key() - TF-M
 * does - can chain into it rather than conflict with it at link time.
 * ========================================================================= */

psa_status_t sgi_platform_get_builtin_key(mbedtls_svc_key_id_t key_id,
                                          psa_key_lifetime_t *lifetime,
                                          psa_drv_slot_number_t *slot_number)
{
    psa_key_id_t id = MBEDTLS_SVC_KEY_ID_GET_KEY_ID(key_id);
    const sgi_builtin_key_desc_t *desc = find_desc_by_id(id);

    if (desc == NULL) {
        return PSA_ERROR_DOES_NOT_EXIST;
    }
    if ((lifetime == NULL) || (slot_number == NULL)) {
        return PSA_ERROR_INVALID_ARGUMENT;
    }

    /* Read-only persistence: these keys exist for the lifetime of the boot and
     * cannot be destroyed or overwritten through the PSA key-management API.
     * Re-keying the NBU pair is an explicit driver call
     * (sgi_nbu_keys_refresh()), not a psa_destroy_key() + psa_generate_key(). */
    *lifetime = PSA_KEY_LIFETIME_FROM_PERSISTENCE_AND_LOCATION(
        PSA_KEY_PERSISTENCE_READ_ONLY, desc->location);
    *slot_number = desc->slot;

    return PSA_SUCCESS;
}

/* =========================================================================
 * sgi_opaque_get_builtin_key
 *
 * PSA opaque-driver get_builtin_key entry point.
 * ========================================================================= */

psa_status_t sgi_opaque_get_builtin_key(psa_drv_slot_number_t slot_number,
                                        psa_key_attributes_t *attributes,
                                        uint8_t *key_buffer,
                                        size_t key_buffer_size,
                                        size_t *key_buffer_length)
{
    const sgi_builtin_key_desc_t *desc = find_desc_by_slot(slot_number);

    if (desc == NULL) {
        return PSA_ERROR_DOES_NOT_EXIST;
    }
    if (attributes == NULL) {
        return PSA_ERROR_INVALID_ARGUMENT;
    }

    if (!desc_material_is_ready(desc)) {
        return PSA_ERROR_BAD_STATE;
    }

    psa_set_key_id(attributes,
                   mbedtls_svc_key_id_make(0u, desc->key_id));
    psa_set_key_lifetime(attributes,
                         PSA_KEY_LIFETIME_FROM_PERSISTENCE_AND_LOCATION(
                             PSA_KEY_PERSISTENCE_READ_ONLY, desc->location));
    psa_set_key_type(attributes, desc->key_type);
    psa_set_key_bits(attributes, desc->key_bits);
    psa_set_key_usage_flags(attributes, desc->usage);
    psa_set_key_algorithm(attributes, desc->alg);

    /* The PSA core may probe for the required buffer size with a NULL buffer;
     * report the size and let it call again. */
    if ((key_buffer == NULL) || (key_buffer_length == NULL)) {
        return PSA_ERROR_BUFFER_TOO_SMALL;
    }
    if (key_buffer_size < SGI_BUILTIN_KEY_DESCRIPTOR_SIZE) {
        return PSA_ERROR_BUFFER_TOO_SMALL;
    }

    /* Descriptor, not key material: the built-in key ID, big-endian, matching
     * the byte order the DUK blob metadata uses. */
    key_buffer[0] = (uint8_t) ((desc->key_id >> 24u) & 0xFFu);
    key_buffer[1] = (uint8_t) ((desc->key_id >> 16u) & 0xFFu);
    key_buffer[2] = (uint8_t) ((desc->key_id >> 8u) & 0xFFu);
    key_buffer[3] = (uint8_t) (desc->key_id & 0xFFu);

    *key_buffer_length = SGI_BUILTIN_KEY_DESCRIPTOR_SIZE;

    return PSA_SUCCESS;
}
