/*
 * Copyright 2026 NXP
 *
 * SPDX-License-Identifier: BSD-3-Clause
 */

#ifndef MCUX_PSA_SGI_BUILTIN_KEYS_H
#define MCUX_PSA_SGI_BUILTIN_KEYS_H

/**
 * @file  mcux_psa_sgi_builtin_keys.h
 * @brief PSA built-in key identities for the three SGI opaque root keys
 *
 *
 *   OEMFW_DIE_SecureStorage_RK_SK  256-bit AEAD key for DUK blob seal/unseal.
 *                                  Derived from the DUK by CKDF at crypto init.
 *   NBU_DKEY_SK                    128-bit key that wraps the session key on
 *                                  export from
 *                                  PSA_CRYPTO_SGI_LOCATION_NBU_ESK_BLOB_STORAGE.
 *   NBU_DKEY_IRK                   128-bit key that wraps the IRK on export
 *                                  from
 *                                  PSA_CRYPTO_SGI_LOCATION_NBU_EIRK_BLOB_STORAGE.
 *
 * Key material never leaves the driver
 * -----------------------------------
 * These are root/wrapping keys. Copying their bytes into the PSA core's key
 * slot would create a second copy of a device root secret in core-managed RAM
 * (and, under TF-M, a copy whose lifetime the driver no longer controls), for
 * no functional gain: nothing outside this driver performs a crypto operation
 * with them - they are consumed internally by sgi_duk_blob_seal() /
 * sgi_nbu_*_wrap().
 *
 * The get_builtin_key entry point therefore returns an opaque 4-byte
 * DESCRIPTOR (the built-in key ID, big-endian) rather than the key material.
 * The material stays in the module-static caches owned by
 * mcux_psa_sgi_duk_blob.c and mcux_psa_sgi_nbu_blob.c, and is zeroized by
 * psa_sgi_transparent_free().
 *
 * What the built-in identities buy us
 * -----------------------------------
 *   - psa_get_key_attributes() on a fixed ID reports the real type/bits/usage
 *     and policy of each root key, so the key set is discoverable and
 *     reviewable instead of being three invisible static arrays.
 *   - The usage policy is expressed in PSA terms and, notably, WITHOUT
 *     PSA_KEY_USAGE_EXPORT, which makes the "these must never be exportable"
 *     rule machine-checked by the PSA core rather than a code-reading
 *     convention.
 *   - It defines how the NBU keys are refreshed at run time: see
 *     sgi_nbu_keys_refresh().
 *
 * Key ID allocation
 * -----------------
 * The IDs sit in the Mbed TLS built-in range
 * [MBEDTLS_PSA_KEY_ID_BUILTIN_MIN .. MBEDTLS_PSA_KEY_ID_BUILTIN_MAX] =
 * [0x7fff0000 .. 0x7fffefff], and deliberately ABOVE the TF-M built-in range
 * [TFM_BUILTIN_KEY_ID_MIN .. TFM_BUILTIN_KEY_ID_MAX] =
 * [0x7fff815b .. 0x7fff817b] (see tfm_builtin_key_ids.h), so an SGI build and
 * a TF-M build can coexist without an ID collision.
 */

#include "psa/crypto.h"
#include "psa/crypto_extra.h"

#ifdef __cplusplus
extern "C" {
#endif

/* -------------------------------------------------------------------------
 * Built-in key IDs
 *
 * Chosen above TFM_BUILTIN_KEY_ID_MAX (0x7fff817b) to avoid collision.
 * ------------------------------------------------------------------------- */

/** Secure Storage Root Key - DUK-derived AES-256 key used to seal DUK blobs.*/
#define PSA_KEY_ID_NXP_SGI_SSRK        ((psa_key_id_t) 0x7fff8200u)

/** NBU session-key wrapping key. */
#define PSA_KEY_ID_NXP_NBU_DKEY_SK     ((psa_key_id_t) 0x7fff8201u)

/** NBU IRK wrapping key. */
#define PSA_KEY_ID_NXP_NBU_DKEY_IRK    ((psa_key_id_t) 0x7fff8202u)

/* -------------------------------------------------------------------------
 * Driver slot numbers
 *
 * The PSA core passes a psa_drv_slot_number_t to the driver's get_builtin_key
 * entry point; the platform hook (mbedtls_psa_platform_get_builtin_key) is
 * what maps a key ID to a slot. These are driver-private indices and bear no
 * relation to SGI hardware key slots.
 * ------------------------------------------------------------------------- */

#define PSA_SGI_BUILTIN_SLOT_SSRK          ((psa_drv_slot_number_t) 1u)
#define PSA_SGI_BUILTIN_SLOT_NBU_DKEY_SK   ((psa_drv_slot_number_t) 2u)
#define PSA_SGI_BUILTIN_SLOT_NBU_DKEY_IRK  ((psa_drv_slot_number_t) 3u)

/* -------------------------------------------------------------------------
 * Descriptor stored in the PSA key buffer
 * ------------------------------------------------------------------------- */

/**
 * Size of the opaque descriptor the driver places in the PSA key buffer for a
 * built-in key: the 4-byte big-endian built-in key ID. Never the key material.
 */
#define SGI_BUILTIN_KEY_DESCRIPTOR_SIZE  (4u)

/**
 * @brief True if @p key_id is one of the three SGI built-in key IDs.
 */
#define MCUX_PSA_SGI_IS_BUILTIN_KEY_ID(key_id)            \
        (((key_id) == PSA_KEY_ID_NXP_SGI_SSRK)            \
         || ((key_id) == PSA_KEY_ID_NXP_NBU_DKEY_SK)      \
         || ((key_id) == PSA_KEY_ID_NXP_NBU_DKEY_IRK))

/* -------------------------------------------------------------------------
 * Driver entry point
 * ------------------------------------------------------------------------- */

/**
 * @brief PSA opaque-driver get_builtin_key entry point for the SGI locations.
 *
 * Populates @p attributes with the built-in key's identity and policy, and
 * writes a 4-byte opaque descriptor (the built-in key ID) into @p key_buffer.
 * The key material itself is NOT copied out; see the file header.
 *
 * Attributes set per slot:
 *
 *   SSRK          id PSA_KEY_ID_NXP_SGI_SSRK, AES-256,
 *                 usage ENCRYPT|DECRYPT, alg AEAD CCM (8-byte tag),
 *                 location PSA_CRYPTO_SGI_LOCATION_DUK_BLOB_STORAGE.
 *   NBU_DKEY_SK   id PSA_KEY_ID_NXP_NBU_DKEY_SK, AES-128, usage ENCRYPT,
 *                 alg ECB no padding, location
 *                 PSA_CRYPTO_SGI_LOCATION_NBU_ESK_BLOB_STORAGE.
 *   NBU_DKEY_IRK  id PSA_KEY_ID_NXP_NBU_DKEY_IRK, AES-128, usage ENCRYPT,
 *                 alg ECB no padding, location
 *                 PSA_CRYPTO_SGI_LOCATION_NBU_EIRK_BLOB_STORAGE.
 *
 * None of them carry PSA_KEY_USAGE_EXPORT: these root keys must never be
 * exportable, and omitting the flag makes the PSA core enforce it.
 *
 * @param[in]  slot_number        One of PSA_SGI_BUILTIN_SLOT_*.
 * @param[out] attributes         Attributes of the built-in key.
 * @param[out] key_buffer         Receives the opaque descriptor.
 * @param[in]  key_buffer_size    Size of @p key_buffer.
 * @param[out] key_buffer_length  Set to SGI_BUILTIN_KEY_DESCRIPTOR_SIZE.
 *
 * @retval PSA_SUCCESS                 Attributes and descriptor returned.
 * @retval PSA_ERROR_DOES_NOT_EXIST    Unknown slot number.
 * @retval PSA_ERROR_BUFFER_TOO_SMALL  @p key_buffer_size too small.
 * @retval PSA_ERROR_BAD_STATE         The key material has not been produced
 *                                     yet (psa_crypto_init() not run, or the
 *                                     SSRK derivation failed).
 */
psa_status_t sgi_opaque_get_builtin_key(psa_drv_slot_number_t slot_number,
                                        psa_key_attributes_t *attributes,
                                        uint8_t *key_buffer,
                                        size_t key_buffer_size,
                                        size_t *key_buffer_length);

/**
 * @brief Map an SGI built-in key ID to its lifetime and driver slot number.
 *
 * This is the SGI half of the Mbed TLS platform hook
 * mbedtls_psa_platform_get_builtin_key(). It is exposed separately so a
 * platform that already provides that hook - TF-M does, in
 * secure_fw/partitions/crypto/crypto_library.c - can chain to it instead of
 * colliding with it at link time.
 *
 * @param[in]  key_id       Built-in key identifier.
 * @param[out] lifetime     Lifetime (persistence + location) of the key.
 * @param[out] slot_number  Driver slot number to pass to
 *                          sgi_opaque_get_builtin_key().
 *
 * @retval PSA_SUCCESS              @p key_id is an SGI built-in key.
 * @retval PSA_ERROR_DOES_NOT_EXIST @p key_id is not an SGI built-in key; the
 *                                  caller should try other providers.
 */
psa_status_t sgi_platform_get_builtin_key(mbedtls_svc_key_id_t key_id,
                                          psa_key_lifetime_t *lifetime,
                                          psa_drv_slot_number_t *slot_number);

#ifdef __cplusplus
}
#endif

#endif /* MCUX_PSA_SGI_BUILTIN_KEYS_H */
