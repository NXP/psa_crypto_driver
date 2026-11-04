/*
 * Copyright 2026 NXP
 *
 * SPDX-License-Identifier: BSD-3-Clause
 */

#ifndef MCUX_PSA_SGI_NBU_BLOB_H
#define MCUX_PSA_SGI_NBU_BLOB_H

/**
 * @file  mcux_psa_sgi_nbu_blob.h
 * @brief NBU built-in key management and ESK / EIRK export wrapping for the
 *        BLE Advanced Secure Mode opaque key locations.
 *
 * Two 16-byte "built-in" keys are generated randomly once per boot at PSA
 * crypto init and are published to the NBU by writing them into the BRIC key
 * registers (KEY0 / KEY1) that feed the PKB bus:
 *
 *   NBU_DKEY_SK  : wraps the session key (SK) exported from
 *                  PSA_CRYPTO_SGI_LOCATION_NBU_ESK_BLOB_STORAGE.
 *   NBU_DKEY_IRK : wraps the IRK exported from
 *                  PSA_CRYPTO_SGI_LOCATION_NBU_EIRK_BLOB_STORAGE.
 *
 * Export wrapping is a single-block AES-128 ECB encryption (the BLE e()
 * function), producing a 16-byte blob that the LE controller decrypts over
 * the PKB bus:
 *
 *   ESK  = e(NBU_DKEY_SK,  SK)
 *   EIRK = e(NBU_DKEY_IRK, IRK)
 *
 * Division of responsibility with the NBU firmware:
 *   - This driver only stores the two keys in BRIC KEY0 / KEY1. It does NOT
 *     write BRIC_CONFIG.KEY_INDEX and never moves a key into the LTC.
 *   - The NBU firmware owns the BRIC key_store -> LTC transfer: it selects
 *     KEY0 or KEY1 by writing KEY_INDEX when it needs to unwrap an ESK or an
 *     EIRK blob.
 *   - BRIC has no hardware arbitration between the host and the NBU. The
 *     publish step must therefore only run while the NBU is not using BRIC:
 *     after radio bring-up but before the link layer starts, or between
 *     connections (see sgi_nbu_keys_publish_to_nbu()).
 */

#include <stdbool.h>

#include "psa/crypto.h"

#ifdef __cplusplus
extern "C" {
#endif

/** NBU built-in key size (128-bit). */
#define SGI_NBU_KEY_SIZE   (16u)

/** ESK / EIRK export blob size (single AES-128 block). */
#define SGI_NBU_BLOB_SIZE  (16u)

/**
 * @brief Generate (once per boot) the NBU_DKEY_SK and NBU_DKEY_IRK key material.
 *
 * Entropy only - this touches the SGI/TRNG and the module-static caches, and
 * does NOT access the BRIC registers. It is therefore safe to call early, e.g.
 * from psa_crypto_init() via psa_sgi_transparent_init(), before the radio /
 * NBU power domain has been brought up.
 *
 * Keys are generated on the first call after reset and the
 * cached copies are reused thereafter.
 *
 * @retval PSA_SUCCESS                     Key material is ready.
 * @retval PSA_ERROR_INSUFFICIENT_ENTROPY  RNG failed.
 */
psa_status_t sgi_nbu_keys_generate_if_needed(void);

/**
 * @brief Publish the NBU built-in keys to the NBU over the PKB bus.
 *
 * Writes NBU_DKEY_SK into BRIC KEY0 and NBU_DKEY_IRK into BRIC KEY1. The keys
 * are only stored in the BRIC key_store; selecting one of them for the LTC
 * (BRIC_CONFIG.KEY_INDEX) is done by the NBU firmware, not by this driver.
 *
 * IMPORTANT - power-domain precondition: the BRIC peripheral lives in the
 * radio block, so the RF / NBU power domain must already be powered and 
 * clocked when this is called. 
 * Crypto init (CRYPTO_InitHardware / psa_sgi_transparent_init) does
 * NOT bring that domain up, which is why the publish step is separated from
 * key generation and is NOT performed at psa_crypto_init() time.
 *
 * IMPORTANT - timing precondition: the host-side SGI mutex taken here does
 * not serialize against the NBU, and BRIC has no host / NBU arbitration.
 * Call this only while the NBU is not using the BRIC key_store: after radio
 * bring-up but before the link layer is started, or between connections.
 *
 * Call this once the radio has been initialized (typically from the BLE stack
 * / application radio bring-up). It is idempotent and may be called again to
 * re-publish the keys, e.g. after the NBU has been power-cycled.
 *
 * @retval PSA_SUCCESS             Keys published to the NBU.
 * @retval PSA_ERROR_BAD_STATE     Key material has not been generated yet.
 * @retval PSA_ERROR_SERVICE_FAILURE  Mutex failure.
 */
psa_status_t sgi_nbu_keys_publish_to_nbu(void);

/**
 * @brief Generate the NBU keys if needed and publish them to the NBU.
 *
 * Convenience wrapper: sgi_nbu_keys_generate_if_needed() followed by
 * sgi_nbu_keys_publish_to_nbu(). Used by the ESK / EIRK export paths so a
 * wrap always works even if the application never called the publish step
 * explicitly. Carries the same radio power-domain precondition as
 * sgi_nbu_keys_publish_to_nbu().
 *
 * @retval PSA_SUCCESS                     Keys are ready and published.
 * @retval PSA_ERROR_INSUFFICIENT_ENTROPY  RNG failed.
 */
psa_status_t sgi_nbu_keys_init_if_needed(void);

/**
 * @brief Check whether the NBU built-in key material exists.
 *
 * Reports only on the key MATERIAL, not on whether it has been published to
 * the NBU over BRIC. Used by the PSA built-in key entry point
 * (sgi_opaque_get_builtin_key) so it can return PSA_ERROR_BAD_STATE instead of
 * describing a key that has not been generated yet.
 *
 * @return true if NBU_DKEY_SK and NBU_DKEY_IRK have been generated.
 */
bool sgi_nbu_keys_are_ready(void);

/**
 * @brief Re-generate the NBU built-in keys and re-publish them to the NBU.
 *
 * Unlike sgi_nbu_keys_generate_if_needed(), this is NOT idempotent: it always
 * creates fresh key material, then publishes it.
 *
 * Consequences the caller must accept, in order:
 *   - every previously exported ESK / EIRK blob becomes undecryptable by the
 *     NBU, because the key that wrapped them no longer exists anywhere;
 *   - the controller must be ready to re-read BRIC KEY0 / KEY1, since the
 *     publish step overwrites them.
 * In practice this means refreshing between connections, not during one.
 *
 * Carries the same radio power-domain precondition as
 * sgi_nbu_keys_publish_to_nbu(): the RF / NBU domain must be powered.
 *
 * @retval PSA_SUCCESS                     New keys generated and published.
 * @retval PSA_ERROR_INSUFFICIENT_ENTROPY  RNG failed; previous keys are
 *                                         zeroized and the driver is left in
 *                                         the not-ready state.
 * @retval PSA_ERROR_SERVICE_FAILURE       Mutex failure during publish.
 */
psa_status_t sgi_nbu_keys_refresh(void);

/**
 * @brief Zeroize the cached NBU built-in keys (e.g. on psa_crypto_deinit()).
 */
void sgi_nbu_keys_zeroize(void);

/**
 * @brief Wrap a plaintext session key (SK) into a 16-byte ESK blob.
 *
 * ESK = e(NBU_DKEY_SK, SK), single-block AES-128 ECB.
 *
 * @param[in]  sk         Plaintext session key. Must be SGI_NBU_KEY_SIZE bytes.
 * @param[in]  sk_len     Length of @p sk; must equal SGI_NBU_KEY_SIZE.
 * @param[out] blob       Output buffer for the ESK blob.
 * @param[in]  blob_size  Size of @p blob; must be >= SGI_NBU_BLOB_SIZE.
 * @param[out] blob_len   Set to SGI_NBU_BLOB_SIZE on success.
 *
 * @retval PSA_SUCCESS on success.
 * @retval PSA_ERROR_INVALID_ARGUMENT  Bad input length.
 * @retval PSA_ERROR_BUFFER_TOO_SMALL  Output buffer too small.
 * @retval PSA_ERROR_HARDWARE_FAILURE  SGI/AES operation failed.
 */
psa_status_t sgi_nbu_esk_wrap(const uint8_t *sk,
                              size_t sk_len,
                              uint8_t *blob,
                              size_t blob_size,
                              size_t *blob_len);

/**
 * @brief Wrap a plaintext IRK into a 16-byte EIRK blob.
 *
 * EIRK = e(NBU_DKEY_IRK, IRK), single-block AES-128 ECB.
 *
 * @param[in]  irk        Plaintext IRK. Must be SGI_NBU_KEY_SIZE bytes.
 * @param[in]  irk_len    Length of @p irk; must equal SGI_NBU_KEY_SIZE.
 * @param[out] blob       Output buffer for the EIRK blob.
 * @param[in]  blob_size  Size of @p blob; must be >= SGI_NBU_BLOB_SIZE.
 * @param[out] blob_len   Set to SGI_NBU_BLOB_SIZE on success.
 *
 * @retval PSA_SUCCESS on success.
 * @retval PSA_ERROR_INVALID_ARGUMENT  Bad input length.
 * @retval PSA_ERROR_BUFFER_TOO_SMALL  Output buffer too small.
 * @retval PSA_ERROR_HARDWARE_FAILURE  SGI/AES operation failed.
 */
psa_status_t sgi_nbu_eirk_wrap(const uint8_t *irk,
                               size_t irk_len,
                               uint8_t *blob,
                               size_t blob_size,
                               size_t *blob_len);

#ifdef __cplusplus
}
#endif

#endif /* MCUX_PSA_SGI_NBU_BLOB_H */
