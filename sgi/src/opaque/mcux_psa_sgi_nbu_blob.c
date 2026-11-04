/*
 * Copyright 2026 NXP
 *
 * SPDX-License-Identifier: BSD-3-Clause
 */

/**
 * @file  mcux_psa_sgi_nbu_blob.c
 * @brief NBU built-in key management and ESK / EIRK export wrapping for the
 *        BLE Advanced Secure Mode opaque key locations.
 *
 * Two 16-byte "built-in" keys (NBU_DKEY_SK and NBU_DKEY_IRK) are generated
 * randomly once per boot and published to the NBU by writing them into the
 * BRIC key registers (KEY0 / KEY1) that feed the PKB bus. The NBU firmware
 * selects the key it needs (BRIC_CONFIG.KEY_INDEX) and moves it to the LTC;
 * this driver never writes KEY_INDEX.
 * Export wrapping is a single-block AES-128 ECB encryption (the BLE e()
 * function):
 *
 *   ESK  = e(NBU_DKEY_SK,  SK)
 *   EIRK = e(NBU_DKEY_IRK, IRK)
 *
 * The resulting 16-byte blob is consumed by the LE controller over the PKB bus.
 */


#include <string.h>

#include "psa/crypto.h"
#include "fsl_device_registers.h"


#include <mcuxClMemory_Clear.h>

#include "mcux_psa_sgi_nbu_blob.h"
#include "mcux_psa_sgi_common_key_management.h"
#include "mcux_psa_sgi_common_init.h"
#include "mcux_psa_sgi_entropy.h"

/* =========================================================================
 * Module-private state
 *
 * The two NBU built-in keys are generated once per boot and cached here.
 * ========================================================================= */

static uint8_t s_nbu_dkey_sk[SGI_NBU_KEY_SIZE];
static uint8_t s_nbu_dkey_irk[SGI_NBU_KEY_SIZE];
static bool    s_nbu_keys_valid = false;
static bool    s_nbu_keys_published = false;

/* =========================================================================
 * Internal: publish the NBU keys to the BRIC (PKB) key registers
 *
 * The two 16-byte keys are stored in the BRIC key_store that feeds the PKB
 * bus to the NBU / LE controller: NBU_DKEY_SK into KEY0 and NBU_DKEY_IRK
 * into KEY1. Selecting a key for the LTC (KEY_INDEX) is left to the NBU
 * firmware.
 * ========================================================================= */

static uint32_t sgi_nbu_load_le32(const uint8_t *p)
{
    return ((uint32_t) p[0]) |
           ((uint32_t) p[1] << 8) |
           ((uint32_t) p[2] << 16) |
           ((uint32_t) p[3] << 24);
}

static void sgi_nbu_publish_keys(const uint8_t *dkey_sk,
                                 const uint8_t *dkey_irk)
{
    BRIC_Type *bric  = BRIC;
    const size_t words = SGI_NBU_KEY_SIZE / sizeof(uint32_t);
    size_t     i;

    /* Write each key register block completely before starting the next one.
     * Interleaving KEY0 / KEY1 word writes could leave the controller
     * observing a half-updated key pair if it samples between writes.
     * NBU_DKEY_SK -> KEY0 (PKB), NBU_DKEY_IRK -> KEY1 (PKB). */
    for (i = 0u; i < words; i++) {
        bric->KEY0[i] = sgi_nbu_load_le32(&dkey_sk[i * sizeof(uint32_t)]);
    }
    for (i = 0u; i < words; i++) {
        bric->KEY1[i] = sgi_nbu_load_le32(&dkey_irk[i * sizeof(uint32_t)]);
    }

    /* Ensure all key-register stores complete (and are visible to the NBU
     * controller over the PKB bus) before any subsequent operation that
     * relies on the shared keys. */
    __DSB();
}


/* =========================================================================
 * sgi_nbu_keys_generate_if_needed
 *
 * Entropy only - no BRIC access, so this is safe to call at PSA crypto init
 * before the radio / NBU power domain is up (see header for the rationale).
 * ========================================================================= */

psa_status_t sgi_nbu_keys_generate_if_needed(void)
{
    psa_status_t status;
    size_t       estimate_bits = 0u;

    if (s_nbu_keys_valid) {
        return PSA_SUCCESS;
    }

    /* Generate the key material WITHOUT holding sgi_hwcrypto_mutex.
     * sgi_get_entropy() takes the same (non-recursive) mutex internally, so
     * calling it while holding the lock would deadlock. */
    status = sgi_get_entropy(0u, &estimate_bits, s_nbu_dkey_sk, sizeof(s_nbu_dkey_sk));
    if (PSA_SUCCESS != status) {
        return PSA_ERROR_INSUFFICIENT_ENTROPY;
    }

    status = sgi_get_entropy(0u, &estimate_bits, s_nbu_dkey_irk, sizeof(s_nbu_dkey_irk));
    if (PSA_SUCCESS != status) {
        return PSA_ERROR_INSUFFICIENT_ENTROPY;
    }

    s_nbu_keys_valid = true;
    return PSA_SUCCESS;
}

/* =========================================================================
 * sgi_nbu_keys_publish_to_nbu
 *
 * Touches the BRIC registers, which live in the radio block. The caller must
 * ensure the RF / NBU power domain is already powered and clocked; see the
 * header for details. Idempotent, but re-callable on purpose so the keys can
 * be re-published after an NBU power cycle.
 *
 * The SGI mutex only serializes host-side users. It does not arbitrate with
 * the NBU, so the caller must invoke this while the NBU is not using BRIC
 * (before the link layer starts, or between connections).
 * ========================================================================= */

psa_status_t sgi_nbu_keys_publish_to_nbu(void)
{
    psa_status_t status;

    if (!s_nbu_keys_valid) {
        return PSA_ERROR_BAD_STATE;
    }

    if (mcux_mutex_lock(&sgi_hwcrypto_mutex) != 0) {
        return PSA_ERROR_SERVICE_FAILURE;
    }

    sgi_nbu_publish_keys(s_nbu_dkey_sk, s_nbu_dkey_irk);
    s_nbu_keys_published = true;
    status               = PSA_SUCCESS;

    if (mcux_mutex_unlock(&sgi_hwcrypto_mutex) != 0) {
        status = PSA_ERROR_SERVICE_FAILURE;
    }
    return status;
}

/* =========================================================================
 * sgi_nbu_keys_init_if_needed  (generate + publish)
 * ========================================================================= */

psa_status_t sgi_nbu_keys_init_if_needed(void)
{
    psa_status_t status = sgi_nbu_keys_generate_if_needed();
    if (PSA_SUCCESS != status) {
        return status;
    }

    if (s_nbu_keys_published) {
        return PSA_SUCCESS;
    }

    return sgi_nbu_keys_publish_to_nbu();
}

/* =========================================================================
 * sgi_nbu_keys_are_ready
 *
 * Reports on the key MATERIAL only; s_nbu_keys_published tracks publication
 * separately and is deliberately not consulted here (see the header).
 * ========================================================================= */

bool sgi_nbu_keys_are_ready(void)
{
    return s_nbu_keys_valid;
}

/* =========================================================================
 * sgi_nbu_keys_refresh
 *
 * Run-time re-keying
 * Deliberately NOT idempotent: clear the valid flag first so the generate
 * step cannot short-circuit, then re-publish to BRIC.
 * ========================================================================= */

psa_status_t sgi_nbu_keys_refresh(void)
{
    psa_status_t status;

    /* Force regeneration: drop both flags so generate_if_needed() draws fresh
     * material and publish_to_nbu() re-publishes it. Zeroizing the old bytes
     * here also means a failed RNG cannot leave the previous keys in use,
     * which would silently make the "refresh" a no-op from the caller's point
     * of view. */
    sgi_nbu_keys_zeroize();

    status = sgi_nbu_keys_generate_if_needed();
    if (PSA_SUCCESS != status) {
        return status;
    }

    return sgi_nbu_keys_publish_to_nbu();
}

/* =========================================================================
 * sgi_nbu_keys_zeroize
 * ========================================================================= */

void sgi_nbu_keys_zeroize(void)
{
    MCUX_CSSL_FP_FUNCTION_CALL_VOID_BEGIN(clr_sk_token,
                                          mcuxClMemory_clear(s_nbu_dkey_sk,
                                                             sizeof(s_nbu_dkey_sk),
                                                             sizeof(s_nbu_dkey_sk)));
    (void) clr_sk_token;
    MCUX_CSSL_FP_FUNCTION_CALL_VOID_END();

    MCUX_CSSL_FP_FUNCTION_CALL_VOID_BEGIN(clr_irk_token,
                                          mcuxClMemory_clear(s_nbu_dkey_irk,
                                                             sizeof(s_nbu_dkey_irk),
                                                             sizeof(s_nbu_dkey_irk)));
    (void) clr_irk_token;
    MCUX_CSSL_FP_FUNCTION_CALL_VOID_END();

    s_nbu_keys_valid     = false;
    s_nbu_keys_published = false;
}

/* =========================================================================
 * Internal: common wrap path (validate, ensure keys, ECB e())
 *
 * Precondition: the NBU built-in keys must already be initialized
 * (s_nbu_keys_valid == true), i.e. sgi_nbu_keys_init_if_needed() must have
 * succeeded before this function is called. @p wrap_key points at one of the
 * cached built-in keys (s_nbu_dkey_sk / s_nbu_dkey_irk); wrapping with an
 * uninitialized (all-zero) key would silently produce an invalid blob, so the
 * precondition is enforced with a runtime guard below.
 * ========================================================================= */

static psa_status_t sgi_nbu_wrap(const uint8_t *wrap_key,
                                 const uint8_t *plain,
                                 size_t plain_len,
                                 uint8_t *blob,
                                 size_t blob_size,
                                 size_t *blob_len)
{
    psa_status_t status;

    if ((plain == NULL) || (blob == NULL) || (blob_len == NULL)) {
        return PSA_ERROR_INVALID_ARGUMENT;
    }
    if (plain_len != SGI_NBU_KEY_SIZE) {
        return PSA_ERROR_INVALID_ARGUMENT;
    }
    if (blob_size < SGI_NBU_BLOB_SIZE) {
        return PSA_ERROR_BUFFER_TOO_SMALL;
    }

    /* Guard against wrapping with an uninitialized (all-zero) built-in key. */
    if (!s_nbu_keys_valid) {
        return PSA_ERROR_BAD_STATE;
    }

    if (mcux_mutex_lock(&sgi_hwcrypto_mutex) != 0) {
        return PSA_ERROR_SERVICE_FAILURE;
    }

    /* blob = e(wrap_key, plain), single-block AES-128 ECB.
     * The lock is already held here, so use the non-locking helper. */
    status = sgi_aes_ecb_block_unlocked(wrap_key, SGI_NBU_KEY_SIZE,
                                        plain, SGI_NBU_BLOB_SIZE, blob);
    if (PSA_SUCCESS == status) {
        *blob_len = SGI_NBU_BLOB_SIZE;
    }

    if (mcux_mutex_unlock(&sgi_hwcrypto_mutex) != 0) {
        if (status == PSA_SUCCESS) {
            status = PSA_ERROR_SERVICE_FAILURE;
        }
    }

    return status;
}

/* =========================================================================
 * sgi_nbu_esk_wrap
 * ========================================================================= */

psa_status_t sgi_nbu_esk_wrap(const uint8_t *sk,
                              size_t sk_len,
                              uint8_t *blob,
                              size_t blob_size,
                              size_t *blob_len)
{
    psa_status_t status = sgi_nbu_keys_init_if_needed();
    if (PSA_SUCCESS != status) {
        return status;
    }

    return sgi_nbu_wrap(s_nbu_dkey_sk, sk, sk_len, blob, blob_size, blob_len);
}

/* =========================================================================
 * sgi_nbu_eirk_wrap
 * ========================================================================= */

psa_status_t sgi_nbu_eirk_wrap(const uint8_t *irk,
                               size_t irk_len,
                               uint8_t *blob,
                               size_t blob_size,
                               size_t *blob_len)
{
    psa_status_t status = sgi_nbu_keys_init_if_needed();
    if (PSA_SUCCESS != status) {
        return status;
    }

    return sgi_nbu_wrap(s_nbu_dkey_irk, irk, irk_len, blob, blob_size, blob_len);
}
