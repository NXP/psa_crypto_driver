/*
 * Copyright 2025-2026 NXP
 *
 *
 * SPDX-License-Identifier: BSD-3-Clause
 */

#include "mcux_psa_sgi_init.h" /* ELE Crypto port layer */

#if defined(PSA_CRYPTO_DRIVER_SGI_OPAQUE)
#include "mcux_psa_sgi_duk_blob.h"  /* sgi_ssrk_derive_if_needed / _zeroize     */
#endif /* PSA_CRYPTO_DRIVER_SGI_OPAQUE */
#if defined(PSA_CRYPTO_DRIVER_SGI_NBU)
#include "mcux_psa_sgi_nbu_blob.h"  /* sgi_nbu_keys_generate_if_needed / _zeroize */
#endif /* PSA_CRYPTO_DRIVER_SGI_NBU */

psa_status_t psa_sgi_transparent_init(void)
{
    psa_status_t status = CRYPTO_InitHardware();

    if (PSA_SUCCESS != status) {
        return status;
    }

#if defined(PSA_CRYPTO_DRIVER_SGI_OPAQUE)
    /* Derive the DUK-anchored Secure Storage Root Key used to seal / unseal
     * DUK blobs. */
    status = sgi_ssrk_derive_if_needed();
    if (PSA_SUCCESS != status) {
        return status;
    }
#endif /* PSA_CRYPTO_DRIVER_SGI_OPAQUE */

#if defined(PSA_CRYPTO_DRIVER_SGI_NBU)
    /* BLE Advanced Secure Mode (radio devices with BRIC only): generate the
     * two NBU built-in keys (NBU_DKEY_SK / NBU_DKEY_IRK) up front, so they
     * exist as soon as the crypto service is up.
     *
     * Only the key MATERIAL is generated here. Publishing the keys to the NBU
     * writes the BRIC KEY0 / KEY1 registers, and BRIC lives in the radio block -
     * that power domain is NOT brought up by CRYPTO_InitHardware(), so writing
     * it here could fault or be silently dropped. The publish step is
     * therefore left to sgi_nbu_keys_publish_to_nbu(), which the application /
     * BLE stack must call after radio bring-up. */
    status = sgi_nbu_keys_generate_if_needed();
    if (PSA_SUCCESS != status) {
        return status;
    }
#endif /* PSA_CRYPTO_DRIVER_SGI_NBU */

    return PSA_SUCCESS;
}

psa_status_t psa_sgi_transparent_free(void)
{
    /* Zeroize the cached key material before the HW is deinit. */
#if defined(PSA_CRYPTO_DRIVER_SGI_NBU)
    sgi_nbu_keys_zeroize();
#endif /* PSA_CRYPTO_DRIVER_SGI_NBU */
#if defined(PSA_CRYPTO_DRIVER_SGI_OPAQUE)
    sgi_ssrk_zeroize();
#endif /* PSA_CRYPTO_DRIVER_SGI_OPAQUE */

    return CRYPTO_DeinitHardware();
}
