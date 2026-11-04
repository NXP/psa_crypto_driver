/*
 * Copyright 2026 NXP
 *
 * SPDX-License-Identifier: BSD-3-Clause
 */

/**
 * @file  mcux_psa_sgi_ble_kdf.c
 * @brief BLE key-derivation implementations (F5 and NXP ESK)
 *
 * F5 (Bluetooth LE Secure Connections):
 *   SALT   = 0x6C888391_AAF5A538_60370BDB_5A6083BE (128-bit)
 *   T      = AES-CMAC_SALT(W)
 *   MacKey = AES-CMAC_T( 0x00 || keyID || N1 || N2 || A1 || A2 || 0x0100 )
 *   LTK    = AES-CMAC_T( 0x01 || keyID || N1 || N2 || A1 || A2 || 0x0100 )
 *
 * NXP ESK (BLE Advanced Secure Mode session key):
 *   SK = e(LTK, SKD)   where e() is the AES-128 block cipher (single-block ECB).
 */

#include <string.h>

#include "psa/crypto.h"

#include <mcuxClKey.h>
#include <mcuxClMac.h>
#include <mcuxClMacModes.h>
#include <mcuxClCipher.h>
#include <mcuxClCipherModes.h>
#include <mcuxClMemory_Clear.h>
#include "mcux_psa_sgi_session_helper.h"

#include <internal/mcuxClCipherModes_Sgi_Types.h>


#include "mcux_psa_sgi_ble_kdf.h"
#include "mcux_psa_sgi_common_key_management.h"
#include "mcux_psa_sgi_common_init.h"
#include "mcux_psa_sgi_opaque_key_locations.h"


/* =========================================================================
 * Constants
 * ========================================================================= */

/* F5 SALT: 0x6C888391_AAF5A538_60370BDB_5A6083BE (big-endian byte order). */
static const uint8_t k_f5_salt[SGI_BLE_KEY_SIZE] = {
    0x6Cu, 0x88u, 0x83u, 0x91u, 0xAAu, 0xF5u, 0xA5u, 0x38u,
    0x60u, 0x37u, 0x0Bu, 0xDBu, 0x5Au, 0x60u, 0x83u, 0xBEu
};

/* F5 output length field is fixed at 256 bits (0x0100), big-endian. */
#define SGI_BLE_F5_LENGTH_HI  (0x01u)
#define SGI_BLE_F5_LENGTH_LO  (0x00u)

/* CMAC input buffer for one F5 block:
 *   counter(1) + info(50) + length(2) = 53 bytes. */
#define SGI_BLE_F5_CMAC_INPUT_SIZE  (1u + SGI_BLE_F5_INFO_SIZE + 2u)

/* =========================================================================
 * Internal: AES-CMAC over a raw 16-byte key
 * ========================================================================= */

static psa_status_t sgi_aes_cmac(const uint8_t *key, size_t key_len,
                                 const uint8_t *input, size_t input_len,
                                 uint8_t *mac, size_t mac_size)
{
    psa_status_t status = PSA_ERROR_CORRUPTION_DETECTED;
    psa_key_attributes_t attributes = PSA_KEY_ATTRIBUTES_INIT;

    if (mac_size < SGI_BLE_KEY_SIZE) {
        return PSA_ERROR_BUFFER_TOO_SMALL;
    }

    /* Reject a key length that could not legitimately arrive here (max AES
     * key is 32 bytes) */
    if (key_len > 32u) {
        return PSA_ERROR_INVALID_ARGUMENT;
    }

    /* Describe a plaintext (LOCAL_STORAGE) AES key for the CMAC operation. */
    psa_set_key_type(&attributes, PSA_KEY_TYPE_AES);
    psa_set_key_bits(&attributes, PSA_BYTES_TO_BITS(key_len));
    psa_set_key_usage_flags(&attributes, PSA_KEY_USAGE_SIGN_MESSAGE);
    psa_set_key_algorithm(&attributes, PSA_ALG_CMAC);
    psa_set_key_lifetime(&attributes,
                         PSA_KEY_LIFETIME_FROM_PERSISTENCE_AND_LOCATION(
                             PSA_KEY_LIFETIME_VOLATILE,
                             PSA_KEY_LOCATION_LOCAL_STORAGE));

    if (mcux_mutex_lock(&sgi_hwcrypto_mutex) != 0) {
        return PSA_ERROR_SERVICE_FAILURE;
    }

    mcuxClSession_Descriptor_t sessionDesc = { 0 };
    mcuxClSession_Handle_t     session = &sessionDesc;

    MCUXCL_ALLOCATE_AND_INITIALIZE_SESSION(session,
                                           MCUXCLMAC_MAX_CPU_WA_BUFFER_SIZE, 0u,
                                           status, cleanup);
    MCUXCL_INITIALIZE_PRNG(session, status, cleanup);

    mcuxClKey_Descriptor_t keyDesc;
    status = sgi_create_key_descriptor(&attributes, key, key_len, &keyDesc);
    if (PSA_SUCCESS != status) {
        goto cleanup;
    }

    uint32_t mac_length_tmp = (uint32_t) mac_size;

    MCUX_CSSL_FP_FUNCTION_CALL_BEGIN(mc_status, mc_token,
                                     mcuxClMac_compute(session,
                                                       (mcuxClKey_Handle_t) &keyDesc,
                                                       mcuxClMac_Mode_CMAC,
                                                       input, input_len,
                                                       mac, &mac_length_tmp));

    if ((MCUX_CSSL_FP_FUNCTION_CALLED(mcuxClMac_compute) != mc_token) ||
        (MCUXCLMAC_STATUS_OK != mc_status)) {
        status = PSA_ERROR_HARDWARE_FAILURE;
        goto cleanup;
    }
    MCUX_CSSL_FP_FUNCTION_CALL_END();

    status = PSA_SUCCESS;

cleanup:
    MCUX_CSSL_FP_FUNCTION_CALL_BEGIN(d_result, d_token, mcuxClSession_destroy(session));
    if (MCUX_CSSL_FP_FUNCTION_CALLED(mcuxClSession_destroy) != d_token) {
        status = PSA_ERROR_CORRUPTION_DETECTED;
    } else if ((MCUXCLSESSION_STATUS_OK != d_result) && (status == PSA_SUCCESS)) {
        status = PSA_ERROR_GENERIC_ERROR;
    } else {
        /* Session destroyed cleanly; status already reflects the outcome. */
    }
    MCUX_CSSL_FP_FUNCTION_CALL_END();

    if (mcux_mutex_unlock(&sgi_hwcrypto_mutex) != 0) {
        if (status == PSA_SUCCESS) {
            status = PSA_ERROR_SERVICE_FAILURE;
        }
    }

    return status;
}

/* =========================================================================
 * sgi_ble_f5_kdf
 * ========================================================================= */

psa_status_t sgi_ble_f5_kdf(const uint8_t *w,
                            size_t w_len,
                            const uint8_t *info,
                            size_t info_len,
                            uint8_t *mac_key,
                            size_t mac_key_size,
                            uint8_t *ltk,
                            size_t ltk_size)
{
    psa_status_t status;
    uint8_t t_key[SGI_BLE_KEY_SIZE] = { 0u };
    uint8_t cmac_input[SGI_BLE_F5_CMAC_INPUT_SIZE] = { 0u };

    if ((w == NULL) || (info == NULL) || (mac_key == NULL) || (ltk == NULL)) {
        return PSA_ERROR_INVALID_ARGUMENT;
    }
    if (info_len != SGI_BLE_F5_INFO_SIZE) {
        return PSA_ERROR_INVALID_ARGUMENT;
    }
    /* W is the ECDH shared secret. For LE Secure Connections (P-256) it is
     * 32 bytes; reject empty or oversized inputs that would yield a weak or
     * malformed T = AES-CMAC_SALT(W). */
    if ((w_len == 0u) || (w_len > SGI_BLE_F5_W_MAX_SIZE)) {
        return PSA_ERROR_INVALID_ARGUMENT;
    }
    if ((mac_key_size < SGI_BLE_KEY_SIZE) || (ltk_size < SGI_BLE_KEY_SIZE)) {
        return PSA_ERROR_BUFFER_TOO_SMALL;
    }

    /* Step 1: T = AES-CMAC_SALT(W) */
    status = sgi_aes_cmac(k_f5_salt, sizeof(k_f5_salt),
                          w, w_len,
                          t_key, sizeof(t_key));
    if (PSA_SUCCESS != status) {
        goto cleanup;
    }

    /* Assemble the common CMAC input body: counter || info || length.
     * The counter byte at offset 0 differs per block. */
    (void) memcpy(&cmac_input[1], info, SGI_BLE_F5_INFO_SIZE);
    cmac_input[1u + SGI_BLE_F5_INFO_SIZE]      = SGI_BLE_F5_LENGTH_HI;
    cmac_input[1u + SGI_BLE_F5_INFO_SIZE + 1u] = SGI_BLE_F5_LENGTH_LO;

    /* Step 2: MacKey = AES-CMAC_T(0x00 || info || 0x0100) */
    cmac_input[0] = 0x00u;
    status = sgi_aes_cmac(t_key, sizeof(t_key),
                          cmac_input, sizeof(cmac_input),
                          mac_key, mac_key_size);
    if (PSA_SUCCESS != status) {
        goto cleanup;
    }

    /* Step 3: LTK = AES-CMAC_T(0x01 || info || 0x0100) */
    cmac_input[0] = 0x01u;
    status = sgi_aes_cmac(t_key, sizeof(t_key),
                          cmac_input, sizeof(cmac_input),
                          ltk, ltk_size);
    if (PSA_SUCCESS != status) {
        goto cleanup;
    }

    status = PSA_SUCCESS;

cleanup:
    /* Zeroize the intermediate T key. */
    MCUX_CSSL_FP_FUNCTION_CALL_VOID_BEGIN(clear_token,
                                          mcuxClMemory_clear(t_key, sizeof(t_key),
                                                             sizeof(t_key)));
    if (MCUX_CSSL_FP_FUNCTION_CALLED(mcuxClMemory_clear) != clear_token) {
        status = PSA_ERROR_CORRUPTION_DETECTED;
    }
    MCUX_CSSL_FP_FUNCTION_CALL_VOID_END();

    /* Zeroize the CMAC input buffer: it holds the F5 info string
     * (keyID || N1 || N2 || A1 || A2) which is sensitive material. */
    MCUX_CSSL_FP_FUNCTION_CALL_VOID_BEGIN(clear_input_token,
                                          mcuxClMemory_clear(cmac_input, sizeof(cmac_input),
                                                             sizeof(cmac_input)));
    if (MCUX_CSSL_FP_FUNCTION_CALLED(mcuxClMemory_clear) != clear_input_token) {
        status = PSA_ERROR_CORRUPTION_DETECTED;
    }
    MCUX_CSSL_FP_FUNCTION_CALL_VOID_END();

    return status;
}

/* =========================================================================
 * sgi_ble_esk_kdf
 * ========================================================================= */

psa_status_t sgi_ble_esk_kdf(const uint8_t *ltk,
                             size_t ltk_len,
                             const uint8_t *skd,
                             size_t skd_len,
                             uint8_t *sk,
                             size_t sk_size)
{
    if ((ltk == NULL) || (skd == NULL) || (sk == NULL)) {
        return PSA_ERROR_INVALID_ARGUMENT;
    }
    if ((ltk_len != SGI_BLE_KEY_SIZE) || (skd_len != SGI_BLE_ESK_BLOCK_SIZE)) {
        return PSA_ERROR_INVALID_ARGUMENT;
    }
    if (sk_size < SGI_BLE_KEY_SIZE) {
        return PSA_ERROR_BUFFER_TOO_SMALL;
    }

    /* SK = e(LTK, SKD) : single-block AES-128 ECB encryption. */
    return sgi_aes_ecb_block(ltk, ltk_len, skd, SGI_BLE_ESK_BLOCK_SIZE, sk);
}

/* =========================================================================
 * Multi-part PSA key-derivation entry points
 *
 * These wrap the single-shot helpers above so the two NXP vendor algorithms
 * can be driven through the standard psa_key_derivation_* multi-part API.
 * The PSA core routes only PSA_ALG_BLE_F5 / PSA_ALG_BLE_NXP_ESK here.
 *
 * Input mapping:
 *   F5  : SECRET = W (DH key), INFO = keyID||N1||N2||A1||A2 (50 bytes)
 *   ESK : SECRET = LTK (16),   INFO = SKD (16)
 *
 * Output staging (produced lazily on the first output request):
 *   F5  : output = MacKey(16) || LTK(16)   (output_len = 32)
 *   ESK : output = SK(16)                  (output_len = 16)
 * ========================================================================= */

psa_status_t mcux_psa_sgi_ble_kdf_setup(
    mcux_psa_sgi_ble_kdf_operation_t *operation,
    psa_algorithm_t alg)
{
    if (operation == NULL) {
        return PSA_ERROR_INVALID_ARGUMENT;
    }
    if (!MCUX_PSA_SGI_IS_BLE_KDF_ALG(alg)) {
        return PSA_ERROR_NOT_SUPPORTED;
    }

    (void) memset(operation, 0, sizeof(*operation));
    operation->alg = alg;
    return PSA_SUCCESS;
}

/* =========================================================================
 * Input sequencing rules
 *
 * For both vendor KDFs, each input can only be passed once and the inputs
 * must be passed in order: SECRET before INFO. Both rules are enforced below
 * with PSA_ERROR_BAD_STATE, which
 * is the status PSA uses for a call made in the wrong sequence.
 *
 * ========================================================================= */

psa_status_t mcux_psa_sgi_ble_kdf_input_bytes(
    mcux_psa_sgi_ble_kdf_operation_t *operation,
    psa_key_derivation_step_t step,
    const uint8_t *data,
    size_t data_length)
{
    if ((operation == NULL) || (data == NULL)) {
        return PSA_ERROR_INVALID_ARGUMENT;
    }
    /* Inputs must not arrive after output has been produced. */
    if (operation->computed != 0u) {
        return PSA_ERROR_BAD_STATE;
    }


    if (step == PSA_KEY_DERIVATION_INPUT_SECRET) {
        /* Single-use: reject a second SECRET instead of overwriting. */
        if (operation->secret_len != 0u) {
            return PSA_ERROR_BAD_STATE;
        }
        if (operation->alg == PSA_ALG_BLE_F5) {
            /* W: 1..SGI_BLE_F5_W_MAX_SIZE bytes. */
            if ((data_length == 0u) || (data_length > SGI_BLE_F5_W_MAX_SIZE)) {
                return PSA_ERROR_INVALID_ARGUMENT;
            }
        } else {
            /* ESK: LTK is exactly 16 bytes. */
            if (data_length != SGI_BLE_KEY_SIZE) {
                return PSA_ERROR_INVALID_ARGUMENT;
            }
        }
        if (data_length > sizeof(operation->secret)) {
            return PSA_ERROR_INVALID_ARGUMENT;
        }
        (void) memcpy(operation->secret, data, data_length);
        operation->secret_len = (uint8_t) data_length;
        return PSA_SUCCESS;
    } else if (step == PSA_KEY_DERIVATION_INPUT_INFO) {
        /* Single-use: reject a second INFO instead of overwriting. */
        if (operation->info_len != 0u) {
            return PSA_ERROR_BAD_STATE;
        }
        /* Ordering: SECRET must be supplied before INFO. */
        if (operation->secret_len == 0u) {
            return PSA_ERROR_BAD_STATE;
        }
        if (operation->alg == PSA_ALG_BLE_F5) {
            if (data_length != SGI_BLE_F5_INFO_SIZE) {
                return PSA_ERROR_INVALID_ARGUMENT;
            }
        } else {
            /* ESK: SKD is exactly one AES block. */
            if (data_length != SGI_BLE_ESK_BLOCK_SIZE) {
                return PSA_ERROR_INVALID_ARGUMENT;
            }
        }
        if (data_length > sizeof(operation->info)) {
            return PSA_ERROR_INVALID_ARGUMENT;
        }
        (void) memcpy(operation->info, data, data_length);
        operation->info_len = (uint8_t) data_length;
        return PSA_SUCCESS;
    } else {
        return PSA_ERROR_INVALID_ARGUMENT;
    }
}

/* =========================================================================
 * Key-object secret input
 *
 *
 * Location policy. The secret is accepted from:
 *   - PSA_CRYPTO_SGI_LOCATION_DUK_BLOB_STORAGE - the intended Advanced Secure
 *     Mode path. The slot holds the plaintext key inside the SPE (the blob
 *     sealing happens at export), so the bytes handed to us are directly
 *     usable as the LTK.
 *   - PSA_KEY_LOCATION_LOCAL_STORAGE - an ordinary transparent key. Accepted
 *     because the F5 secret W is a normal ECDH output and because the PSA key
 *     agreement path (psa_key_derivation_key_agreement) delivers its shared
 *     secret through this same entry point. Rejecting it would break the
 *     natural "ECDH then F5" flow for no security gain: a transparent key is
 *     material the caller could have passed as bytes anyway.
 *
 * Everything else is rejected with PSA_ERROR_NOT_SUPPORTED. In particular the
 * ESK and EIRK locations are refused: keys there are derivation *outputs*,
 * not inputs, and their slots hold sealed blobs rather than raw key bytes, so
 * consuming one as a secret would feed blob ciphertext into the KDF.
 * ========================================================================= */

psa_status_t mcux_psa_sgi_ble_kdf_input_key(
    mcux_psa_sgi_ble_kdf_operation_t *operation,
    psa_key_derivation_step_t step,
    const psa_key_attributes_t *key_attributes,
    const uint8_t *key,
    size_t key_length)
{
    psa_key_location_t location;

    if ((operation == NULL) || (key_attributes == NULL) || (key == NULL)) {
        return PSA_ERROR_INVALID_ARGUMENT;
    }

    /* A key object is only meaningful as the derivation secret. INFO (the F5
     * info string, or the ESK SKD) is public transport data and is supplied
     * with input_bytes; accepting it as a key here would let a caller smuggle
     * an unrelated key object into a non-secret step. */
    if (step != PSA_KEY_DERIVATION_INPUT_SECRET) {
        return PSA_ERROR_NOT_SUPPORTED;
    }

    location = PSA_KEY_LIFETIME_GET_LOCATION(
        psa_get_key_lifetime(key_attributes));

    if (!MCUX_PSA_SGI_IS_DUK_BLOB_LOCATION(location) &&
        (location != PSA_KEY_LOCATION_LOCAL_STORAGE)) {
        /* Includes the ESK / EIRK locations: derivation outputs, not inputs. */
        return PSA_ERROR_NOT_SUPPORTED;
    }

    /* Length and sequencing rules are identical to the byte path, so reuse it
     * rather than duplicating the single-use / ordering checks. Delegating
     * also keeps the input-sequencing guarantees (each input once, SECRET
     * before INFO, no input after output) true no matter which input path the
     * caller used. */
    return mcux_psa_sgi_ble_kdf_input_bytes(operation, step, key, key_length);
}

/* Compute the staged derivation output from the buffered inputs. */
static psa_status_t sgi_ble_kdf_compute(
    mcux_psa_sgi_ble_kdf_operation_t *operation)
{
    psa_status_t status;

    if ((operation->secret_len == 0u) || (operation->info_len == 0u)) {
        /* Required SECRET/INFO inputs not yet provided. */
        return PSA_ERROR_BAD_STATE;
    }

    if (operation->alg == PSA_ALG_BLE_F5) {
        /* output = MacKey(16) || LTK(16) */
        status = sgi_ble_f5_kdf(operation->secret, operation->secret_len,
                                operation->info, operation->info_len,
                                &operation->output[0], SGI_BLE_KEY_SIZE,
                                &operation->output[SGI_BLE_KEY_SIZE],
                                SGI_BLE_KEY_SIZE);
        if (status != PSA_SUCCESS) {
            return status;
        }
        operation->output_len = (uint8_t) (2u * SGI_BLE_KEY_SIZE);
    } else {
        /* ESK: output = SK(16) = e(LTK, SKD) */
        status = sgi_ble_esk_kdf(operation->secret, operation->secret_len,
                                 operation->info, operation->info_len,
                                 operation->output, SGI_BLE_KEY_SIZE);
        if (status != PSA_SUCCESS) {
            return status;
        }
        operation->output_len = (uint8_t) SGI_BLE_KEY_SIZE;
    }

    operation->output_offset = 0u;
    operation->computed = 1u;
    return PSA_SUCCESS;
}

psa_status_t mcux_psa_sgi_ble_kdf_output_bytes(
    mcux_psa_sgi_ble_kdf_operation_t *operation,
    uint8_t *output,
    size_t output_length)
{
    psa_status_t status;

    if (operation == NULL) {
        return PSA_ERROR_INVALID_ARGUMENT;
    }
    if ((output == NULL) && (output_length != 0u)) {
        return PSA_ERROR_INVALID_ARGUMENT;
    }

    /* Lazily compute the derivation on the first output request. */
    if (operation->computed == 0u) {
        status = sgi_ble_kdf_compute(operation);
        if (status != PSA_SUCCESS) {
            return status;
        }
    }

    if (output_length == 0u) {
        return PSA_SUCCESS;
    }

    /* Serve incrementally from the staged output buffer. */
    if ((operation->output_offset > operation->output_len) ||
        (output_length > ((size_t) operation->output_len -
                          (size_t) operation->output_offset))) {
        return PSA_ERROR_INSUFFICIENT_DATA;
    }

    (void) memcpy(output, &operation->output[operation->output_offset],
                  output_length);
    operation->output_offset = (uint8_t) (operation->output_offset + output_length);
    return PSA_SUCCESS;
}

psa_status_t mcux_psa_sgi_ble_kdf_abort(
    mcux_psa_sgi_ble_kdf_operation_t *operation)
{
    if (operation != NULL) {
        /* Zeroize buffered secret, info and derived output material. */
        (void) memset(operation, 0, sizeof(*operation));
    }
    return PSA_SUCCESS;
}
