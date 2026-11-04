/*
 * Copyright 2026 NXP
 *
 * SPDX-License-Identifier: BSD-3-Clause
 */

#ifndef MCUX_PSA_SGI_BLE_KDF_H
#define MCUX_PSA_SGI_BLE_KDF_H

/**
 * @file  mcux_psa_sgi_ble_kdf.h
 * @brief NXP vendor-specific BLE key-derivation algorithms and single-shot
 *        extension API for the SGI opaque driver.
 *
 * Two vendor KDFs are defined for the BLE Advanced Secure Mode use cases
 *
 *   PSA_ALG_BLE_F5      : LE Secure Connections key generation function f5
 *                         (Bluetooth Core Specification, Vol 3, Part H,
 *                         Section 2.2.7). Derives the MacKey (plaintext) and
 *                         the LTK from the DHKey (W) and the info string
 *                         (keyID || N1 || N2 || A1 || A2).
 *
 *   PSA_ALG_BLE_NXP_ESK : BLE Advanced Secure Mode session-key derivation.
 *                         SK = e(LTK, SKD), see Vol 6, Part B, Section 5.1.3.1.
 *                         The transport wrapping ESK = e(RandomKey, SK) is an
 *                         NXP extension (not part of the Bluetooth Core
 *                         Specification) and is applied at export time.
 *
 * Specification references are to the Bluetooth Core Specification (v4.2 or
 * later, where LE Secure Connections is defined). All multi-octet values in
 * the formulas follow the specification notation: most significant octet
 * first.
 */

#include "psa/crypto.h"

#ifdef __cplusplus
extern "C" {
#endif

/* -------------------------------------------------------------------------
 * Vendor KDF algorithm identifiers
 * ------------------------------------------------------------------------- */

/** LE Secure Connections f5 key derivation (LTK + MacKey),
 *  Bluetooth Core Spec Vol 3, Part H, Section 2.2.7. */
#define PSA_ALG_BLE_F5        ((psa_algorithm_t) 0x88000100u)

/** BLE Advanced Secure Mode session-key (ESK) derivation. */
#define PSA_ALG_BLE_NXP_ESK   ((psa_algorithm_t) 0x88000200u)

/** True if @p alg is one of the NXP BLE vendor KDF algorithms. */
#define MCUX_PSA_SGI_IS_BLE_KDF_ALG(alg) \
        (((alg) == PSA_ALG_BLE_F5) || ((alg) == PSA_ALG_BLE_NXP_ESK))

/* -------------------------------------------------------------------------
 * Fixed sizes (bytes)
 * ------------------------------------------------------------------------- */

/** Length of keyID "btle" (0x62746c65) in the f5 info string
 *  (Vol 3, Part H, Section 2.2.7). */
#define SGI_BLE_F5_KEYID_SIZE   (4u)

/** F5 info string layout: keyID(4) || N1(16) || N2(16) || A1(7) || A2(7). */
#define SGI_BLE_F5_INFO_SIZE    (50u)

/** F5 / ESK output key size (128-bit). */
#define SGI_BLE_KEY_SIZE        (16u)

/** Block size of security function e() (AES-128), Vol 3, Part H,
 *  Section 2.2.1. */
#define SGI_BLE_ESK_BLOCK_SIZE  (16u)

/** Maximum accepted length of the f5 input W (DHKey). For LE Secure
 *  Connections W is the 256-bit P-256 ECDH shared secret (Vol 3, Part H,
 *  Section 2.3.5.6.1), i.e. 32 bytes; used as an upper bound to reject
 *  malformed inputs. */
#define SGI_BLE_F5_W_MAX_SIZE   (32u)

/* -------------------------------------------------------------------------
 * Single-shot NXP extension API
 * ------------------------------------------------------------------------- */

/**
 * @brief BLE Secure Connections F5 key derivation.
 *
 * Implements the LE Secure Connections key generation function f5 as defined
 * in the Bluetooth Core Specification, Vol 3, Part H, Section 2.2.7:
 *   T      = AES-CMAC_SALT(W)
 *   MacKey = AES-CMAC_T(Counter=0x00 || info || Length=0x0100)
 *   LTK    = AES-CMAC_T(Counter=0x01 || info || Length=0x0100)
 *
 * where AES-CMAC is defined in Vol 3, Part H, Section 2.2.5,
 * SALT = 0x6C888391AAF5A53860370BDB5A6083BE, Length = 256 (bits) and info is
 * keyID || N1 || N2 || A1 || A2 (SGI_BLE_F5_INFO_SIZE bytes).
 *
 * @param[in]  w          DH key (secret W). 32 bytes for LE Secure Connections.
 * @param[in]  w_len      Length of @p w in bytes.
 * @param[in]  info       F5 info string (keyID || N1 || N2 || A1 || A2).
 * @param[in]  info_len   Length of @p info; must equal SGI_BLE_F5_INFO_SIZE.
 * @param[out] mac_key    Buffer receiving the 16-byte MAC key (plaintext).
 * @param[in]  mac_key_size  Size of @p mac_key; must be >= SGI_BLE_KEY_SIZE.
 * @param[out] ltk        Buffer receiving the 16-byte LTK (plaintext).
 * @param[in]  ltk_size   Size of @p ltk; must be >= SGI_BLE_KEY_SIZE.
 *
 * @retval PSA_SUCCESS on success.
 * @retval PSA_ERROR_INVALID_ARGUMENT  Bad input length.
 * @retval PSA_ERROR_BUFFER_TOO_SMALL  Output buffer too small.
 * @retval PSA_ERROR_HARDWARE_FAILURE  SGI/CMAC operation failed.
 */
psa_status_t sgi_ble_f5_kdf(const uint8_t *w,
                            size_t w_len,
                            const uint8_t *info,
                            size_t info_len,
                            uint8_t *mac_key,
                            size_t mac_key_size,
                            uint8_t *ltk,
                            size_t ltk_size);

/**
 * @brief BLE Advanced Secure Mode session-key derivation.
 *
 * Computes SK = e(LTK, SKD) as specified for the LE encryption start
 * procedure (Bluetooth Core Specification, Vol 6, Part B, Section 5.1.3.1),
 * where SKD = SKDs || SKDm (SKDs in the most significant 64 bits, SKDm in
 * the least significant 64 bits) and e() is the security function e (AES-128,
 * single-block encryption) defined in Vol 3, Part H, Section 2.2.1.
 *
 * The transport wrapping ESK = e(RandomKey, SK) is applied later at export
 * time by the NBU_ESK opaque export path (once the NBU_DKEY_SK built-in key
 * is available); this function produces the plaintext session key SK only.
 *
 * @param[in]  ltk        LTK (secret). 16 bytes.
 * @param[in]  ltk_len    Length of @p ltk; must equal SGI_BLE_KEY_SIZE.
 * @param[in]  skd        Session Key Diversifier (info). 16 bytes.
 * @param[in]  skd_len    Length of @p skd; must equal SGI_BLE_ESK_BLOCK_SIZE.
 * @param[out] sk         Buffer receiving the 16-byte session key (plaintext).
 * @param[in]  sk_size    Size of @p sk; must be >= SGI_BLE_KEY_SIZE.
 *
 * @retval PSA_SUCCESS on success.
 * @retval PSA_ERROR_INVALID_ARGUMENT  Bad input length.
 * @retval PSA_ERROR_BUFFER_TOO_SMALL  Output buffer too small.
 * @retval PSA_ERROR_HARDWARE_FAILURE  SGI/AES operation failed.
 */
psa_status_t sgi_ble_esk_kdf(const uint8_t *ltk,
                             size_t ltk_len,
                             const uint8_t *skd,
                             size_t skd_len,
                             uint8_t *sk,
                             size_t sk_size);

/* -------------------------------------------------------------------------
 * Multi-part PSA key-derivation entry points (SGI KDF driver)
 *
 * These implement the standard psa_key_derivation_* multi-part flow for the
 * two NXP vendor algorithms only, so applications can use the generic PSA API
 * (setup / input / output / abort) instead of the single-shot helpers above.
 *
 * The kdf_ext layer (components/psa_crypto_driver/kdf_ext) routes ONLY
 * PSA_ALG_BLE_F5 and PSA_ALG_BLE_NXP_ESK to these functions, through the
 * psa_driver_wrapper_key_derivation_* dispatch; all builtin KDFs go to the
 * unmodified PSA core implementation.
 *
 * State is held in the mcux_psa_sgi_ble_kdf_operation_t member of the
 * kdf_ext context (mcux_psa_kdf_ext_ctx.h), which is itself the kdf_ext
 * member of the PSA key-derivation operation context union.
 * ------------------------------------------------------------------------- */

/**
 * @brief Multi-part context for the vendor BLE key-derivation algorithms
 *        (PSA_ALG_BLE_F5 and PSA_ALG_BLE_NXP_ESK).
 *
 * This type is owned by the SGI component (Oberon-style: the driver defines
 * its own operation context). The kdf_ext context in mcux_psa_kdf_ext_ctx.h
 * references it via a guarded
 * include so the PSA core carries no SGI-specific layout knowledge.
 *
 * Buffers are sized for the fixed BLE inputs:
 *   - F5 : secret = DH key W (<= 32 bytes), info = keyID||N1||N2||A1||A2 (50 bytes)
 *   - ESK: secret = LTK (16 bytes),         info = SKD (16 bytes)
 * The derived output is staged in 'output' (F5: MacKey||LTK = 32 bytes,
 * ESK: SK = 16 bytes) and served incrementally by output_bytes.
 */
typedef struct {
    psa_algorithm_t alg;
    uint8_t secret[32];
    uint8_t info[50];
    uint8_t output[32];
    uint8_t secret_len;
    uint8_t info_len;
    uint8_t output_len;
    uint8_t output_offset;
    uint8_t computed;
} mcux_psa_sgi_ble_kdf_operation_t;

/**
 * @brief Set up an SGI BLE vendor KDF operation.

 * @param[out] operation  SGI BLE KDF context (zeroed and initialised).
 * @param[in]  alg        PSA_ALG_BLE_F5 or PSA_ALG_BLE_NXP_ESK.
 * @retval PSA_SUCCESS
 * @retval PSA_ERROR_NOT_SUPPORTED   @p alg is not an NXP BLE vendor KDF.
 */
psa_status_t mcux_psa_sgi_ble_kdf_setup(
    mcux_psa_sgi_ble_kdf_operation_t *operation,
    psa_algorithm_t alg);

/**
 * @brief Feed one input step to an SGI BLE vendor KDF operation.
 *
 * F5 : PSA_KEY_DERIVATION_INPUT_SECRET = DH key W;
 *      PSA_KEY_DERIVATION_INPUT_INFO   = keyID || N1 || N2 || A1 || A2.
 * ESK: PSA_KEY_DERIVATION_INPUT_SECRET = LTK;
 *      PSA_KEY_DERIVATION_INPUT_INFO   = SKD.
 *
 * @param[in,out] operation  SGI BLE KDF context.
 * @param[in]     step       PSA key-derivation input step.
 * @param[in]     data       Input bytes.
 * @param[in]     data_length Length of @p data.
 *
 * Input sequencing, Each input can only be
 * passed once. Inputs must be passed in the order above:
 *   - SECRET must be supplied before INFO;
 *   - neither step may be supplied twice;
 *   - no input may be supplied after output has been produced.
 * Each violation returns PSA_ERROR_BAD_STATE rather than silently overwriting
 * the earlier value.
 *
 * @retval PSA_SUCCESS
 * @retval PSA_ERROR_INVALID_ARGUMENT  Unsupported step or bad length.
 * @retval PSA_ERROR_BAD_STATE         Step repeated, INFO before SECRET, or
 *                                     output already produced.
 */
psa_status_t mcux_psa_sgi_ble_kdf_input_bytes(
    mcux_psa_sgi_ble_kdf_operation_t *operation,
    psa_key_derivation_step_t step,
    const uint8_t *data,
    size_t data_length);

/**
 * @brief Feed the derivation secret as a key object to an SGI BLE vendor KDF.
 *
 * This is the entry point that makes BLE Advanced Secure Mode
 * achievable: the secret is taken from a PSA key slot instead
 * of a caller-owned buffer, so the LTK is handed driver-to-driver inside the
 * secure processing environment and never appears in plaintext on the
 * application side.
 *
 * It is also a precondition for psa_key_derivation_output_key(). The PSA core
 * only grants permission to derive a key object (can_output_key) when the
 * secret arrived through psa_key_derivation_input_key(), so the opaque
 * F5 -> LTK -> ESK chain is only expressible once this path is supported.
 *
 * Accepted key locations for @p key_attributes:
 *   - PSA_CRYPTO_SGI_LOCATION_DUK_BLOB_STORAGE (the Advanced Secure Mode LTK),
 *   - PSA_KEY_LOCATION_LOCAL_STORAGE (an ordinary transparent key, e.g. an
 *     ECDH shared secret arriving through psa_key_derivation_key_agreement).
 * The ESK and EIRK locations are rejected: keys there are derivation outputs
 * whose slots hold sealed blobs, not raw secret material.
 *
 * Length and sequencing rules are identical to
 * mcux_psa_sgi_ble_kdf_input_bytes() and are enforced by delegating to it.
 *
 * @param[in,out] operation       SGI BLE KDF context.
 * @param[in]     step            Must be PSA_KEY_DERIVATION_INPUT_SECRET.
 * @param[in]     key_attributes  Attributes of the input key; the lifetime
 *                                supplies the location checked above.
 * @param[in]     key             Key material bytes from the slot.
 * @param[in]     key_length      Length of @p key in bytes.
 *
 * @retval PSA_SUCCESS
 * @retval PSA_ERROR_INVALID_ARGUMENT  NULL argument or bad secret length.
 * @retval PSA_ERROR_NOT_SUPPORTED     Step is not SECRET, or the key location
 *                                     is not accepted for a derivation secret.
 * @retval PSA_ERROR_BAD_STATE         SECRET already supplied, or output has
 *                                     already been produced.
 */
psa_status_t mcux_psa_sgi_ble_kdf_input_key(
    mcux_psa_sgi_ble_kdf_operation_t *operation,
    psa_key_derivation_step_t step,
    const psa_key_attributes_t *key_attributes,
    const uint8_t *key,
    size_t key_length);

/**
 * @brief Produce derived output bytes from an SGI BLE vendor KDF operation.
 *
 * On the first call the derivation is computed:
 *   F5  -> MacKey (16) followed by LTK (16), served in that order.
 *   ESK -> SK (16).
 * Subsequent calls continue serving from the staged output buffer.
 *
 * @param[in,out] operation      SGI BLE KDF context.
 * @param[out]    output         Output buffer.
 * @param[in]     output_length  Number of bytes to produce.
 * @retval PSA_SUCCESS
 * @retval PSA_ERROR_INSUFFICIENT_DATA  Requested beyond available output.
 * @retval PSA_ERROR_BAD_STATE          Required inputs not yet provided.
 */
psa_status_t mcux_psa_sgi_ble_kdf_output_bytes(
    mcux_psa_sgi_ble_kdf_operation_t *operation,
    uint8_t *output,
    size_t output_length);

/**
 * @brief Abort an SGI BLE vendor KDF operation and zeroize its state.
 * @param[in,out] operation  SGI BLE KDF context.
 * @retval PSA_SUCCESS
 */
psa_status_t mcux_psa_sgi_ble_kdf_abort(
    mcux_psa_sgi_ble_kdf_operation_t *operation);

#ifdef __cplusplus
}
#endif


#endif /* MCUX_PSA_SGI_BLE_KDF_H */
