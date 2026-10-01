/*
 * Copyright 2026 NXP
 * SPDX-License-Identifier: BSD-3-Clause
 *
 * NXP SPAKE2+ PAKE driver over the sgi_pkc mcuxClSpake2p component.
 *
 */

#include "psa/crypto.h"

#include "mcux_psa_sgi_spake2p.h"

#include <stdbool.h>
#include <stdint.h>
#include <string.h>

#include "mcux_psa_sgi_common_init.h"   /* sgi_hwcrypto_mutex */
#include "mcux_psa_pkc_init.h"          /* pkc_hwcrypto_mutex */
#include "mcux_psa_sgi_session_helper.h"

#include <mcuxClRandomModes.h>

/* SPAKE2+ uses both the SGI (hash, KDF, MAC) and the PKC (point arithmetic),
 * so both mutexes are held. Always SGI then PKC, released in reverse order. */
static bool mcux_spake2p_lock(void)
{
    if (mcux_mutex_lock(&sgi_hwcrypto_mutex) != 0) {
        return false;
    }
    if (mcux_mutex_lock(&pkc_hwcrypto_mutex) != 0) {
        (void)mcux_mutex_unlock(&sgi_hwcrypto_mutex);
        return false;
    }
    return true;
}

static bool mcux_spake2p_unlock(void)
{
    bool ok = (mcux_mutex_unlock(&pkc_hwcrypto_mutex) == 0);
    ok = (mcux_mutex_unlock(&sgi_hwcrypto_mutex) == 0) && ok;
    return ok;
}

#define MCUX_SPAKE2P_LOCK()   mcux_spake2p_lock()
#define MCUX_SPAKE2P_UNLOCK() mcux_spake2p_unlock()

/* Allocate and initialize a session with the component's recommended CPU/PKC
 * workareas. */
#define MCUX_SPAKE2P_SESSION_BEGIN(status_out, fail_label)                     \
    mcuxClSession_Descriptor_t sessionDesc = { 0 };                            \
    mcuxClSession_Handle_t session = &sessionDesc;                             \
    MCUXCL_ALLOCATE_AND_INITIALIZE_SESSION(session,                            \
                                           MCUXCLSPAKE2P_WA_CPU_SIZE,          \
                                           MCUXCLSPAKE2P_WA_PKC_SIZE,          \
                                           status_out, fail_label);

/* As above, but additionally initializes a CTR-DRBG. Only needed by
 * generateShare, which draws its ephemeral scalar via
 * mcuxClKey_generate_keypair (mcuxClSpake2p_Protocol.c:395, reached from :479)
 * and would otherwise dereference a NULL random mode. P-256 requires a security
 * strength of at least bitLenN/2 = 128 bits. */
#if defined(MCUXCL_FEATURE_RANDOMMODES_SECSTRENGTH_256)
#define MCUX_SPAKE2P_DRBG_CTX_SIZE  MCUXCLRANDOMMODES_CTR_DRBG_AES256_CONTEXT_SIZE
#define MCUX_SPAKE2P_DRBG_MODE      mcuxClRandomModes_Mode_CtrDrbg_AES256_DRG3
#elif defined(MCUXCL_FEATURE_RANDOMMODES_SECSTRENGTH_128)
#define MCUX_SPAKE2P_DRBG_CTX_SIZE  MCUXCLRANDOMMODES_CTR_DRBG_AES128_CONTEXT_SIZE
#define MCUX_SPAKE2P_DRBG_MODE      mcuxClRandomModes_Mode_CtrDrbg_AES128_DRG3
#else
#error "No supported CTR-DRBG security strength for SPAKE2+ on this target."
#endif

#define MCUX_SPAKE2P_SESSION_BEGIN_RNG(status_out, fail_label)                 \
    mcuxClSession_Descriptor_t sessionDesc = { 0 };                            \
    mcuxClSession_Handle_t session = &sessionDesc;                             \
    MCUXCL_ALLOCATE_AND_INITIALIZE_SESSION(session,                            \
                                           MCUXCLSPAKE2P_WA_CPU_SIZE,          \
                                           MCUXCLSPAKE2P_WA_PKC_SIZE,          \
                                           status_out, fail_label);            \
    MCUXCL_ALLOCATE_AND_INITIALIZE_RNG(session,                                \
                                       MCUX_SPAKE2P_DRBG_CTX_SIZE,             \
                                       MCUX_SPAKE2P_DRBG_MODE,                 \
                                       status_out, fail_label)

/* Destroy the session. A token or status deviation here must not downgrade an
 * error already recorded by the caller, but it must not be silently ignored on
 * an otherwise successful path either. */
#define MCUX_SPAKE2P_SESSION_END(status_out)                                   \
    do {                                                                       \
        MCUX_CSSL_FP_FUNCTION_CALL_BEGIN(sd_status, sd_token,                  \
                                         mcuxClSession_destroy(session));      \
        if ((MCUX_CSSL_FP_FUNCTION_CALLED(mcuxClSession_destroy) != sd_token)  \
            || (MCUXCLSESSION_STATUS_OK != sd_status)) {                       \
            if (PSA_SUCCESS == (status_out)) {                                 \
                (status_out) = PSA_ERROR_CORRUPTION_DETECTED;                  \
            }                                                                  \
        }                                                                      \
        MCUX_CSSL_FP_FUNCTION_CALL_END();                                      \
    } while (0)

/*! @brief Call a flow-protected mcuxClSpake2p function, writing a
 *  psa_status_t instead of returning so cleanup still runs. A token mismatch
 *  is a fault (PSA_ERROR_CORRUPTION_DETECTED), not an ordinary error. */
#define MCUX_SPAKE2P_CALL(fn, call, status_out)                                \
    do {                                                                       \
        MCUX_CSSL_FP_FUNCTION_CALL_BEGIN(_clStatus, _clToken, call);           \
        if (MCUX_CSSL_FP_FUNCTION_CALLED(fn) != _clToken) {                    \
            (status_out) = PSA_ERROR_CORRUPTION_DETECTED;                      \
        } else {                                                               \
            (status_out) = mcux_spake2p_to_psa_status(_clStatus);              \
        }                                                                      \
        MCUX_CSSL_FP_FUNCTION_CALL_END();                                      \
    } while (0)

/*! @brief As MCUX_SPAKE2P_CALL, for a function returning PROTECTED_TYPE(void). */
#define MCUX_SPAKE2P_CALL_VOID(fn, call, status_out)                           \
    do {                                                                       \
        MCUX_CSSL_FP_FUNCTION_CALL_VOID_BEGIN(_clToken, call);                 \
        if (MCUX_CSSL_FP_FUNCTION_CALLED(fn) != _clToken) {                    \
            (status_out) = PSA_ERROR_CORRUPTION_DETECTED;                      \
        }                                                                      \
        MCUX_CSSL_FP_FUNCTION_CALL_VOID_END();                                 \
    } while (0)

/*! @brief Translate an mcuxClSpake2p status into a psa_status_t. */
static psa_status_t mcux_spake2p_to_psa_status(mcuxClSpake2p_Status_t status)
{
    switch (status) {
    case MCUXCLSPAKE2P_STATUS_OK:
        return PSA_SUCCESS;
    case MCUXCLSPAKE2P_STATUS_CONFIRM_FAILED:
        /* Key confirmation is a MAC check, so this is a signature failure. */
        return PSA_ERROR_INVALID_SIGNATURE;
    case MCUXCLSPAKE2P_STATUS_INVALID_POINT:
        /* A peer key share that is not a valid group element is bad input. */
        return PSA_ERROR_INVALID_ARGUMENT;
    case MCUXCLSPAKE2P_STATUS_INVALID_PARAMS:
        return PSA_ERROR_INVALID_ARGUMENT;
    case MCUXCLSPAKE2P_STATUS_INVALID_STATE:
        return PSA_ERROR_BAD_STATE;
    case MCUXCLSPAKE2P_STATUS_NOT_SUPPORTED:
        return PSA_ERROR_NOT_SUPPORTED;
    case MCUXCLSPAKE2P_STATUS_FAULT:
        return PSA_ERROR_CORRUPTION_DETECTED;
    default:
        return PSA_ERROR_GENERIC_ERROR;
    }
}

/*! @brief Map a PSA SPAKE2+ algorithm onto an mcuxClSpake2p variant. Only
 *  SHA-256 based suites are supported; others report NOT_SUPPORTED. */
static psa_status_t mcux_spake2p_variant_from_alg(
    psa_algorithm_t alg,
    mcuxClSpake2p_Variant_t *variant)
{
    if (alg == PSA_ALG_SPAKE2P_MATTER) {
        *variant = MCUXCLSPAKE2P_VARIANT_MATTER;
        return PSA_SUCCESS;
    }
    if (PSA_ALG_IS_SPAKE2P_HMAC(alg)) {
        if (PSA_ALG_SPAKE2P_HMAC(PSA_ALG_SHA_256) != alg) {
            return PSA_ERROR_NOT_SUPPORTED;
        }
        *variant = MCUXCLSPAKE2P_VARIANT_RFC9383_HMAC_SHA256;
        return PSA_SUCCESS;
    }
    if (PSA_ALG_IS_SPAKE2P_CMAC(alg)) {
        if (PSA_ALG_SPAKE2P_CMAC(PSA_ALG_SHA_256) != alg) {
            return PSA_ERROR_NOT_SUPPORTED;
        }
        *variant = MCUXCLSPAKE2P_VARIANT_RFC9383_CMAC_AES128;
        return PSA_SUCCESS;
    }
    /* Note: the component's CCC Digital Key variant is deliberately not
     * reachable from here, as it has no PSA algorithm identifier. */
    return PSA_ERROR_NOT_SUPPORTED;
}

/*! @brief Map a PSA SPAKE2+ key type onto an mcuxClSpake2p role: a key
 *  pair (w0||w1) is the prover, a public key (w0||L) is the verifier. */
static psa_status_t mcux_spake2p_role_from_key_type(
    psa_key_type_t type,
    mcuxClSpake2p_Role_t *role)
{
    if (PSA_KEY_TYPE_IS_SPAKE2P_KEY_PAIR(type)) {
        *role = MCUXCLSPAKE2P_ROLE_PROVER;
        return PSA_SUCCESS;
    }
    if (PSA_KEY_TYPE_IS_SPAKE2P_PUBLIC_KEY(type)) {
        *role = MCUXCLSPAKE2P_ROLE_VERIFIER;
        return PSA_SUCCESS;
    }
    return PSA_ERROR_INVALID_ARGUMENT;
}

/*! @brief Set one of the two participant identities. Identities only exist
 *  in the RFC9383 variants; a zero-length identity on Matter is a no-op
 *  (Matter's transcript uses empty identity fields anyway), any other
 *  identity on Matter is NOT_SUPPORTED. */
static psa_status_t mcux_spake2p_set_identity(
    mcux_psa_spake2p_operation_t *operation,
    mcuxClSpake2p_Identity_t which,
    const uint8_t *id, size_t id_length)
{
    if (operation->variant == MCUXCLSPAKE2P_VARIANT_MATTER) {
        if (id_length == 0u) {
            return PSA_SUCCESS;
        }
        return PSA_ERROR_NOT_SUPPORTED;
    }

    /* The identity is well formed but longer than this build can store, which
     * is a capability limit rather than invalid input. Checked here so the
     * distinction is not lost: the component reports both this and an
     * unsupported variant as INVALID_PARAMS (mcuxClSpake2p_Protocol.c:312-321),
     * which would otherwise surface as PSA_ERROR_INVALID_ARGUMENT. */
    if (id_length > MCUXCLSPAKE2P_MAX_IDENTITY_SIZE) {
        return PSA_ERROR_NOT_SUPPORTED;
    }

    /* No session parameter: mcuxClSpake2p_setIdentity is a pure context
     * mutation (mcuxClSpake2p_Functions.h:242). */
    psa_status_t status;
    MCUX_SPAKE2P_CALL(mcuxClSpake2p_setIdentity,
                      mcuxClSpake2p_setIdentity(&operation->ctx, which, id,
                                                (uint32_t)id_length),
                      status);
    /* Normalize the component's INVALID_PARAMS for an unsupported variant into
     * NOT_SUPPORTED, matching what mcuxClSpake2p_init already reports for the
     * same condition (Protocol.c:109). */
    if (status == PSA_ERROR_INVALID_ARGUMENT) {
        status = PSA_ERROR_NOT_SUPPORTED;
    }
    return status;
}

psa_status_t mcux_psa_spake2p_pake_setup(
    mcux_psa_spake2p_operation_t *operation,
    const psa_key_attributes_t *attributes,
    const uint8_t *password, size_t password_length,
    const psa_pake_cipher_suite_t *cipher_suite)
{
    psa_status_t psa_status;
    mcuxClSpake2p_Variant_t variant;
    mcuxClSpake2p_Role_t role;

    if (operation == NULL || attributes == NULL || password == NULL ||
        cipher_suite == NULL) {
        return PSA_ERROR_INVALID_ARGUMENT;
    }

    psa_status = mcux_spake2p_variant_from_alg(
        psa_pake_cs_get_algorithm(cipher_suite), &variant);
    if (psa_status != PSA_SUCCESS) {
        return psa_status;
    }

    psa_status = mcux_spake2p_role_from_key_type(
        psa_get_key_type(attributes), &role);
    if (psa_status != PSA_SUCCESS) {
        return psa_status;
    }

    /* Only P-256 is implemented by the component. */
    if (psa_pake_cs_get_primitive(cipher_suite) !=
        PSA_PAKE_PRIMITIVE(PSA_PAKE_PRIMITIVE_TYPE_ECC,
                           PSA_ECC_FAMILY_SECP_R1, 256)) {
        return PSA_ERROR_NOT_SUPPORTED;
    }

    memset(operation, 0, sizeof(*operation));
    operation->variant = variant;
    operation->role = role;

    if (!MCUX_SPAKE2P_LOCK()) {
        return PSA_ERROR_SERVICE_FAILURE;
    }
    psa_status = PSA_SUCCESS;

    /* No DRBG here: mcuxClSpake2p_init only decodes and validates L
     * (Protocol.c:203-215), which needs the PKC workarea but draws no random
     * data. The DRBG is required solely by generateShare. */
    MCUX_SPAKE2P_SESSION_BEGIN(psa_status, cleanup);

    MCUX_SPAKE2P_CALL(mcuxClSpake2p_init,
                      mcuxClSpake2p_init(session, &operation->ctx, variant, role,
                                         password, (uint32_t)password_length),
                      psa_status);

cleanup:
    MCUX_SPAKE2P_SESSION_END(psa_status);
    if (!MCUX_SPAKE2P_UNLOCK()) {
        return PSA_ERROR_SERVICE_FAILURE;
    }
    return psa_status;
}

psa_status_t mcux_psa_spake2p_pake_set_role(
    mcux_psa_spake2p_operation_t *operation,
    psa_pake_role_t role)
{
    if (operation == NULL) {
        return PSA_ERROR_INVALID_ARGUMENT;
    }

    /* The role was already fixed by the key type in setup, so this only has to
     * reject a role that contradicts the key. No mcuxCl call is needed. */
    switch (role) {
    case PSA_PAKE_ROLE_CLIENT:
        return (operation->role == MCUXCLSPAKE2P_ROLE_PROVER)
               ? PSA_SUCCESS : PSA_ERROR_INVALID_ARGUMENT;
    case PSA_PAKE_ROLE_SERVER:
        return (operation->role == MCUXCLSPAKE2P_ROLE_VERIFIER)
               ? PSA_SUCCESS : PSA_ERROR_INVALID_ARGUMENT;
    default:
        return PSA_ERROR_INVALID_ARGUMENT;
    }
}

psa_status_t mcux_psa_spake2p_pake_set_user(
    mcux_psa_spake2p_operation_t *operation,
    const uint8_t *user_id, size_t user_id_length)
{
    if (operation == NULL) {
        return PSA_ERROR_INVALID_ARGUMENT;
    }
    return mcux_spake2p_set_identity(
        operation, MCUXCLSPAKE2P_IDENTITY_OWN, user_id, user_id_length);
}

psa_status_t mcux_psa_spake2p_pake_set_peer(
    mcux_psa_spake2p_operation_t *operation,
    const uint8_t *peer_id, size_t peer_id_length)
{
    if (operation == NULL) {
        return PSA_ERROR_INVALID_ARGUMENT;
    }
    return mcux_spake2p_set_identity(
        operation, MCUXCLSPAKE2P_IDENTITY_PEER, peer_id, peer_id_length);
}

psa_status_t mcux_psa_spake2p_pake_set_context(
    mcux_psa_spake2p_operation_t *operation,
    const uint8_t *context, size_t context_length)
{
    if (operation == NULL) {
        return PSA_ERROR_INVALID_ARGUMENT;
    }

    /* mcuxClSpake2p_setContext stores context as-is for every variant, up to
     * MCUXCLSPAKE2P_MAX_CONTEXT_SIZE bytes. For PSA_ALG_SPAKE2P_MATTER the
     * value is the already-hashed 32-byte digest (the caller hashes
     * ContextPrefixValue || PBKDFParamRequest || PBKDFParamResponse before
     * calling psa_pake_set_context), which is well within this limit. */
    if (context_length > MCUXCLSPAKE2P_MAX_CONTEXT_SIZE) {
        return PSA_ERROR_NOT_SUPPORTED;
    }

    psa_status_t psa_status;
    if (!MCUX_SPAKE2P_LOCK()) {
        return PSA_ERROR_SERVICE_FAILURE;
    }
    psa_status = PSA_SUCCESS;

    MCUX_SPAKE2P_SESSION_BEGIN(psa_status, cleanup);

    MCUX_SPAKE2P_CALL(mcuxClSpake2p_setContext,
                      mcuxClSpake2p_setContext(session, &operation->ctx, context,
                                               (uint32_t)context_length),
                      psa_status);

cleanup:
    MCUX_SPAKE2P_SESSION_END(psa_status);
    if (!MCUX_SPAKE2P_UNLOCK()) {
        return PSA_ERROR_SERVICE_FAILURE;
    }
    return psa_status;
}

psa_status_t mcux_psa_spake2p_pake_output(
    mcux_psa_spake2p_operation_t *operation,
    psa_pake_step_t step,
    uint8_t *output, size_t output_size, size_t *output_length)
{
    psa_status_t psa_status;
    uint32_t out_length = output_size;

    if (operation == NULL || output == NULL || output_length == NULL) {
        return PSA_ERROR_INVALID_ARGUMENT;
    }

    switch (step) {
    case PSA_PAKE_STEP_KEY_SHARE:
        if (output_size < MCUXCLSPAKE2P_P256_SIZE_KEY_SHARE) {
            return PSA_ERROR_BUFFER_TOO_SMALL;
        }
        if (!MCUX_SPAKE2P_LOCK()) {
            return PSA_ERROR_SERVICE_FAILURE;
        }
        psa_status = PSA_SUCCESS;
        {
            /* The only entry point that needs a DRBG: generateShare draws the
             * ephemeral scalar via mcuxClKey_generate_keypair
             * (Protocol.c:395, reached from :479). */
            MCUX_SPAKE2P_SESSION_BEGIN_RNG(psa_status, cleanup_share);

            MCUX_SPAKE2P_CALL(mcuxClSpake2p_generateShare,
                              mcuxClSpake2p_generateShare(session, &operation->ctx,
                                                          output, &out_length),
                              psa_status);
cleanup_share:
            MCUX_SPAKE2P_SESSION_END(psa_status);
        }
        if (!MCUX_SPAKE2P_UNLOCK()) {
            return PSA_ERROR_SERVICE_FAILURE;
        }
        break;

    case PSA_PAKE_STEP_CONFIRM:
        /* CMAC-AES128 confirmation is 16 bytes, the SHA-256 based variants are
         * 32, so requiring the maximum here would reject correctly sized
         * PSA_PAKE_OUTPUT_SIZE buffers for the CMAC variant. */
        if (output_size < ((operation->variant ==
                            MCUXCLSPAKE2P_VARIANT_RFC9383_CMAC_AES128)
                           ? MCUXCLSPAKE2P_SIZE_CONFIRM_CMAC_AES128
                           : MCUXCLSPAKE2P_SIZE_CONFIRM_HMAC_SHA256)) {
            return PSA_ERROR_BUFFER_TOO_SMALL;
        }
        if (!MCUX_SPAKE2P_LOCK()) {
            return PSA_ERROR_SERVICE_FAILURE;
        }
        psa_status = PSA_SUCCESS;
        {
            MCUX_SPAKE2P_SESSION_BEGIN(psa_status, cleanup_confirm);

            MCUX_SPAKE2P_CALL(mcuxClSpake2p_generateConfirm,
                              mcuxClSpake2p_generateConfirm(session, &operation->ctx,
                                                            output, &out_length),
                              psa_status);
cleanup_confirm:
            MCUX_SPAKE2P_SESSION_END(psa_status);
        }
        if (!MCUX_SPAKE2P_UNLOCK()) {
            return PSA_ERROR_SERVICE_FAILURE;
        }
        break;

    default:
        return PSA_ERROR_NOT_SUPPORTED;
    }

    if (psa_status == PSA_SUCCESS) {
        *output_length = (size_t)out_length;
    }
    return psa_status;
}

psa_status_t mcux_psa_spake2p_pake_input(
    mcux_psa_spake2p_operation_t *operation,
    psa_pake_step_t step,
    const uint8_t *input, size_t input_length)
{
    psa_status_t psa_status;

    if (operation == NULL || input == NULL) {
        return PSA_ERROR_INVALID_ARGUMENT;
    }
    /* No length validation here: processShare checks inLen against the key
     * share size (Protocol.c:583) and verifyConfirm against the variant's
     * confirmation size, so duplicating it would only risk disagreeing. */
    if (step != PSA_PAKE_STEP_KEY_SHARE && step != PSA_PAKE_STEP_CONFIRM) {
        return PSA_ERROR_NOT_SUPPORTED;
    }

    if (!MCUX_SPAKE2P_LOCK()) {
        return PSA_ERROR_SERVICE_FAILURE;
    }
    psa_status = PSA_SUCCESS;

    MCUX_SPAKE2P_SESSION_BEGIN(psa_status, cleanup);

    if (step == PSA_PAKE_STEP_KEY_SHARE) {
        MCUX_SPAKE2P_CALL(mcuxClSpake2p_processShare,
                          mcuxClSpake2p_processShare(session, &operation->ctx,
                                                     input, (uint32_t)input_length),
                          psa_status);
    } else {
        MCUX_SPAKE2P_CALL(mcuxClSpake2p_verifyConfirm,
                          mcuxClSpake2p_verifyConfirm(session, &operation->ctx,
                                                      input, (uint32_t)input_length),
                          psa_status);
    }

cleanup:
    MCUX_SPAKE2P_SESSION_END(psa_status);
    if (!MCUX_SPAKE2P_UNLOCK()) {
        return PSA_ERROR_SERVICE_FAILURE;
    }
    return psa_status;
}

psa_status_t mcux_psa_spake2p_pake_get_shared_key(
    mcux_psa_spake2p_operation_t *operation,
    const psa_key_attributes_t *attributes,
    uint8_t *key_buffer, size_t key_buffer_size, size_t *key_buffer_length)
{
    uint32_t out_length;

    (void)attributes;

    if (operation == NULL || key_buffer == NULL || key_buffer_length == NULL) {
        return PSA_ERROR_INVALID_ARGUMENT;
    }
    out_length = (uint32_t)key_buffer_size;
    /* The expected length is variant dependent, and the core allocates exactly
     * operation->secret_size, so this must not demand the RFC9383 maximum for a
     * Matter operation. (MCUXCLSPAKE2P_SIZE_SHARED_KEY_CCC is also 32, so the
     * non-Matter branch would be correct for CCC too, were it reachable.) */
    size_t expected = (operation->variant == MCUXCLSPAKE2P_VARIANT_MATTER)
                      ? MCUXCLSPAKE2P_SIZE_SHARED_KEY_MATTER
                      : MCUXCLSPAKE2P_SIZE_SHARED_KEY_RFC9383;
    if (key_buffer_size < expected) {
        return PSA_ERROR_BUFFER_TOO_SMALL;
    }

    psa_status_t psa_status;
    if (!MCUX_SPAKE2P_LOCK()) {
        return PSA_ERROR_SERVICE_FAILURE;
    }
    psa_status = PSA_SUCCESS;

    MCUX_SPAKE2P_SESSION_BEGIN(psa_status, cleanup);

    MCUX_SPAKE2P_CALL(mcuxClSpake2p_getSharedKey,
                      mcuxClSpake2p_getSharedKey(session, &operation->ctx,
                                                 key_buffer, &out_length),
                      psa_status);

cleanup:
    MCUX_SPAKE2P_SESSION_END(psa_status);
    if (!MCUX_SPAKE2P_UNLOCK()) {
        return PSA_ERROR_SERVICE_FAILURE;
    }

    if (psa_status == PSA_SUCCESS) {
        *key_buffer_length = (size_t)out_length;
    }
    return psa_status;
}

psa_status_t mcux_psa_spake2p_import_key(
    const psa_key_attributes_t *attributes,
    const uint8_t *data, size_t data_length,
    uint8_t *key_buffer, size_t key_buffer_size, size_t *key_buffer_length,
    size_t *bits)
{
    psa_key_type_t type;
    mcuxClSpake2p_Role_t role;
    mcuxClSpake2p_BlobKind_t kind;
    psa_status_t psa_status;

    if (attributes == NULL || data == NULL || key_buffer == NULL ||
        key_buffer_length == NULL || bits == NULL) {
        return PSA_ERROR_INVALID_ARGUMENT;
    }
    type = psa_get_key_type(attributes);

    /* Only P-256 SPAKE2+ keys; anything else falls through to other drivers. */
    if (type != PSA_KEY_TYPE_SPAKE2P_KEY_PAIR(PSA_ECC_FAMILY_SECP_R1) &&
        type != PSA_KEY_TYPE_SPAKE2P_PUBLIC_KEY(PSA_ECC_FAMILY_SECP_R1)) {
        return PSA_ERROR_NOT_SUPPORTED;
    }

    psa_status = mcux_spake2p_role_from_key_type(type, &role);
    if (psa_status != PSA_SUCCESS) {
        return PSA_ERROR_NOT_SUPPORTED;
    }

    /* Delegate the blob layout rule (prover w0||w1 vs. verifier w0||L
     * length) to the component instead of open-coding it. No session needed. */
    MCUX_SPAKE2P_CALL(mcuxClSpake2p_classifyKeyBlob,
                      mcuxClSpake2p_classifyKeyBlob(role, (uint32_t)data_length,
                                                    &kind),
                      psa_status);
    if (psa_status != PSA_SUCCESS) {
        return psa_status;
    }

    /* The verifier's L must be an uncompressed point; mcuxClSpake2p_init checks
     * that it is actually on the curve. */
    if (kind == MCUXCLSPAKE2P_BLOB_KIND_VERIFIER_W0L &&
        data[MCUXCLSPAKE2P_P256_SIZE_SCALAR] != 0x04u) {
        return PSA_ERROR_INVALID_ARGUMENT;
    }

    if (key_buffer_size < data_length) {
        return PSA_ERROR_BUFFER_TOO_SMALL;
    }

    memcpy(key_buffer, data, data_length);
    *key_buffer_length = data_length;
    /* Curve size, not key material size: the core cross-checks this against the
     * cipher suite primitive in psa_pake_setup. */
    *bits = 8u * MCUXCLSPAKE2P_P256_SIZE_SCALAR;

    return PSA_SUCCESS;
}

psa_status_t mcux_psa_spake2p_pake_abort(
    mcux_psa_spake2p_operation_t *operation)
{
    if (operation == NULL) {
        return PSA_ERROR_INVALID_ARGUMENT;
    }

    /* The component already secure-clears the whole ctx on abort; only the
     * driver's own variant/role fields need clearing here. Session/mutex
     * failures are swallowed: an abort must not fail the caller's error
     * path, and may be called on an operation that was never set up. */
    psa_status_t psa_status = PSA_SUCCESS;

    if (MCUX_SPAKE2P_LOCK()) {
        MCUX_SPAKE2P_SESSION_BEGIN(psa_status, cleanup);

        MCUX_SPAKE2P_CALL_VOID(mcuxClSpake2p_abort,
                               mcuxClSpake2p_abort(session, &operation->ctx),
                               psa_status);

cleanup:
        MCUX_SPAKE2P_SESSION_END(psa_status);
        (void)MCUX_SPAKE2P_UNLOCK();
    }

    /* Clear the driver's own bookkeeping regardless of how the above fared. */
    operation->variant = (mcuxClSpake2p_Variant_t)0;
    operation->role = (mcuxClSpake2p_Role_t)0;

    (void)psa_status;
    return PSA_SUCCESS;
}
