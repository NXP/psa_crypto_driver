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
 * PROVENANCE: The SPAKE2+ setup/role/user/peer/context validation, the
 * per-exchange step sequencing and the shared-key export logic in this file
 * are adapted from the PAKE section of Oberon microsystems AG's PSA Crypto
 * sandbox core (originally Copyright Mbed TLS Contributors, modified by
 * Oberon microsystems AG), as published at:
 *   https://github.com/ARM-software/psa-api/tree/sandbox/oberon
 *   commit 91ac0aa6643123045de728fe0513daf0457b8e44 ("Release 2.1.1")
 *   core/psa_crypto.c, psa_pake_setup() through psa_pake_abort()
 * trimmed to SPAKE2+ only (J-PAKE falls through to tf-psa-crypto's own
 * implementation; SRP-6 and WPA3-SAE are not implemented by either side).
 *
 */

/* tf_psa_crypto_common.h must be included first: it defines
 * MBEDTLS_ALLOW_PRIVATE_ACCESS, needed for the MBEDTLS_PRIVATE() fields
 * below. */
#include "tf_psa_crypto_common.h"

#include <string.h>

#include "psa/crypto.h"
#include "psa/crypto_extra.h"
#include "psa_crypto_core.h"
#include "psa_crypto_slot_management.h"
#include "psa_crypto_driver_wrappers.h"
#include "psa_crypto_driver_wrappers_no_static.h"

#include "mcux_psa_pake_ext_ctx.h"
#include "mcux_psa_pake_ext_core_rename.h"

/* PROVENANCE: Oberon microsystems AG's PSA Crypto sandbox core,
 * include/psa/crypto_extra.h (same commit as above). Copied here, under
 * #ifndef guards, so this file does not depend on an Oberon checkout. */
#ifndef PSA_KEY_TYPE_SPAKE2P_GET_FAMILY
#define PSA_KEY_TYPE_SPAKE2P_GET_FAMILY(type) \
    ((psa_ecc_family_t) ((type) & PSA_KEY_TYPE_ECC_CURVE_MASK))
#endif
#ifndef PSA_PAKE_PRIMITIVE_GET_BITS
#define PSA_PAKE_PRIMITIVE_GET_BITS(pake_primitive) \
    ((size_t) ((pake_primitive) & 0xFFFFU))
#endif
#ifndef PSA_PAKE_PRIMITIVE_GET_FAMILY
#define PSA_PAKE_PRIMITIVE_GET_FAMILY(pake_primitive) \
    ((psa_pake_family_t) (((pake_primitive) >> 16U) & 0xFFU))
#endif
#ifndef PSA_PAKE_PRIMITIVE_GET_TYPE
#define PSA_PAKE_PRIMITIVE_GET_TYPE(pake_primitive) \
    ((psa_pake_primitive_type_t) (((pake_primitive) >> 24U) & 0xFFU))
#endif

/* mcux_psa_pake_ext_core_rename.h is included only to pick up the
 * mbedtls_psa_core_pake_*() declarations used below for J-PAKE forwarding;
 * its renaming #defines must not apply to this file's own definitions. */
#undef psa_pake_setup
#undef psa_pake_set_role
#undef psa_pake_set_user
#undef psa_pake_set_peer
#undef psa_pake_set_context
#undef psa_pake_output
#undef psa_pake_input
#undef psa_pake_get_shared_key
#undef psa_pake_abort

/* mbedtls_psa_core_pake_* only exist when PSA_WANT_ALG_JPAKE is defined.
 * Stub them out otherwise so the build stays link-clean; with J-PAKE
 * disabled no algorithm reaching this file can be J-PAKE anyway. */
#if !defined(PSA_WANT_ALG_JPAKE)
#define mbedtls_psa_core_pake_setup(...)          PSA_ERROR_NOT_SUPPORTED
#define mbedtls_psa_core_pake_set_role(...)       PSA_ERROR_NOT_SUPPORTED
#define mbedtls_psa_core_pake_set_user(...)       PSA_ERROR_NOT_SUPPORTED
#define mbedtls_psa_core_pake_set_peer(...)       PSA_ERROR_NOT_SUPPORTED
#define mbedtls_psa_core_pake_set_context(...)    PSA_ERROR_NOT_SUPPORTED
#define mbedtls_psa_core_pake_output(...)         PSA_ERROR_NOT_SUPPORTED
#define mbedtls_psa_core_pake_input(...)          PSA_ERROR_NOT_SUPPORTED
#define mbedtls_psa_core_pake_get_shared_key(...) PSA_ERROR_NOT_SUPPORTED
#define mbedtls_psa_core_pake_abort(...)          PSA_SUCCESS
#endif /* !PSA_WANT_ALG_JPAKE */

/* The SPAKE2+ member added to psa_driver_pake_context_t by
 * mcux_psa_pake_ext_ctx.h; the one place this name is spelled out. */
#define MCUX_SPAKE2P_OP(operation) (&(operation)->data.ctx.mcux_spake2p_ctx)

#define MCUX_ALG_IS_SPAKE2P(alg) (PSA_ALG_IS_SPAKE2P(alg))

/*! @brief SPAKE2+ step sequence: shareP, shareV, confirmV, confirmP.
 *
 * @param first 1 on the side that outputs at sequence 0 (prover/client).
 */
static psa_status_t mcux_pake_check_spake2p_sequence(
    mcux_psa_pake_ext_ctx_t *op, psa_pake_step_t step, unsigned int first)
{
    unsigned int sequence = op->sequence;

    if (step != PSA_PAKE_STEP_KEY_SHARE && step != PSA_PAKE_STEP_CONFIRM) {
        return PSA_ERROR_INVALID_ARGUMENT;
    }

    switch (sequence) {
    case 0U: /* shareP */
        if ((first == 0U) || (step != PSA_PAKE_STEP_KEY_SHARE)) {
            return PSA_ERROR_BAD_STATE;
        }
        break;
    case 1U: /* shareV */
        if ((first != 0U) || (step != PSA_PAKE_STEP_KEY_SHARE)) {
            return PSA_ERROR_BAD_STATE;
        }
        break;
    case 2U: /* confirmV */
        if ((first != 0U) || (step != PSA_PAKE_STEP_CONFIRM)) {
            return PSA_ERROR_BAD_STATE;
        }
        break;
    case 3U: /* confirmP */
        if ((first == 0U) || (step != PSA_PAKE_STEP_CONFIRM)) {
            return PSA_ERROR_BAD_STATE;
        }
        op->done = 1U;
        break;
    default:
        return PSA_ERROR_BAD_STATE;
    }

    op->sequence = sequence + 1U;
    return PSA_SUCCESS;
}

psa_status_t psa_pake_setup(psa_pake_operation_t *operation,
                            mbedtls_svc_key_id_t password_key,
                            const psa_pake_cipher_suite_t *cipher_suite)
{
    psa_algorithm_t alg = psa_pake_cs_get_algorithm(cipher_suite);

    if (!MCUX_ALG_IS_SPAKE2P(alg)) {
        return mbedtls_psa_core_pake_setup(operation, password_key, cipher_suite);
    }

    {
        psa_status_t status = PSA_ERROR_CORRUPTION_DETECTED;
        psa_status_t unlock_status = PSA_ERROR_CORRUPTION_DETECTED;
        psa_pake_primitive_t primitive = psa_pake_cs_get_primitive(cipher_suite);
        psa_pake_primitive_type_t ptype = PSA_PAKE_PRIMITIVE_GET_TYPE(primitive);
        psa_pake_family_t family = PSA_PAKE_PRIMITIVE_GET_FAMILY(primitive);
        size_t bits = PSA_PAKE_PRIMITIVE_GET_BITS(primitive);
        psa_key_slot_t *slot = NULL;
        psa_key_type_t ktype;
        mcux_psa_pake_ext_ctx_t *op;

        if (operation->MBEDTLS_PRIVATE(alg) != PSA_ALG_NONE) {
            return PSA_ERROR_BAD_STATE;
        }

        if (ptype != PSA_PAKE_PRIMITIVE_TYPE_ECC) {
            return PSA_ERROR_INVALID_ARGUMENT;
        }

        /* operation->data is a union; zero it explicitly since
         * psa_driver_wrapper_pake_setup() expects a zeroed context. */
        (void) memset(&operation->MBEDTLS_PRIVATE(data), 0, sizeof(operation->MBEDTLS_PRIVATE(data)));
        op = MCUX_SPAKE2P_OP(operation);

        status = mcux_psa_core_get_and_lock_key_slot_with_policy(
            password_key, &slot, PSA_KEY_USAGE_DERIVE, alg);
        if (status != PSA_SUCCESS) {
            goto exit;
        }
        ktype = slot->attr.type;

        if (!PSA_KEY_TYPE_IS_SPAKE2P(ktype) ||
            family != PSA_KEY_TYPE_SPAKE2P_GET_FAMILY(ktype) ||
            bits != slot->attr.bits) {

            status = PSA_ERROR_INVALID_ARGUMENT;
            goto exit;
        }
        if (psa_pake_cs_get_key_confirmation(cipher_suite) != PSA_PAKE_CONFIRMED_KEY) {
            status = PSA_ERROR_INVALID_ARGUMENT;
            goto exit;
        }

        op->secret_size = (uint32_t) PSA_HASH_LENGTH(alg);
        if (alg == PSA_ALG_SPAKE2P_MATTER) {
            op->secret_size >>= 1;
        }

        operation->MBEDTLS_PRIVATE(id) = MCUX_SPAKE2P_TRANSPARENT_DRIVER_ID;
        status = psa_driver_wrapper_pake_setup_spake2p(operation, &slot->attr,
                                               slot->key.data, slot->key.bytes,
                                               cipher_suite);
        if (status == PSA_SUCCESS) {
            operation->MBEDTLS_PRIVATE(alg) = alg;
            operation->MBEDTLS_PRIVATE(primitive) = primitive;
            operation->MBEDTLS_PRIVATE(stage) = PSA_PAKE_OPERATION_STAGE_COMPUTATION;
        }

    exit:
        unlock_status = psa_unregister_read_under_mutex(slot);
        if (status == PSA_SUCCESS) {
            status = unlock_status;
        } else {
            (void) psa_pake_abort(operation);
        }
        return status;
    }
}

psa_status_t psa_pake_set_role(psa_pake_operation_t *operation, psa_pake_role_t role)
{
    if (operation->MBEDTLS_PRIVATE(id) != MCUX_SPAKE2P_TRANSPARENT_DRIVER_ID) {
        return mbedtls_psa_core_pake_set_role(operation, role);
    }

    {
        psa_status_t status;
        mcux_psa_pake_ext_ctx_t *op = MCUX_SPAKE2P_OP(operation);

        if ((op->role_set != 0U) || (op->started != 0U)) {
            status = PSA_ERROR_BAD_STATE;
            goto exit;
        }

        if (role == PSA_PAKE_ROLE_SERVER) {
            op->is_second = 1U;
        } else if (role != PSA_PAKE_ROLE_CLIENT) {
            status = PSA_ERROR_INVALID_ARGUMENT;
            goto exit;
        } else {
            op->is_second = 0U;
        }

        status = psa_driver_wrapper_pake_set_role(operation, role);
        if (status != PSA_SUCCESS) {
            goto exit;
        }

        op->role_set = 1U;
        return PSA_SUCCESS;

    exit:
        (void) psa_pake_abort(operation);
        return status;
    }
}

psa_status_t psa_pake_set_user(psa_pake_operation_t *operation,
                               const uint8_t *user_id, size_t user_id_len)
{
    if (operation->MBEDTLS_PRIVATE(id) != MCUX_SPAKE2P_TRANSPARENT_DRIVER_ID) {
        return mbedtls_psa_core_pake_set_user(operation, user_id, user_id_len);
    }

    {
        psa_status_t status;
        mcux_psa_pake_ext_ctx_t *op = MCUX_SPAKE2P_OP(operation);

        if ((op->user_set != 0U) || (op->started != 0U)) {
            status = PSA_ERROR_BAD_STATE;
            goto exit;
        }
        if (op->role_set == 0U) {
            status = PSA_ERROR_BAD_STATE;
            goto exit;
        }
        if (user_id == NULL && user_id_len != 0U) {
            status = PSA_ERROR_INVALID_ARGUMENT;
            goto exit;
        }

        status = psa_driver_wrapper_pake_set_user(operation, user_id, user_id_len);
        if (status != PSA_SUCCESS) {
            goto exit;
        }

        op->user_set = 1U;
        return PSA_SUCCESS;

    exit:
        (void) psa_pake_abort(operation);
        return status;
    }
}

psa_status_t psa_pake_set_peer(psa_pake_operation_t *operation,
                               const uint8_t *peer_id, size_t peer_id_len)
{
    if (operation->MBEDTLS_PRIVATE(id) != MCUX_SPAKE2P_TRANSPARENT_DRIVER_ID) {
        return mbedtls_psa_core_pake_set_peer(operation, peer_id, peer_id_len);
    }

    {
        psa_status_t status;
        mcux_psa_pake_ext_ctx_t *op = MCUX_SPAKE2P_OP(operation);

        if ((op->peer_set != 0U) || (op->started != 0U)) {
            status = PSA_ERROR_BAD_STATE;
            goto exit;
        }
        if (op->role_set == 0U) {
            status = PSA_ERROR_BAD_STATE;
            goto exit;
        }
        if (peer_id == NULL && peer_id_len != 0U) {
            status = PSA_ERROR_INVALID_ARGUMENT;
            goto exit;
        }

        status = psa_driver_wrapper_pake_set_peer(operation, peer_id, peer_id_len);
        if (status != PSA_SUCCESS) {
            goto exit;
        }

        op->peer_set = 1U;
        return PSA_SUCCESS;

    exit:
        (void) psa_pake_abort(operation);
        return status;
    }
}

psa_status_t psa_pake_set_context(psa_pake_operation_t *operation,
                                  const uint8_t *context, size_t context_len)
{
    if (operation->MBEDTLS_PRIVATE(id) != MCUX_SPAKE2P_TRANSPARENT_DRIVER_ID) {
        return mbedtls_psa_core_pake_set_context(operation, context, context_len);
    }

    {
        psa_status_t status;
        mcux_psa_pake_ext_ctx_t *op = MCUX_SPAKE2P_OP(operation);

        if ((op->context_set != 0U) || (op->role_set == 0U) || (op->started != 0U)) {
            status = PSA_ERROR_BAD_STATE;
            goto exit;
        }
        if (context == NULL && context_len != 0U) {
            status = PSA_ERROR_INVALID_ARGUMENT;
            goto exit;
        }

        status = psa_driver_wrapper_pake_set_context(operation, context, context_len);
        if (status != PSA_SUCCESS) {
            goto exit;
        }

        op->context_set = 1U;
        return PSA_SUCCESS;

    exit:
        (void) psa_pake_abort(operation);
        return status;
    }
}

psa_status_t psa_pake_output(psa_pake_operation_t *operation, psa_pake_step_t step,
                             uint8_t *output, size_t output_size, size_t *output_length)
{
    if (operation->MBEDTLS_PRIVATE(id) != MCUX_SPAKE2P_TRANSPARENT_DRIVER_ID) {
        return mbedtls_psa_core_pake_output(operation, step, output, output_size,
                                           output_length);
    }

    {
        psa_status_t status;
        mcux_psa_pake_ext_ctx_t *op = MCUX_SPAKE2P_OP(operation);

        if (op->role_set == 0U) {
            return PSA_ERROR_BAD_STATE;
        }
        status = mcux_pake_check_spake2p_sequence(op, step, (op->is_second == 0U) ? 1U : 0U);
        if (status != PSA_SUCCESS) {
            return status;
        }

        op->started = 1U;

        status = psa_driver_wrapper_pake_output(operation, step, output, output_size,
                                                output_length);
        if (status != PSA_SUCCESS) {
            (void) psa_pake_abort(operation);
        }
        return status;
    }
}

psa_status_t psa_pake_input(psa_pake_operation_t *operation, psa_pake_step_t step,
                            const uint8_t *input, size_t input_length)
{
    if (operation->MBEDTLS_PRIVATE(id) != MCUX_SPAKE2P_TRANSPARENT_DRIVER_ID) {
        return mbedtls_psa_core_pake_input(operation, step, input, input_length);
    }

    {
        psa_status_t status;
        mcux_psa_pake_ext_ctx_t *op = MCUX_SPAKE2P_OP(operation);

        if (input == NULL || input_length == 0U) {
            return PSA_ERROR_INVALID_ARGUMENT;
        }
        if (op->role_set == 0U) {
            return PSA_ERROR_BAD_STATE;
        }
        status = mcux_pake_check_spake2p_sequence(op, step, op->is_second);
        if (status != PSA_SUCCESS) {
            return status;
        }

        op->started = 1U;

        status = psa_driver_wrapper_pake_input(operation, step, input, input_length);
        if (status != PSA_SUCCESS) {
            (void) psa_pake_abort(operation);
        }
        return status;
    }
}

psa_status_t psa_pake_get_shared_key(psa_pake_operation_t *operation,
                                     const psa_key_attributes_t *attributes,
                                     mbedtls_svc_key_id_t *key)
{
    if (operation->MBEDTLS_PRIVATE(id) != MCUX_SPAKE2P_TRANSPARENT_DRIVER_ID) {
        return mbedtls_psa_core_pake_get_shared_key(operation, attributes, key);
    }

    {
        psa_status_t status = PSA_ERROR_CORRUPTION_DETECTED;
        mcux_psa_pake_ext_ctx_t *op = MCUX_SPAKE2P_OP(operation);
        uint8_t shared_key[MCUXCLSPAKE2P_MAX_SIZE_SHARED_KEY];
        size_t shared_key_len = 0;
        psa_key_type_t type;

        *key = MBEDTLS_SVC_KEY_ID_INIT;

        if (op->done == 0U) {
            status = PSA_ERROR_BAD_STATE;
            goto exit;
        }
        if (psa_get_key_bits(attributes) != 0U) {
            status = PSA_ERROR_INVALID_ARGUMENT;
            goto exit;
        }

        type = psa_get_key_type(attributes);
        if (type != PSA_KEY_TYPE_DERIVE && type != PSA_KEY_TYPE_HMAC &&
            (type & PSA_KEY_TYPE_CATEGORY_MASK) != PSA_KEY_TYPE_CATEGORY_SYMMETRIC) {
            status = PSA_ERROR_INVALID_ARGUMENT;
            goto exit;
        }

        status = psa_driver_wrapper_pake_get_shared_key(operation, shared_key,
                                                        op->secret_size, &shared_key_len);
        if (status != PSA_SUCCESS) {
            goto exit;
        }

        status = psa_import_key(attributes, shared_key, shared_key_len, key);

    exit:
        mbedtls_platform_zeroize(shared_key, sizeof(shared_key));
        if (status != PSA_SUCCESS) {
            *key = MBEDTLS_SVC_KEY_ID_INIT;
        }
        (void) psa_pake_abort(operation);
        return status;
    }
}

psa_status_t psa_pake_abort(psa_pake_operation_t *operation)
{
    if (operation->MBEDTLS_PRIVATE(id) != MCUX_SPAKE2P_TRANSPARENT_DRIVER_ID) {
        return mbedtls_psa_core_pake_abort(operation);
    }

    {
        psa_status_t status = psa_driver_wrapper_pake_abort(operation);
        (void) memset(operation, 0, sizeof(*operation));
        return status;
    }
}
