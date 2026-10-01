/*
 * Copyright 2026 NXP
 * SPDX-License-Identifier: BSD-3-Clause
 *
 * Renames tf-psa-crypto's own public PSA PAKE API, inside
 * middleware/mbedtls/tf-psa-crypto/core/psa_crypto.c only, so that pake_ext
 * can provide the public psa_pake_* functions instead, falling back to this 
 * renamed J-PAKE implementation for every algorithm pake_ext does not handle 
 * itself.
 */

#ifndef MCUX_PSA_PAKE_EXT_CORE_RENAME_H
#define MCUX_PSA_PAKE_EXT_CORE_RENAME_H

#define psa_pake_setup            mbedtls_psa_core_pake_setup
#define psa_pake_set_role         mbedtls_psa_core_pake_set_role
#define psa_pake_set_user         mbedtls_psa_core_pake_set_user
#define psa_pake_set_peer         mbedtls_psa_core_pake_set_peer
#define psa_pake_set_context      mbedtls_psa_core_pake_set_context
#define psa_pake_output           mbedtls_psa_core_pake_output
#define psa_pake_input            mbedtls_psa_core_pake_input
#define psa_pake_get_shared_key   mbedtls_psa_core_pake_get_shared_key
#define psa_pake_abort            mbedtls_psa_core_pake_abort

#ifdef __cplusplus
extern "C" {
#endif

psa_status_t mbedtls_psa_core_pake_setup(psa_pake_operation_t *operation,
                                         mbedtls_svc_key_id_t password_key,
                                         const psa_pake_cipher_suite_t *cipher_suite);
psa_status_t mbedtls_psa_core_pake_set_role(psa_pake_operation_t *operation,
                                            psa_pake_role_t role);
psa_status_t mbedtls_psa_core_pake_set_user(psa_pake_operation_t *operation,
                                            const uint8_t *user_id, size_t user_id_len);
psa_status_t mbedtls_psa_core_pake_set_peer(psa_pake_operation_t *operation,
                                            const uint8_t *peer_id, size_t peer_id_len);
psa_status_t mbedtls_psa_core_pake_set_context(psa_pake_operation_t *operation,
                                               const uint8_t *context, size_t context_len);
psa_status_t mbedtls_psa_core_pake_output(psa_pake_operation_t *operation,
                                          psa_pake_step_t step,
                                          uint8_t *output, size_t output_size,
                                          size_t *output_length);
psa_status_t mbedtls_psa_core_pake_input(psa_pake_operation_t *operation,
                                         psa_pake_step_t step,
                                         const uint8_t *input, size_t input_length);
psa_status_t mbedtls_psa_core_pake_get_shared_key(psa_pake_operation_t *operation,
                                                  const psa_key_attributes_t *attributes,
                                                  mbedtls_svc_key_id_t *key);
psa_status_t mbedtls_psa_core_pake_abort(psa_pake_operation_t *operation);

/* NXP: forwarders to psa_crypto.c's private, static key-slot helpers, with
 * external linkage and an "mcux_psa_core_" prefix, defined in psa_crypto.c
 * right after this header is included. get_and_lock_key_slot_with_policy is
 * used today by psa_pake_setup(); the other three are reserved for a future
 * opaque SPAKE2+ driver that creates the shared key directly in a key slot. */
psa_status_t mcux_psa_core_get_and_lock_key_slot_with_policy(
    mbedtls_svc_key_id_t key,
    psa_key_slot_t **p_slot,
    psa_key_usage_t usage,
    psa_algorithm_t alg);
psa_status_t mcux_psa_core_start_key_creation(
    const psa_key_attributes_t *attributes,
    psa_key_slot_t **p_slot);
psa_status_t mcux_psa_core_finish_key_creation(
    psa_key_slot_t *slot,
    mbedtls_svc_key_id_t *key);
void mcux_psa_core_fail_key_creation(psa_key_slot_t *slot);

#ifdef __cplusplus
}
#endif

#endif /* MCUX_PSA_PAKE_EXT_CORE_RENAME_H */
