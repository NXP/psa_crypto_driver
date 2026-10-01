/*
 * Copyright 2026 NXP
 * SPDX-License-Identifier: BSD-3-Clause
 *
 * Context type for the SPAKE2+ PAKE extension (pake_ext).
 *
 * Included from crypto_driver_contexts_composites.h, at a point where the
 * full PSA PAKE API is not yet declared.
 */

#ifndef MCUX_PSA_PAKE_EXT_CTX_H
#define MCUX_PSA_PAKE_EXT_CTX_H

#include "mcux_psa_sgi_spake2p_ctx.h"

#ifdef __cplusplus
extern "C" {
#endif

/*! @brief pake_ext bookkeeping plus the SGI/PKC SPAKE2+ driver state. */
typedef struct {
    unsigned int role_set : 1;
    unsigned int user_set : 1;
    unsigned int peer_set : 1;
    unsigned int context_set : 1;
    unsigned int is_second : 1; /*!< 1 for PSA_PAKE_ROLE_SERVER (verifier). */
    unsigned int started : 1;
    unsigned int done : 1;
    unsigned int sequence;      /*!< SPAKE2+ step sequence number. */
    uint32_t secret_size;       /*!< Expected shared-key length. */
    mcux_psa_spake2p_operation_t drv; /*!< SGI/PKC mcuxClSpake2p driver state. */
} mcux_psa_pake_ext_ctx_t;

#ifdef __cplusplus
}
#endif

#endif /* MCUX_PSA_PAKE_EXT_CTX_H */
