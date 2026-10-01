/*
 * Copyright 2026 NXP
 * SPDX-License-Identifier: BSD-3-Clause
 *
 * Driver-side state for one PSA SPAKE2+ PAKE operation (NXP SGI/PKC
 * mcuxClSpake2p driver). Split out of mcux_psa_sgi_spake2p.h so this type is
 * PSA-PAKE-API-free and can be included from
 * psa/crypto_driver_contexts_composites.h.
 */

#ifndef MCUX_PSA_SGI_SPAKE2P_CTX_H
#define MCUX_PSA_SGI_SPAKE2P_CTX_H

#include "mcuxClSpake2p_Types.h"

#ifdef __cplusplus
extern "C" {
#endif

/*! @brief Driver-side state for one PSA SPAKE2+ PAKE operation. */
typedef struct {
    mcuxClSpake2p_Context_t ctx;     /*!< mcuxClSpake2p protocol context. */
    mcuxClSpake2p_Variant_t variant; /*!< Resolved from the PSA algorithm. */
    mcuxClSpake2p_Role_t role;       /*!< Resolved from the PSA key type. */
} mcux_psa_spake2p_operation_t;

#ifdef __cplusplus
}
#endif

#endif /* MCUX_PSA_SGI_SPAKE2P_CTX_H */
