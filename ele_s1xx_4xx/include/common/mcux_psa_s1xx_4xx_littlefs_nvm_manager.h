/*
 * Copyright 2026 NXP
 * SPDX-License-Identifier: BSD-3-Clause
 */

#ifndef MCUX_PSA_S1XX_4XX_LITTLEFS_NVM_MANAGER_H
#define MCUX_PSA_S1XX_4XX_LITTLEFS_NVM_MANAGER_H

#include "fsl_common.h"

#ifdef __cplusplus
extern "C" {
#endif

/*!
 * @brief Mount (format on first use) the littlefs partition holding ELE NVM blobs.
 *
 * The partition follows the secure storage littlefs region by default
 * (LITTLEFS_START_ADDR + LITTLEFS_BLOCK_SIZE * LITTLEFS_BLOCK_COUNT); override with
 * ELE_NVM_LITTLEFS_START_ADDR and ELE_NVM_LITTLEFS_BLOCK_COUNT.
 *
 * @return 0 on success, negative littlefs error code otherwise.
 */
int lfs_ele_fs_initialize(void);

status_t lfs_file_write_blob(
    uint32_t blob_id_msb, uint32_t blob_id_lsb, uint32_t blob_ext, uint32_t *chunk, size_t chunk_sz);

uint32_t *lfs_file_read_blob(
    uint32_t blob_id_msb, uint32_t blob_id_lsb, uint32_t blob_id_ext, uint32_t *chunk, size_t *sz);

#ifdef __cplusplus
}
#endif

#endif /* MCUX_PSA_S1XX_4XX_LITTLEFS_NVM_MANAGER_H */
