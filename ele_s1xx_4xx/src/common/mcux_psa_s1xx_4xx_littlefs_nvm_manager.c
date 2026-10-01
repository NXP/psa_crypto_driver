/*
 * Copyright 2026 NXP
 * SPDX-License-Identifier: BSD-3-Clause
 */

#if defined(PSA_ELE_S4XX_LFS_NVM_MANAGER)

#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#include "fsl_common.h"
#include "lfs.h"
#include "lfs_mflash.h"
#include "mcux_psa_s1xx_4xx_littlefs_nvm_manager.h"

/*******************************************************************************
 * Definitions
 ******************************************************************************/

#define ELE_NVM_LFS_DIR "/ele_nvm"

#ifndef ELE_NVM_LITTLEFS_START_ADDR
#define ELE_NVM_LITTLEFS_START_ADDR (LITTLEFS_START_ADDR + (LITTLEFS_BLOCK_SIZE * LITTLEFS_BLOCK_COUNT))
#endif

#ifndef ELE_NVM_LITTLEFS_BLOCK_COUNT
#define ELE_NVM_LITTLEFS_BLOCK_COUNT LITTLEFS_BLOCK_COUNT
#endif

/*******************************************************************************
 * Variables
 ******************************************************************************/

static lfs_t s_eleLfs;
static struct lfs_config s_eleLfsCfg;
static struct lfs_mflash_ctx s_eleLfsCtx = {ELE_NVM_LITTLEFS_START_ADDR};
static bool s_eleLfsMounted;

/*******************************************************************************
 * Code
 ******************************************************************************/

/* Blob path: /ele_nvm/<blob_ext>_<blob_id_msb>_<blob_id_lsb> */
static void get_blob_path(char *path, size_t path_sz, uint32_t blob_id_msb, uint32_t blob_id_lsb, uint32_t blob_ext)
{
    (void)snprintf(path, path_sz, ELE_NVM_LFS_DIR "/%08lx_%08lx_%08lx", (unsigned long)blob_ext,
                   (unsigned long)blob_id_msb, (unsigned long)blob_id_lsb);
}

int lfs_ele_fs_initialize(void)
{
    int err;

    if (s_eleLfsMounted)
    {
        return 0;
    }

    err = lfs_get_default_config(&s_eleLfsCfg);
    if (err != 0)
    {
        return err;
    }
    s_eleLfsCfg.context     = &s_eleLfsCtx;
    s_eleLfsCfg.block_count = ELE_NVM_LITTLEFS_BLOCK_COUNT;

    err = lfs_storage_init(&s_eleLfsCfg);
    if (err != 0)
    {
        return err;
    }

    err = lfs_mount(&s_eleLfs, &s_eleLfsCfg);
    if (err != LFS_ERR_OK)
    {
        err = lfs_format(&s_eleLfs, &s_eleLfsCfg);
        if (err != LFS_ERR_OK)
        {
            return err;
        }
        err = lfs_mount(&s_eleLfs, &s_eleLfsCfg);
        if (err != LFS_ERR_OK)
        {
            return err;
        }
    }

    err = lfs_mkdir(&s_eleLfs, ELE_NVM_LFS_DIR);
    if ((err != LFS_ERR_OK) && (err != LFS_ERR_EXIST))
    {
        (void)lfs_unmount(&s_eleLfs);
        return err;
    }

    s_eleLfsMounted = true;
    return 0;
}

status_t lfs_file_write_blob(
    uint32_t blob_id_msb, uint32_t blob_id_lsb, uint32_t blob_ext, uint32_t *chunk, size_t chunk_sz)
{
    lfs_file_t file;
    char path[40];
    lfs_ssize_t written;

    if (!s_eleLfsMounted || (chunk == NULL))
    {
        return kStatus_Fail;
    }

    get_blob_path(path, sizeof(path), blob_id_msb, blob_id_lsb, blob_ext);

    if (lfs_file_open(&s_eleLfs, &file, path, LFS_O_WRONLY | LFS_O_CREAT | LFS_O_TRUNC) != LFS_ERR_OK)
    {
        return kStatus_Fail;
    }

    written = lfs_file_write(&s_eleLfs, &file, chunk, chunk_sz);

    if ((lfs_file_close(&s_eleLfs, &file) != LFS_ERR_OK) || (written < 0) || ((size_t)written != chunk_sz))
    {
        return kStatus_Fail;
    }

    return kStatus_Success;
}

uint32_t *lfs_file_read_blob(
    uint32_t blob_id_msb, uint32_t blob_id_lsb, uint32_t blob_id_ext, uint32_t *chunk, size_t *sz)
{
    lfs_file_t file;
    char path[40];
    lfs_soff_t file_sz;
    lfs_ssize_t read;
    uint32_t *buffer = NULL;

    if (!s_eleLfsMounted || (sz == NULL))
    {
        return NULL;
    }

    get_blob_path(path, sizeof(path), blob_id_msb, blob_id_lsb, blob_id_ext);

    if (lfs_file_open(&s_eleLfs, &file, path, LFS_O_RDONLY) != LFS_ERR_OK)
    {
        return NULL;
    }

    file_sz = lfs_file_size(&s_eleLfs, &file);
    if (file_sz <= 0)
    {
        (void)lfs_file_close(&s_eleLfs, &file);
        return NULL;
    }

    /* If no buffer is passed, allocate one based on the file size; the caller frees it. */
    if (chunk == NULL)
    {
        buffer = malloc((size_t)file_sz);
        if (buffer == NULL)
        {
            (void)lfs_file_close(&s_eleLfs, &file);
            return NULL;
        }
        chunk = buffer;
        *sz   = (size_t)file_sz;
    }
    else if (*sz < (size_t)file_sz)
    {
        (void)lfs_file_close(&s_eleLfs, &file);
        return NULL;
    }
    else
    {
        *sz = (size_t)file_sz;
    }

    read = lfs_file_read(&s_eleLfs, &file, chunk, *sz);

    if ((lfs_file_close(&s_eleLfs, &file) != LFS_ERR_OK) || (read < 0) || ((size_t)read != *sz))
    {
        free(buffer);
        return NULL;
    }

    return chunk;
}

#endif /* PSA_ELE_S4XX_LFS_NVM_MANAGER */
