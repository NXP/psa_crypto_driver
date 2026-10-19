/*
 * Copyright 2024, 2026 NXP
 *
 *
 * SPDX-License-Identifier: BSD-3-Clause
 */

#if defined(PLATFORM_HYBRID_RKTH_ENABLED)
    #include "fsl_efuse.h"
#endif 

#include "fsl_device_registers.h"
#include <mcuxClPsaDriver.h>

#include <mbedtls/platform.h>
#include <string.h>
#include <assert.h>

#include "mcuxClPsaDriver_Oracle_ElsUtils.h"
#include "mcuxClPsaDriver_Functions.h"

#define FUSE_SECUREBOOT_CFG_IDX                 (6u)
#define FUSE_SECUREBOOT_CFG_ENF_CNSA_SHIFT      (8u)
#define FUSE_SECUREBOOT_CFG_ENF_CNSA_MASK       (0x3UL << FUSE_SECUREBOOT_CFG_ENF_CNSA_SHIFT)

#define CMPA_BASE_ADDR                          (0x01004000u)

#define IFR_SECURE_BOOT_CFG_IDX                 (0x50u)
#define IFR_SECURE_BOOT_CFG_ENF_CNSA_SHIFT      (8u)
#define IFR_SECURE_BOOT_CFG_ENF_CNSA_MASK       (0x3UL << IFR_SECURE_BOOT_CFG_ENF_CNSA_SHIFT)

#define IFR_ROTKH_31_0_IDX                      (0x60u)
#define IFR_PQC_ROTKH_31_0_IDX                  (0x190u)

#define NBOOT_ROOT_ROTKH_256_SIZE_IN_BYTE       (32u)
#define NBOOT_ROOT_ROTKH_384_SIZE_IN_BYTE       (48u)
#define NBOOT_ROOT_ROTKH_768_SIZE_IN_BYTE       (96u)

/**
 * @defgroup NXPCLCSS_HASH_BLOCK_SIZE_ NXPCLCSS_HASH_BLOCK_SIZE_
 * @brief Defines block sizes used by the supported hash algorithms
 * @ingroup nxpClCss_Hash_Macros
 * @{s
 */
#if !defined(PLATFORM_HYBRID_RKTH_ENABLED)
  #define NBOOT_MAX_ROTKH_SIZE_IN_BYTES         NBOOT_ROOT_ROTKH_384_SIZE_IN_BYTE
  #define NXPCLCSS_HASH_BLOCK_SIZE_SHA_256      64U ///< SHA-256 output size: 512 bit (64 bytes)
#else 
  #define NBOOT_MAX_ROTKH_SIZE_IN_BYTES         NBOOT_ROOT_ROTKH_768_SIZE_IN_BYTE
  #define NXPCLCSS_HASH_BLOCK_SIZE_SHA_256      128U ///< SHA-256 output size: 1024 bit (128 bytes)
#endif 

#if defined(PLATFORM_HYBRID_RKTH_ENABLED)
static uint32_t el2go_get_secure_boot_efuse_cfg(void)
{
  uint32_t secure_boot_fuse_cfg = 0u;
  
  EFUSE_Init();
  
  assert(EFUSE_Read(FUSE_SECUREBOOT_CFG_IDX, &secure_boot_fuse_cfg) == kStatus_Success);
  
  secure_boot_fuse_cfg = ((secure_boot_fuse_cfg & FUSE_SECUREBOOT_CFG_ENF_CNSA_MASK) >>
                          FUSE_SECUREBOOT_CFG_ENF_CNSA_SHIFT);
  
  return secure_boot_fuse_cfg;
}

static bool el2go_is_hybrid_rkth()
{  
  uint32_t enf_cnsa = 0u;
  uint32_t sec_boot_cmpa = 0u;
  uint32_t enf_cnsa_efuses = 0u; 
  
  enf_cnsa_efuses = el2go_get_secure_boot_efuse_cfg(); 
  
  if (enf_cnsa_efuses == 0u) /* Only if fuses 0 -> use IFR0 */
  {
    sec_boot_cmpa = *(volatile uint32_t*)(CMPA_BASE_ADDR+IFR_SECURE_BOOT_CFG_IDX);
    
    enf_cnsa = ((sec_boot_cmpa & IFR_SECURE_BOOT_CFG_ENF_CNSA_MASK) >>
               IFR_SECURE_BOOT_CFG_ENF_CNSA_SHIFT);
  }
  else 
  {
    enf_cnsa = enf_cnsa_efuses; 
  }
  
  assert(enf_cnsa < 4u); 
       
  if (enf_cnsa > 1u) 
    return true;

  return false;
}
#endif 


psa_status_t el2go_get_device_rkth(uint32_t *rkth, size_t *rkth_size)
{
    psa_status_t status = PSA_ERROR_GENERIC_ERROR;
 
    memcpy(rkth, (uint8_t*)(CMPA_BASE_ADDR+IFR_ROTKH_31_0_IDX), NBOOT_ROOT_ROTKH_384_SIZE_IN_BYTE);
       
    if ((rkth[8] | rkth[9] | rkth[10] | rkth[11]) == 0u)
    {
        *rkth_size = NBOOT_ROOT_ROTKH_256_SIZE_IN_BYTE;
        status = PSA_SUCCESS;
    }
    else
    {
        *rkth_size = NBOOT_ROOT_ROTKH_384_SIZE_IN_BYTE;
        status = PSA_SUCCESS;
    }

#if defined(PLATFORM_HYBRID_RKTH_ENABLED)
    /*  Check if hybrid (ECC+PQC) RKTH has been provisioned */
    if (el2go_is_hybrid_rkth())
    {
        assert(*rkth_size == NBOOT_ROOT_ROTKH_384_SIZE_IN_BYTE); /* N10T doesn't support 256-bit RKTH */
        
        uint32_t* hybrid_rkth = (uint32_t*)((uint8_t*)rkth + *rkth_size);
        
        memcpy(hybrid_rkth, (uint8_t*)(CMPA_BASE_ADDR+IFR_PQC_ROTKH_31_0_IDX), NBOOT_ROOT_ROTKH_384_SIZE_IN_BYTE);
        
        *rkth_size = NBOOT_ROOT_ROTKH_768_SIZE_IN_BYTE;    
    }
#endif 

    return status;
}

uint32_t el2go_get_device_lifecycle()
{
    return SYSCON0->ELS_OTP_LC_STATE;
}

/* Computes derivation data for NXP_DIE_EL2GOOEM_MK_SK from device RKTH and lifecycle */
psa_status_t get_el2goem_mk_dd(uint8_t* dd)
{
    psa_status_t status = PSA_ERROR_GENERIC_ERROR;
    uint32_t rkth[NBOOT_MAX_ROTKH_SIZE_IN_BYTES / sizeof(uint32_t)];
    uint32_t lifecycle = el2go_get_device_lifecycle();
    size_t rkth_size;
    
    status = el2go_get_device_rkth(rkth, &rkth_size);

    do {
        // Data to hash must match the blocksize. We have at most 48/96 bytes 
        // of RKTH + 1 byte of LC + 1 min byte of padding + 8 bytes of length, resulting 
        // in max 58/106 bytes. SHA256 blocksize is 64 bytes, this will always fit for 
        // non-hybrid platforms, otherwise we allocate two blocks -> 128 bytes.
        uint8_t data_to_hash[NXPCLCSS_HASH_BLOCK_SIZE_SHA_256] = { 0 };
        uint32_t* data_to_hash_as_uint32 = (uint32_t*) &data_to_hash[0];
        
        // Copy RKTH.
        assert(data_to_hash_as_uint32);
        assert(rkth_size <= NBOOT_MAX_ROTKH_SIZE_IN_BYTES);

        for (uint32_t i = 0U; i < (rkth_size / 4U); i++)
        {
            data_to_hash_as_uint32[i] = *(rkth + i);
        }

        data_to_hash[rkth_size] = (uint8_t)(lifecycle & 0xFFU);

        
        // Calculate the hash.
        psa_algorithm_t alg = PSA_ALG_SHA_256;
        uint8_t digest[32] = { 0 };
        size_t hash_length = 0;
        status = mcuxClPsaDriver_psa_driver_wrapper_hash_compute(alg,
                                                             data_to_hash,
                                                             (rkth_size + 1u),
                                                             digest,
                                                             sizeof(digest),
                                                             &hash_length);

        

        memcpy(dd, digest, MCUXCLELS_CKDF_DERIVATIONDATA_SIZE);

        status = PSA_SUCCESS;
    } while(0);
    return status;
}
