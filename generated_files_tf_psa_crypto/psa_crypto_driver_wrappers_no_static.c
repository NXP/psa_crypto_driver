/*
 *  Functions to delegate cryptographic operations to an available
 *  and appropriate accelerator.
 *  Warning: This file is now auto-generated.
 */
/*  Copyright The Mbed TLS Contributors
 *  SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-or-later
 */


/* BEGIN-common headers */
#include "tf_psa_crypto_common.h"
#include "psa_crypto_aead.h"
#include "psa_crypto_cipher.h"
#include "psa_crypto_core.h"
#include "psa_crypto_driver_wrappers_no_static.h"
#include "psa_crypto_hash.h"
#include "psa_crypto_mac.h"
#include "psa_crypto_pake.h"
#include "psa_crypto_rsa.h"

#if defined(TF_PSA_CRYPTO_PQCP_MLDSA_ENABLED)
#include "psa_crypto_mldsa.h"
#endif

#include "mbedtls/platform.h"
/* END-common headers */

#if defined(MBEDTLS_PSA_CRYPTO_C)

/* BEGIN-driver headers */
/* Headers for p256 transparent driver */
#if defined(MBEDTLS_PSA_P256M_DRIVER_ENABLED)
#include "../drivers/p256-m/p256-m_driver_entrypoints.h"

#endif
/* Headers for hashcrypt transparent driver */
#if defined(PSA_CRYPTO_DRIVER_HASHCRYPT)
#include "hashcrypt.h"

#endif
/* Headers for casper transparent driver */
#if defined(PSA_CRYPTO_DRIVER_CASPER)
#include "casper.h"

#endif
/* Headers for dcp transparent driver */
#if defined(PSA_CRYPTO_DRIVER_DCP)
#include "dcp.h"

#endif
/* Headers for sgi transparent driver */
#if defined(PSA_CRYPTO_DRIVER_SGI)
#include "sgi.h"

#endif
/* Headers for pkc transparent driver */
#if defined(PSA_CRYPTO_DRIVER_PKC)
#include "pkc.h"

#endif
/* Headers for ele_hseb opaque driver */
#if defined(PSA_CRYPTO_DRIVER_ELE_HSEB)
#include "ele_hseb.h"

#endif
/* Headers for ele_hseb transparent driver */
#if defined(PSA_CRYPTO_DRIVER_ELE_HSEB)
#include "ele_hseb.h"

#endif
/* Headers for caam opaque driver */
#if defined(PSA_CRYPTO_DRIVER_CAAM)
#include "caam.h"

#endif
/* Headers for caam transparent driver */
#if defined(PSA_CRYPTO_DRIVER_CAAM)
#include "caam.h"

#endif
/* Headers for ela_csec transparent driver */
#if defined(PSA_CRYPTO_DRIVER_ELA_CSEC)
#include "ela_csec.h"

#endif
/* Headers for ele_s2xx transparent driver */
#if defined(PSA_CRYPTO_DRIVER_ELE_S2XX)
#include "ele_s2xx.h"

#endif
/* Headers for ele_s2xx opaque driver */
#if defined(PSA_CRYPTO_DRIVER_ELE_S2XX)
#include "ele_s2xx.h"

#endif
/* Headers for ele_s1xx_4xx opaque driver */
#if defined(PSA_CRYPTO_DRIVER_ELE_S1XX_4XX)
#include "ele_s1xx_4xx.h"

#endif
/* Headers for ele_s1xx_4xx transparent driver */
#if defined(PSA_CRYPTO_DRIVER_ELE_S1XX_4XX)
#include "ele_s1xx_4xx.h"

#endif
/* Headers for els_pkc transparent driver */
#if defined(PSA_CRYPTO_DRIVER_ELS_PKC)
#include "els_pkc_driver.h"

#endif
/* Headers for els_pkc opaque driver */
#if defined(PSA_CRYPTO_DRIVER_ELS_PKC)
#include "els_pkc_driver.h"

#endif
/* Headers for mcux_spake2p transparent driver */
#if defined(PSA_USE_MCUX_SPAKE2P_DRIVER)
#include "mcux_psa_sgi_spake2p.h"

#endif

/* Include TF-M builtin key driver */
#if defined(PSA_CRYPTO_DRIVER_TFM_BUILTIN_KEY_LOADER)
#ifndef PSA_CRYPTO_DRIVER_PRESENT
#define PSA_CRYPTO_DRIVER_PRESENT
#endif
#ifndef PSA_CRYPTO_ACCELERATOR_DRIVER_PRESENT
#define PSA_CRYPTO_ACCELERATOR_DRIVER_PRESENT
#endif
#include "tfm_builtin_key_loader.h"
#endif /* PSA_CRYPTO_DRIVER_TFM_BUILTIN_KEY_LOADER */

#if defined(PSA_CRYPTO_DRIVER_CC3XX)
#ifndef PSA_CRYPTO_DRIVER_PRESENT
#define PSA_CRYPTO_DRIVER_PRESENT
#endif
#ifndef PSA_CRYPTO_ACCELERATOR_DRIVER_PRESENT
#define PSA_CRYPTO_ACCELERATOR_DRIVER_PRESENT
#endif
#include "cc3xx.h"
#endif /* PSA_CRYPTO_DRIVER_CC3XX */

/* END-driver headers */

/* Auto-generated values depending on which drivers are registered.
 * ID 0 is reserved for unallocated operations.
 * ID 1 is reserved for the Mbed TLS software driver. */
/* BEGIN-driver id definition */
enum {
    PSA_CRYPTO_MBED_TLS_DRIVER_ID = 1,
    MBEDTLS_TEST_OPAQUE_DRIVER_ID,
    MBEDTLS_TEST_TRANSPARENT_DRIVER_ID,
P256_TRANSPARENT_DRIVER_ID,
HASHCRYPT_TRANSPARENT_DRIVER_ID,
CASPER_TRANSPARENT_DRIVER_ID,
DCP_TRANSPARENT_DRIVER_ID,
SGI_TRANSPARENT_DRIVER_ID,
PKC_TRANSPARENT_DRIVER_ID,
ELE_HSEB_OPAQUE_DRIVER_ID,
ELE_HSEB_TRANSPARENT_DRIVER_ID,
CAAM_OPAQUE_DRIVER_ID,
CAAM_TRANSPARENT_DRIVER_ID,
ELA_CSEC_TRANSPARENT_DRIVER_ID,
ELE_S2XX_TRANSPARENT_DRIVER_ID,
ELE_S2XX_OPAQUE_DRIVER_ID,
ELE_S1XX_4XX_OPAQUE_DRIVER_ID,
ELE_S1XX_4XX_TRANSPARENT_DRIVER_ID,
ELS_PKC_TRANSPARENT_DRIVER_ID,
ELS_PKC_OPAQUE_DRIVER_ID,
MCUX_SPAKE2P_TRANSPARENT_DRIVER_ID,

#if defined(PSA_CRYPTO_DRIVER_TFM_BUILTIN_KEY_LOADER)
    PSA_CRYPTO_TFM_BUILTIN_KEY_LOADER_DRIVER_ID,
#endif /* PSA_CRYPTO_DRIVER_TFM_BUILTIN_KEY_LOADER */
#if defined(PSA_CRYPTO_DRIVER_CC3XX)
    PSA_CRYPTO_CC3XX_DRIVER_ID,
#endif /* PSA_CRYPTO_DRIVER_CC3XX */
};

/* END-driver id */

/* BEGIN-Common Macro definitions */

/* END-Common Macro definitions */

/** Get the key buffer size required to store the key material of a key
 *  associated with an opaque driver.
 *
 * \param[in] attributes  The key attributes.
 * \param[out] key_buffer_size  Minimum buffer size to contain the key material
 *
 * \retval #PSA_SUCCESS
 *         The minimum size for a buffer to contain the key material has been
 *         returned successfully.
 * \retval #PSA_ERROR_NOT_SUPPORTED
 *         The type and/or the size in bits of the key or the combination of
 *         the two is not supported.
 * \retval #PSA_ERROR_INVALID_ARGUMENT
 *         The key is declared with a lifetime not known to us.
 */
psa_status_t psa_driver_wrapper_get_key_buffer_size(
    const psa_key_attributes_t *attributes,
    size_t *key_buffer_size )
{
    psa_key_location_t location = PSA_KEY_LIFETIME_GET_LOCATION( psa_get_key_lifetime(attributes) );
    psa_key_type_t key_type = psa_get_key_type(attributes);
    size_t key_bits = psa_get_key_bits(attributes);

    *key_buffer_size = 0;
    switch( location )
    {
#if defined(PSA_CRYPTO_DRIVER_TEST)
        case PSA_CRYPTO_TEST_DRIVER_LOCATION:
#if defined(MBEDTLS_PSA_CRYPTO_BUILTIN_KEYS)
            /* Emulate property 'builtin_key_size' */
            if( psa_key_id_is_builtin(
                    MBEDTLS_SVC_KEY_ID_GET_KEY_ID(
                        psa_get_key_id( attributes ) ) ) )
            {
                *key_buffer_size = sizeof( psa_drv_slot_number_t );
                return( PSA_SUCCESS );
            }
#endif /* MBEDTLS_PSA_CRYPTO_BUILTIN_KEYS */
            *key_buffer_size = mbedtls_test_opaque_size_function( key_type,
                                                                  key_bits );
            return( ( *key_buffer_size != 0 ) ?
                    PSA_SUCCESS : PSA_ERROR_NOT_SUPPORTED );
#endif /* PSA_CRYPTO_DRIVER_TEST */
#if defined(PSA_CRYPTO_DRIVER_CAAM)
        case 0x000001:
            *key_buffer_size = caam_common_size_function(key_type,
                                                        key_bits );
            return( ( *key_buffer_size != 0 ) ?
                    PSA_SUCCESS : PSA_ERROR_NOT_SUPPORTED );
            break;
#endif /* PSA_CRYPTO_DRIVER_CAAM */
#if defined(PSA_CRYPTO_DRIVER_ELE_S2XX)
        case PSA_CRYPTO_LOCATION_S200_KEY_STORAGE_NON_EL2GO:
            *key_buffer_size = ele_s2xx_opaque_get_key_buffer_size( attributes );
            return( ( *key_buffer_size != 0 ) ?
                    PSA_SUCCESS : PSA_ERROR_NOT_SUPPORTED );
            break;
#endif /* PSA_CRYPTO_DRIVER_ELE_S2XX */

#if defined(PSA_CRYPTO_DRIVER_ELE_S1XX_4XX)
        case PSA_CRYPTO_ELE_S1XX_4XX_LOCATION:
            *key_buffer_size = ele_s1xx_4xx_opaque_size_function(key_type,
                                                           key_bits );
            return( ( *key_buffer_size != 0 ) ?
                    PSA_SUCCESS : PSA_ERROR_NOT_SUPPORTED );
            break;
#endif /* PSA_CRYPTO_DRIVER_ELE_S1XX_4XX */
#if defined(PSA_CRYPTO_DRIVER_ELE_HSEB)
        case PSA_KEY_LOCATION_ELE_HSEB:
            *key_buffer_size = ele_hseb_opaque_get_key_buffer_size( attributes );
            return( ( *key_buffer_size != 0 ) ?
                    PSA_SUCCESS : PSA_ERROR_NOT_SUPPORTED );
#endif /* PSA_CRYPTO_DRIVER_ELE_HSEB */
#if defined(PSA_CRYPTO_DRIVER_ELS_PKC)
        case PSA_CRYPTO_ELS_PKC_LOCATION_S50_ENC_STORAGE_KEY:
        case PSA_CRYPTO_ELS_PKC_LOCATION_S50_ENC_STORAGE_DATA:
        case PSA_CRYPTO_ELS_PKC_LOCATION_S50_BLOB_STORAGE:
        case PSA_CRYPTO_ELS_PKC_LOCATION_S50_KEY_GEN_STORAGE:
        case PSA_CRYPTO_ELS_PKC_LOCATION_S50_RFC3394_STORAGE:
            *key_buffer_size = els_pkc_opaque_size_function_key_buff_size(
                                                                attributes);
            return( ( *key_buffer_size != 0 ) ?
                    PSA_SUCCESS : PSA_ERROR_NOT_SUPPORTED );
#endif /* PSA_CRYPTO_DRIVER_ELS_PKC */
#if defined(PSA_CRYPTO_DRIVER_SGI)
        case PSA_CRYPTO_SGI_LOCATION_DUK_BLOB_STORAGE:
            *key_buffer_size = sgi_opaque_get_key_buffer_size( attributes );
            return( ( *key_buffer_size != 0 ) ?
                    PSA_SUCCESS : PSA_ERROR_NOT_SUPPORTED );
#endif /* PSA_CRYPTO_DRIVER_SGI */
#if defined(PSA_CRYPTO_DRIVER_TFM_BUILTIN_KEY_LOADER)
        case TFM_BUILTIN_KEY_LOADER_KEY_LOCATION:
            return tfm_builtin_key_loader_get_key_buffer_size(psa_get_key_id(attributes),
                                                              key_buffer_size);
#endif /* PSA_CRYPTO_DRIVER_TFM_BUILTIN_KEY_LOADER */

        default:
            (void)key_type;
            (void)key_bits;
            return( PSA_ERROR_INVALID_ARGUMENT );
    }
}

psa_status_t psa_driver_wrapper_export_public_key(
    const psa_key_attributes_t *attributes,
    const uint8_t *key_buffer, size_t key_buffer_size,
    uint8_t *data, size_t data_size, size_t *data_length )

{

    psa_status_t status = PSA_ERROR_INVALID_ARGUMENT;
    psa_key_location_t location = PSA_KEY_LIFETIME_GET_LOCATION(
                                      psa_get_key_lifetime( attributes ) );

    switch( location )
    {
        case PSA_KEY_LOCATION_LOCAL_STORAGE:
#if defined(PSA_CRYPTO_DRIVER_TFM_BUILTIN_KEY_LOADER)
        case TFM_BUILTIN_KEY_LOADER_KEY_LOCATION:
#endif /* defined(PSA_CRYPTO_DRIVER_TFM_BUILTIN_KEY_LOADER) */
            /* Key is stored in the slot in export representation, so
             * cycle through all known transparent accelerators */
#if defined(PSA_CRYPTO_ACCELERATOR_DRIVER_PRESENT)

#if (defined(MBEDTLS_PSA_P256M_DRIVER_ENABLED) )
            status = p256_transparent_export_public_key
                (attributes,
                                key_buffer,
                                key_buffer_size,
                                data,
                                data_size,
                                data_length
            );

            if( status != PSA_ERROR_NOT_SUPPORTED )
                return( status );
#endif





#if (defined(PSA_CRYPTO_DRIVER_PKC) )
            status = pkc_transparent_export_public_key
                (attributes,
                                key_buffer,
                                key_buffer_size,
                                data,
                                data_size,
                                data_length
            );

            if( status != PSA_ERROR_NOT_SUPPORTED )
                return( status );
#endif




#if (defined(PSA_CRYPTO_DRIVER_ELE_S2XX) )
            status = ele_s2xx_transparent_export_public_key
                (attributes,
                                key_buffer,
                                key_buffer_size,
                                data,
                                data_size,
                                data_length
            );

            if( status != PSA_ERROR_NOT_SUPPORTED )
                return( status );
#endif





#if defined(PSA_CRYPTO_DRIVER_CC3XX)
            status = cc3xx_export_public_key(
                         attributes,
                         key_buffer,
                         key_buffer_size,
                         data,
                         data_size,
                         data_length );
            return( status );
#endif /* PSA_CRYPTO_DRIVER_CC3XX */

#if (defined(PSA_CRYPTO_DRIVER_ELS_PKC) )
            status = els_pkc_transparent_export_public_key
                (attributes,
                                key_buffer,
                                key_buffer_size,
                                data,
                                data_size,
                                data_length
            );

            if( status != PSA_ERROR_NOT_SUPPORTED )
                return( status );
#endif

#endif /* PSA_CRYPTO_ACCELERATOR_DRIVER_PRESENT */
            /* Fell through, meaning no accelerator supports this operation */

#if defined(TF_PSA_CRYPTO_PQCP_MLDSA_ENABLED)
            if (psa_get_key_type(attributes) == PSA_KEY_TYPE_ML_DSA_KEY_PAIR) {
                status = tf_psa_crypto_mldsa_export_public_key(
                            attributes,
                            key_buffer, key_buffer_size,
                            data, data_size, data_length);
                return status;
            }
#endif
            return( psa_export_public_key_internal( attributes,
                                                    key_buffer,
                                                    key_buffer_size,
                                                    data,
                                                    data_size,
                                                    data_length ) );

        /* Add cases for opaque driver here */
#if defined(PSA_CRYPTO_ACCELERATOR_DRIVER_PRESENT)




#if (defined(PSA_CRYPTO_DRIVER_ELE_S1XX_4XX) )
        case 0x000001:
            return( ele_s1xx_4xx_opaque_export_public_key
            (attributes,
                            key_buffer,
                            key_buffer_size,
                            data,
                            data_size,
                            data_length
        ));
#endif



#if defined(PSA_CRYPTO_DRIVER_CAAM)
        case 0x000001:
            return( caam_common_export_public_key
            (attributes,
                            key_buffer,
                            key_buffer_size,
                            data,
                            data_size,
                            data_length
        ));
#endif /* PSA_CRYPTO_DRIVER_CAAM */
#if defined(PSA_CRYPTO_DRIVER_ELE_S2XX)
        case PSA_CRYPTO_LOCATION_S200_KEY_STORAGE:
        case PSA_CRYPTO_LOCATION_S200_KEY_STORAGE_NON_EL2GO:
            return( ele_s2xx_opaque_export_public_key
            (attributes,
                            key_buffer,
                            key_buffer_size,
                            data,
                            data_size,
                            data_length
        ));
#endif /* PSA_CRYPTO_DRIVER_ELE_S2XX */
#if defined(PSA_CRYPTO_DRIVER_ELE_HSEB)
        case PSA_KEY_LOCATION_ELE_HSEB:
            return( ele_hseb_opaque_export_public_key(
                            attributes,
                            key_buffer,
                            key_buffer_size,
                            data,
                            data_size,
                            data_length
        ));
#endif /* PSA_CRYPTO_DRIVER_ELE_HSEB */
#if defined(PSA_CRYPTO_DRIVER_ELS_PKC)
        case PSA_CRYPTO_ELS_PKC_LOCATION_S50_ENC_STORAGE_KEY:
        case PSA_CRYPTO_ELS_PKC_LOCATION_S50_ENC_STORAGE_DATA:
        case PSA_CRYPTO_ELS_PKC_LOCATION_S50_BLOB_STORAGE:
        case PSA_CRYPTO_ELS_PKC_LOCATION_S50_KEY_GEN_STORAGE:
        case PSA_CRYPTO_ELS_PKC_LOCATION_S50_RFC3394_STORAGE:
            return( els_pkc_opaque_export_public_key
            (attributes,
                            key_buffer,
                            key_buffer_size,
                            data,
                            data_size,
                            data_length
        ));
#endif /* PSA_CRYPTO_DRIVER_ELS_PKC */
#if defined(PSA_CRYPTO_DRIVER_SGI)
        case PSA_CRYPTO_SGI_LOCATION_DUK_BLOB_STORAGE:
            return( sgi_opaque_export_public_key(
                            attributes,
                            key_buffer,
                            key_buffer_size,
                            data,
                            data_size,
                            data_length
        ));
#endif /* PSA_CRYPTO_DRIVER_SGI */
#endif /* PSA_CRYPTO_ACCELERATOR_DRIVER_PRESENT */
        default:
            /* Key is declared with a lifetime not known to us */
            return( status );
    }

}

psa_status_t psa_driver_wrapper_get_builtin_key(
    psa_drv_slot_number_t slot_number,
    psa_key_attributes_t *attributes,
    uint8_t *key_buffer, size_t key_buffer_size, size_t *key_buffer_length )
{

    psa_key_location_t location = PSA_KEY_LIFETIME_GET_LOCATION( psa_get_key_lifetime(attributes) );
    switch( location )
    {
#if defined(PSA_CRYPTO_ACCELERATOR_DRIVER_PRESENT)







#if defined(PSA_CRYPTO_DRIVER_TFM_BUILTIN_KEY_LOADER)
        case TFM_BUILTIN_KEY_LOADER_KEY_LOCATION:
            return( tfm_builtin_key_loader_get_builtin_key(
                        slot_number,
                        attributes,
                        key_buffer, key_buffer_size, key_buffer_length ) );
#endif /* PSA_CRYPTO_DRIVER_TFM_BUILTIN_KEY_LOADER */
#if defined(PSA_CRYPTO_DRIVER_ELS_PKC)
        case PSA_CRYPTO_ELS_PKC_LOCATION_S50_ENC_STORAGE_KEY:
        case PSA_CRYPTO_ELS_PKC_LOCATION_S50_ENC_STORAGE_DATA:
        case PSA_CRYPTO_ELS_PKC_LOCATION_S50_BLOB_STORAGE:
        case PSA_CRYPTO_ELS_PKC_LOCATION_S50_KEY_GEN_STORAGE:
        case PSA_CRYPTO_ELS_PKC_LOCATION_S50_RFC3394_STORAGE:
            return( els_pkc_opaque_get_builtin_key
            (slot_number,
                            attributes,
                            key_buffer,
                            key_buffer_size,
                            key_buffer_length
        ));
#endif /* PSA_CRYPTO_DRIVER_ELS_PKC */
#endif /* PSA_CRYPTO_ACCELERATOR_DRIVER_PRESENT */
        default:
            (void) slot_number;
            (void) key_buffer;
            (void) key_buffer_size;
            (void) key_buffer_length;
            return( PSA_ERROR_DOES_NOT_EXIST );
    }

}

#endif /* MBEDTLS_PSA_CRYPTO_C */
