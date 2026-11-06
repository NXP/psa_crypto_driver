# CAAM

The CAAM port implements a PSA transparent driver on top of the NXP
Cryptographic Acceleration and Assurance Module (CAAM) through the SDK
`fsl_caam` driver.

Enable it with the `MCUX_COMPONENT_component.psa_crypto_driver.caam` Kconfig
option (Zephyr: `CONFIG_PSA_CRYPTO_DRIVER_CAAM`).

## Key Locations

### `PSA_KEY_LOCATION_LOCAL_STORAGE`

Transparent keys stored in plaintext in the PSA keystore. The key material is
passed to CAAM for each operation.

### `PSA_CRYPTO_CAAM_LOCATION`

Opaque location `0x000001`. Key material is protected with CAAM key
encapsulation and is only unwrapped inside CAAM when an operation runs. The
plaintext key is never stored in the PSA keystore.

The encapsulation mode is selected at build time with
`PSA_CRYPTO_DRIVER_CAAM_OPAQUE`:

* `PSA_CRYPTO_DRIVER_CAAM_OPAQUE_ECB` - AES-ECB encapsulation (default)
* `PSA_CRYPTO_DRIVER_CAAM_OPAQUE_CCM` - AES-CCM encapsulation (authenticated)

Keys in this location are created with `psa_generate_key()` and can be used for
cipher, AEAD, asymmetric signature and asymmetric encryption operations.

## Cryptographic Support

| Category | Algorithms |
| --- | --- |
| Hash | SHA-1, SHA-224, SHA-256, SHA-384, SHA-512 |
| Unauthenticated cipher | AES: ECB_NO_PADDING, CBC_NO_PADDING, CBC_PKCS7, CTR, CFB, OFB; DES |
| AEAD | AES: GCM, CCM |
| MAC | CMAC (AES), HMAC |
| Asymmetric signature | ECDSA (SECP-R1 256, 384, 521); RSA PKCS#1 v1.5, RSA PSS |
| Asymmetric encryption | RSA PKCS#1 v1.5, RSA OAEP |
| Key generation | ECC key pairs, RSA key pairs |
| Entropy | CAAM RNG |

Algorithms not listed fall back to the TF-PSA-Crypto software implementation.
