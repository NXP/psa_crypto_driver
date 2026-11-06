# HASHCRYPT

The HASHCRYPT port implements a PSA transparent driver on top of the HASHCRYPT
peripheral through the SDK `fsl_hashcrypt` driver. It is typically used together
with the [CASPER port](../casper/casper_readme.md), which covers asymmetric
cryptography on the same devices.

Enable it with the `MCUX_COMPONENT_component.psa_crypto_driver.hashcrypt`
Kconfig option (Zephyr: `CONFIG_PSA_CRYPTO_DRIVER_CASPER_HASHCRYPT`).

## Key Locations

Only `PSA_KEY_LOCATION_LOCAL_STORAGE` is supported.

## Cryptographic Support

| Category | Algorithms |
| --- | --- |
| Hash | SHA-1, SHA-256 |
| Unauthenticated cipher | AES: ECB_NO_PADDING, CBC_NO_PADDING, CBC_PKCS7, CTR, CFB, OFB |
| Entropy | Hardware entropy source (see `mcux_psa_hashcrypt_entropy.c`) |

All other algorithms fall back to the TF-PSA-Crypto software implementation.
