# CASPER

The CASPER port implements a PSA transparent driver for elliptic-curve
cryptography on top of the CASPER accelerator through the SDK `fsl_casper`
driver. Symmetric cryptography and hashing on the same devices are provided by
the [HASHCRYPT port](../hashcrypt/hashcrypt_readme.md).

Enable it with the `MCUX_COMPONENT_component.psa_crypto_driver.casper` Kconfig
option (Zephyr: `CONFIG_PSA_CRYPTO_DRIVER_CASPER_HASHCRYPT`).

## Key Locations

Only `PSA_KEY_LOCATION_LOCAL_STORAGE` is supported.

## Cryptographic Support

| Category | Algorithms |
| --- | --- |
| Asymmetric signature | ECDSA (randomized and deterministic) on SECP-R1 256, 384, 521 |
| Key agreement | ECDH on SECP-R1 256, 384, 521 |
| Key generation | ECC key pairs on SECP-R1 256, 384, 521 |

Other curve families (for example SECP-K1 and Brainpool) and all other
algorithms fall back to the TF-PSA-Crypto software implementation.
