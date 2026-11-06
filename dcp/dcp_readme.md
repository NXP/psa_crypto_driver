# DCP

The DCP port implements a PSA transparent driver on top of the Data
Co-Processor (DCP) through the SDK `fsl_dcp` driver.

Enable it with the `MCUX_COMPONENT_component.psa_crypto_driver.dcp` Kconfig
option (Zephyr: `CONFIG_PSA_CRYPTO_DRIVER_DCP`).

## Key Locations

Only `PSA_KEY_LOCATION_LOCAL_STORAGE` is supported. Keys are transparent and
are loaded into DCP for each operation.

## Cryptographic Support

| Category | Algorithms |
| --- | --- |
| Hash | SHA-1, SHA-256 (1) |
| Unauthenticated cipher | AES-128: ECB_NO_PADDING, CBC_NO_PADDING, CBC_PKCS7 |
| Entropy | Hardware entropy source (see `mcux_psa_dcp_entropy.c`) |

All other algorithms fall back to the TF-PSA-Crypto software implementation.

(1) Disabled by default. DCP hashing requires the memory used by DCP to be
either in write-through mode or not cached. Write-through mode cannot be used
because of Arm Erratum 1259864. Define `PSA_CRYPTO_DRIVER_DCP_ENFORCE_HASH` to
enable it.
