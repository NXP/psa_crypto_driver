# ELA CSEc

The ELA CSEc port implements a PSA transparent driver on top of the CSEc
security module.

Enable it with the `MCUX_COMPONENT_component.psa_crypto_driver.ela_csec`
Kconfig option.

## Prerequisites

The CSEc module requires the flash to be partitioned for EEPROM emulation
(PGMPART command) before PSA crypto acceleration can be used. The PSA port
layer does not do this step. See the `ela_csec` driver example
(`examples/driver_examples/ela_csec`), which shows the partitioning.

## Key Locations

Only `PSA_KEY_LOCATION_LOCAL_STORAGE` is supported. Keys are transparent and
are loaded into the CSEc RAM key slot for each operation.

## Cryptographic Support

| Category | Algorithms |
| --- | --- |
| Unauthenticated cipher | AES-128: ECB_NO_PADDING, CBC_NO_PADDING |
| MAC | CMAC (AES-128) |
| Entropy | CSEc RNG |

All other algorithms fall back to the TF-PSA-Crypto software implementation.
