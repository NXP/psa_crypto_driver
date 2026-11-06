# ELE S1xx / S4xx

The ELE S1xx/S4xx port implements PSA transparent and opaque drivers on top of
the EdgeLock Enclave (ELE) S100 and S400 secure subsystems.

Enable it with the `MCUX_COMPONENT_component.psa_crypto_driver.ele_s1xx_4xx`
Kconfig option (Zephyr: `CONFIG_PSA_CRYPTO_DRIVER_ELE_S4xx`).

## Key Locations

### `PSA_KEY_LOCATION_LOCAL_STORAGE`

Transparent keys stored in plaintext in the PSA keystore. They are handled by
the transparent driver.

### `PSA_CRYPTO_ELE_S1XX_4XX_LOCATION`

Opaque location `0xC00002`. Key material is
kept in the ELE key store and is never exposed in plaintext to the host. Keys
can be generated in ELE or imported. The ELE key store is persisted through an
NVM manager: SD card (`mcux_psa_s1xx_4xx_sdmmc_nvm_manager.c`, enabled with the
`MCUX_COMPONENT_component.psa_crypto_driver.ele_s1xx_4xx_sd_nvm_mgr` Kconfig
option) or Zephyr (`mcux_psa_s1xx_4xx_zephyr_nvm_manager.c`).

## Cryptographic Support

### Transparent driver

| Category | Algorithms |
| --- | --- |
| Hash | SHA-1, SHA-224, SHA-256, SHA-384, SHA-512 |
| Unauthenticated cipher | AES: ECB_NO_PADDING, CBC_NO_PADDING, CTR |
| AEAD | AES: GCM, CCM; ChaCha20-Poly1305 (1) |
| Asymmetric signature | ECDSA (SECP-R1, Brainpool-R1); RSA PKCS#1 v1.5, RSA PSS |
| Asymmetric encryption | RSA PKCS#1 v1.5, RSA OAEP |
| Key agreement | ECDH |
| Entropy | ELE RNG |

(1) S100 only.

### Opaque driver (`PSA_CRYPTO_ELE_S1XX_4XX_LOCATION`)

| Category | Algorithms |
| --- | --- |
| Unauthenticated cipher | AES: ECB_NO_PADDING, CBC_NO_PADDING, CTR |
| AEAD | AES: GCM, CCM |
| MAC | CMAC, HMAC |
| Asymmetric signature | ECDSA |
| Key generation | AES, HMAC, ECC key pairs |

Feature availability depends on the ELE firmware variant (S100 or S400).
Unsupported algorithms fall back to the TF-PSA-Crypto software implementation
for transparent keys only. Opaque keys cannot use the software fallback.

**Cache:** The memory shared with ELE must be either in write-through mode or
not cached. In write-through mode, cache invalidation of buffers returned by
ELE is handled by the driver, controlled by the `ELE_CACHE_HANDLING` macro.
