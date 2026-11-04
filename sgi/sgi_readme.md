# SGI Port for the PSA Crypto API

## Key Locations

This section outlines the different key storage locations supported by the
PSA Crypto API integration with the SGI secure subsystem.

## `PSA_KEY_LOCATION_LOCAL_STORAGE`

Transparent keys stored in plaintext in the PSA keystore.

### Key Utilization

The key material is passed directly to the SGI PKC accelerator for the
requested crypto operation. No additional import/delete cycle into a
hardware keystore is required.

## `PSA_CRYPTO_SGI_LOCATION_DUK_BLOB_STORAGE`

Device-Unique-Key (DUK) opaque blob storage. Keys in this location are
protected at the import/export boundary by sealing them into DUK-encrypted
blobs. At runtime, key material is stored in plaintext in ITS and used
directly for crypto operations.

Each blob carries 12 bytes of metadata:

| Field       | Type         | Description              |
|-------------|--------------|--------------------------|
| `key_alg`   | `uint32_t`   | PSA algorithm            |
| `key_usage` | `uint32_t`   | PSA key usage flags      |
| `key_type`  | `uint16_t`   | PSA key type             |
| `key_bits`  | `uint16_t`   | Key length in bits       |

### Supported Key Types

* `PSA_KEY_TYPE_AES` (128, 192, 256 bit)
* `PSA_KEY_TYPE_HMAC` (any PSA-legal size)
* `PSA_KEY_TYPE_RAW_DATA` (arbitrary length, e.g. BLE IRK)
* `PSA_KEY_TYPE_ECC_KEY_PAIR` (Weierstrass curves, matching the shared
  `sgi_ecc_derive_public_key()` helper used by the public-key export path):
    * `PSA_ECC_FAMILY_SECP_R1` (192, 224, 256, 384, 521 bit, subject to
      `PSA_WANT_ECC_SECP_R1_*`)
    * `PSA_ECC_FAMILY_BRAINPOOL_P_R1` (256, 384, 512 bit, subject to
      `PSA_WANT_ECC_BRAINPOOL_P_R1_*`)
    * `PSA_ECC_FAMILY_SECP_K1` (192, 256 bit, gated by
      `MCUXCL_FEATURE_ECC_SECPK1_CURVES`)

### Supported Operations

* `psa_import_key()` - accepts either plaintext key material or a
  previously exported DUK blob. If a blob is provided it is unsealed to
  recover the plaintext before storing in ITS.
* `psa_export_key()` - reads the plaintext key from ITS, seals it into a
  DUK blob, and returns the blob to the caller.
* `psa_export_public_key()` - derives the public key from the plaintext
  ECC private key stored in ITS via the shared secure scalar-multiplication
  helper `sgi_ecc_derive_public_key()` (Q = d * G), supporting the full
  Weierstrass curve set listed under Supported Key Types above.
* `psa_generate_key()` - generates random key material and stores the
  plaintext in ITS.
* `psa_key_derivation_output_key()` - derives key material and stores the
  plaintext in ITS.

### Blob Wrapping Key

The blob wrapping key is selected at build time:
* If `MCUXCL_FEATURE_KEY_DERIVATION` is defined, the Subsystem Resident
  Sealing Key (SSRK) is derived via CKDF and cached for the lifetime of the
  session. It can be zeroized explicitly by calling `sgi_ssrk_zeroize()`
  (e.g. on `psa_crypto_deinit()`).
* Otherwise, the DUK stored in SGI coprocessor slot 6 is used directly.

### Key Utilization

Since keys in this location are stored as plaintext in ITS at runtime,
crypto operations (cipher, AEAD, MAC, sign/verify) use the plaintext
key buffer directly - the same path as `PSA_KEY_LOCATION_LOCAL_STORAGE`.

## `PSA_CRYPTO_SGI_LOCATION_NBU_ESK_BLOB_STORAGE`

Opaque location for the BLE Advanced Secure Mode session key. Keys are
derived here and, on export, wrapped for the NBU / LE controller as a
16-byte blob `ESK = e(NBU_DKEY_SK, SK)`, where `e()` is a single-block
AES-128 ECB encryption and `NBU_DKEY_SK` is a 16-byte built-in key
generated randomly once per boot.

Supported operations: `psa_key_derivation_output_key()`, `psa_export_key()`.

## `PSA_CRYPTO_SGI_LOCATION_NBU_EIRK_BLOB_STORAGE`

Opaque location for the BLE Advanced Secure Mode Identity Resolving Key
(IRK). On export the key is wrapped for the LE controller as a 16-byte
blob `EIRK = e(NBU_DKEY_IRK, IRK)`, consumed over the PKB bus and valid
only until the next reset (`NBU_DKEY_IRK` is regenerated per boot).

Supported operations: `psa_generate_key()`, `psa_import_key()`,
`psa_export_key()`.

Import accepts two formats, distinguished by input length (PSA has no
import format specifier):
* 16-byte plaintext IRK, stored verbatim in ITS, or
* 44-byte DUK / ELKE-format blob (`SGI_DUK_BLOB_SIZE(16)`), unsealed to
  recover the 16-byte plaintext IRK.

Note: import and export are intentionally not inverse operations. Import
consumes a persistent device-unique blob (or plaintext), while export
produces a transient controller-bound EIRK blob.

### NBU built-in keys

`NBU_DKEY_SK` and `NBU_DKEY_IRK` are 16-byte keys generated randomly once
per boot and handed to the NBU controller by writing them into the BRIC
`KEY0` / `KEY1` (PKB bus) registers. They are the wrapping keys for the
ESK and EIRK export blobs respectively.

#### BRIC usage contract (host / NBU)

The driver only *stores* the keys in the BRIC key_store; it does not make
them usable by the LTC on its own. The application and the NBU firmware are
responsible for the rest:

1. **Publish first.** The host application calls
   `sgi_nbu_keys_publish_to_nbu()` after `psa_crypto_init()` and after the
   radio power domain is up. This writes `NBU_DKEY_SK` to BRIC `KEY0` and
   `NBU_DKEY_IRK` to BRIC `KEY1`.
2. **NBU selects the key.** Only after the keys are published may the NBU
   firmware use them: it writes `BRIC_CONFIG.KEY_INDEX` (0 = `KEY0`,
   1 = `KEY1`) to move the selected key into the LTC before unwrapping an
   ESK or EIRK blob. The driver never writes `KEY_INDEX`.
3. **Serialization is the user's responsibility.** BRIC has no hardware
   arbitration between the host and the NBU, and the driver takes no lock
   and does no handshake with the NBU. The application must make sure the
   NBU is not using BRIC while `sgi_nbu_keys_publish_to_nbu()` or
   `sgi_nbu_keys_refresh()` (which publishes again) runs - for example by
   publishing after radio bring-up but before the link layer starts, or
   between connections.

  # Additional Optional Features

  * **Double cipher with CMAC verification** - When enabled, cipher
    encrypt/decrypt operations are performed twice and verified using
    AES-128-CMAC to detect potential fault injection attacks. This feature is
    enabled through the
    `MCUX_COMPONENT_component.psa_crypto_driver.sgi.feature.double_cipher_enable`
    Kconfig option.

    *Disabled by default*.
# Cryptographic Support for Given Key Locations

## Keyless Algorithms

* Hash
    * One-Go and Multipart:
        * `PSA_ALG_SHA_224`
        * `PSA_ALG_SHA_256`
        * `PSA_ALG_SHA_384`
        * `PSA_ALG_SHA_512`
        * `PSA_ALG_SHA3_224` (gated by `MCUXCL_FEATURE_HASH_C_SHA3` + `PSA_WANT_ALG_SHA3_224`)
        * `PSA_ALG_SHA3_256` (gated by `MCUXCL_FEATURE_HASH_C_SHA3` + `PSA_WANT_ALG_SHA3_256`)
        * `PSA_ALG_SHA3_384` (gated by `MCUXCL_FEATURE_HASH_C_SHA3` + `PSA_WANT_ALG_SHA3_384`)
        * `PSA_ALG_SHA3_512` (gated by `MCUXCL_FEATURE_HASH_C_SHA3` + `PSA_WANT_ALG_SHA3_512`)


## `PSA_KEY_LOCATION_LOCAL_STORAGE`

* Cipher
    * Unauthenticated
        * One-Go:
            * AES: `PSA_ALG_ECB_NO_PADDING`, `PSA_ALG_CBC_NO_PADDING`,
              `PSA_ALG_CTR` (128/192/256 bit keys; 192-bit keys are gated by
              `MCUXCL_FEATURE_AES192`)
    * Authenticated (AEAD)
        * One-Go and Multipart:
            * AES: `PSA_ALG_GCM` (tag length 4, 8, 12-16 bytes;
              128/192/256 bit keys, 192-bit gated by `MCUXCL_FEATURE_AES192`)
            * AES: `PSA_ALG_CCM` (tag length 4-16 bytes, even;
              128/192/256 bit keys, 192-bit gated by `MCUXCL_FEATURE_AES192`)
* MAC
    * One-Go:
        * `PSA_ALG_CMAC` (AES, 128/192/256 bit keys)
        * `PSA_ALG_HMAC` with `PSA_ALG_SHA_224`, `PSA_ALG_SHA_256`,
          `PSA_ALG_SHA_384`, `PSA_ALG_SHA_512` (each subject to the
          corresponding `PSA_WANT_ALG_SHA_*`, gated by `PSA_WANT_ALG_HMAC`)
    * Multipart:
        * `PSA_ALG_CMAC` (AES, 128/192/256 bit keys)
        * `PSA_ALG_HMAC` with `PSA_ALG_SHA_224`, `PSA_ALG_SHA_256`,
          `PSA_ALG_SHA_384`, `PSA_ALG_SHA_512` (each subject to the
          corresponding `PSA_WANT_ALG_SHA_*`, gated by `PSA_WANT_ALG_HMAC`)

* Asymmetric Cryptography
    * Sign / Verify Hash (randomized ECDSA only; deterministic ECDSA is not supported):
        * `PSA_ALG_ECDSA` with `PSA_ECC_FAMILY_SECP_R1`
          (192, 224, 256, 384, 521 bit, subject to `PSA_WANT_ECC_SECP_R1_*`)
        * `PSA_ALG_ECDSA` with `PSA_ECC_FAMILY_BRAINPOOL_P_R1`
          (256, 384, 512 bit, subject to `PSA_WANT_ECC_BRAINPOOL_P_R1_*`)
        * `PSA_ALG_ECDSA` with `PSA_ECC_FAMILY_SECP_K1`
          (192, 256 bit, gated by `MCUXCL_FEATURE_ECC_SECPK1_CURVES`)
    * Export Public Key (`psa_export_public_key`, via the PKC component's
      `pkc_transparent_export_public_key`): for an ECC key pair the public
      point is derived on-chip as Q = d * G and returned in SEC1 uncompressed
      format (`0x04 || X || Y`); for an ECC public key the stored point is
      copied out. Supported Weierstrass curves:
        * `PSA_ECC_FAMILY_SECP_R1`
          (192, 224, 256, 384, 521 bit, subject to `PSA_WANT_ECC_SECP_R1_*`)
        * `PSA_ECC_FAMILY_BRAINPOOL_P_R1`
          (256, 384, 512 bit, subject to `PSA_WANT_ECC_BRAINPOOL_P_R1_*`)
        * `PSA_ECC_FAMILY_SECP_K1`
          (192, 256 bit, gated by `MCUXCL_FEATURE_ECC_SECPK1_CURVES`)
    * Key Agreement:
        * `PSA_ALG_ECDH` (Weierstrass curves: SECP_R1, SECP_K1, BRAINPOOL_P_R1),
          raw shared secret only

## Vendor BLE Key Derivation

Two NXP vendor key-derivation algorithms support the BLE Advanced Secure
Mode use cases. Both live in the PSA vendor algorithm range and report true
for `PSA_ALG_IS_KEY_DERIVATION()`.

| Algorithm             | Value      | Purpose                                    |
|-----------------------|------------|--------------------------------------------|
| `PSA_ALG_BLE_F5`      | 0x88000001 | LE Secure Connections F5 (LTK + MAC key)   |
| `PSA_ALG_BLE_NXP_ESK` | 0x88000002 | Advanced Secure Mode session key `e(LTK, SKD)` |
