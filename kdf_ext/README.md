# kdf_ext - temporary vendor key-derivation support for the PSA core

## Purpose

Neither PSA core used by this component has a driver interface for key
derivation. In the mbedtls3x PSA core and in tf-psa-crypto alike, the
`psa_key_derivation_*` functions only know the builtin algorithms (HKDF,
TLS 1.2 PRF, PBKDF2, ...) and reject everything else before any driver is
called. They also only accept transparent (local-storage) keys as a
derivation secret.

The NXP BLE Advanced Secure Mode needs two vendor KDFs, `PSA_ALG_BLE_F5` and
`PSA_ALG_BLE_NXP_ESK` (SGI driver, `sgi/src/opaque/mcux_psa_sgi_ble_kdf.c`).
They take their secret from an opaque key (the LTK in a DUK-blob slot) and
write their result into an opaque key location (the NBU ESK blob store).

`kdf_ext` fills that gap until the PSA core gains a key-derivation driver
model. It provides the public `psa_key_derivation_*` functions and:

- for every algorithm claimed by `psa_driver_wrapper_key_derivation_is_vendor_alg()`,
  runs the sandbox key-derivation state machine and dispatches to the
  `psa_driver_wrapper_key_derivation_*` wrappers in
  `sgi/src/opaque/psa_crypto_driver_wrappers_kdf.c`. That state machine stages
  inputs before the secret arrives, sets up the driver on the first secret,
  and then replays the staged inputs;
- forwards every other algorithm to the core's unmodified implementation,
  renamed to `mbedtls_psa_core_key_derivation_*`.

The same sources serve both cores. The only API difference is
`psa_key_derivation_output_key_ext()`: it exists in the mbedtls3x core only,
so `kdf_ext` provides and renames it only when
`PSA_KEY_PRODUCTION_PARAMETERS_INIT` is defined (`MCUX_PSA_KDF_EXT_HAVE_OUTPUT_KEY_EXT`).

The pattern, the layout and the forwarder set match `pake_ext` (SPAKE2+), so
the two extensions share one set of core hooks.

Built only when `PSA_CRYPTO_DRIVER_VENDOR_KDF` is defined, which happens when
Kconfig `MCUX_COMPONENT_component.psa_crypto_driver.kdf_ext` is selected.
`...psa_crypto_driver.sgi.opaque` selects it. The `kdf_ext` block in
`mcux.cmake` adds the sources, the include path and the macro together, so
the macro and the include path cannot diverge. The block does not depend on
which core is selected. Zephyr and TF-M builds add the same files and the
macro in `CMakeLists.txt` and `cmake/tfm.cmake`.

## Files

| File | Content |
| --- | --- |
| `src/mcux_psa_kdf_ext.c` | Public `psa_key_derivation_*` functions; vendor KDF state machine |
| `include/mcux_psa_kdf_ext_ctx.h` | `kdf_ext` member of `psa_driver_key_derivation_context_t` (staging buffer + vendor driver state) |
| `include/mcux_psa_kdf_ext_core_rename.h` | Renames the core `psa_key_derivation_*` (core TU only); declares the `mcux_psa_core_*` forwarders |

## Entry points

| Function | Vendor alg | Other algs |
| --- | --- | --- |
| `setup`, `input_bytes`, `input_integer`, `input_key`, `output_bytes`, `output_key`, `output_key_custom`, `abort` | `kdf_ext` | renamed core |
| `output_key_ext` (mbedtls3x only) | `kdf_ext` | renamed core |
| `get_capacity`, `set_capacity` | core (generic, algorithm agnostic) | core |
| `key_agreement` | core; vendor KDFs are not key-agreement KDFs | core |
| `verify_bytes`, `verify_key` | core; not supported for vendor KDFs | core |

Vendor-specific behaviour, kept out of the core:

- `input_key` locks the slot without the core's transparent-only check. The
  vendor driver's `key_derivation_input_key` decides which key locations it
  accepts as a secret. The SGI driver accepts the DUK-blob LTK and
  local-storage keys, and rejects the ESK/EIRK output locations.
- `output_key` creates the slot through the `mcux_psa_core_*` forwarders and
  imports the derived bytes through `psa_driver_wrapper_import_key()`. That
  call dispatches on the target location, so a vendor location seals the key
  without it leaving the secure side. For tf-psa-crypto this dispatch lives in
  `generated_files_tf_psa_crypto/psa_crypto_driver_wrappers.h`, which routes
  the NBU ESK and EIRK locations to `sgi_opaque_import_key()`.

## Changes in the PSA cores

All guarded by `PSA_CRYPTO_DRIVER_VENDOR_KDF`. The same changes are applied to
both cores:

| | mbedtls3x | tf-psa-crypto |
| --- | --- | --- |
| Core source | `middleware/mbedtls3x/library/psa_crypto.c` | `middleware/mbedtls/tf-psa-crypto/core/psa_crypto.c` |
| Context header | `middleware/mbedtls3x/include/psa/crypto_driver_contexts_key_derivation.h` | `middleware/mbedtls/tf-psa-crypto/include/psa/crypto_driver_contexts_key_derivation.h` |

- Core source: defines `MCUX_PSA_KDF_EXT_CORE_TU` and includes
  `mcux_psa_kdf_ext_core_rename.h` right before the key-derivation section.
  It also adds non-static forwarders to four of the file's static key-slot
  helpers: `psa_get_and_lock_key_slot_with_policy`, `psa_start_key_creation`,
  `psa_finish_key_creation` and `psa_fail_key_creation`. The forwarders are
  guarded by `PSA_USE_MCUX_SPAKE2P_DRIVER || PSA_CRYPTO_DRIVER_VENDOR_KDF`, so
  they are defined exactly once when `pake_ext` and `kdf_ext` are both enabled.
  No other key-derivation code is changed.
- Context header: adds the `kdf_ext` member to
  `psa_driver_key_derivation_context_t`. TF-M mirrors this in
  `middleware/tfm/tf-m/interface/include/psa/crypto_driver_contexts_key_derivation.h`
  so the operation layout matches on both sides.
- `psa_key_derivation_s` in `include/psa/crypto_struct.h` is **not** modified
  in either core. The staging state (`setup`, `input[]`, `input_len`) lives in
  the `kdf_ext` context instead.

Inside the core translation unit the rename also applies to the core's own
internal callers. For example, `psa_generate_derived_key_internal()` calls
`psa_key_derivation_output_bytes()`, and `psa_key_derivation_input_key()`
calls `psa_key_derivation_abort()`. Those paths only run for builtin
algorithms, because `kdf_ext` implements `output_key` and `input_key` itself
for vendor algorithms. So they correctly reach the renamed core versions.

## Origin and license

`src/mcux_psa_kdf_ext.c` is adapted from part of `core/psa_crypto.c` of the
Oberon microsystems AG PSA Crypto sandbox: the input staging and replay
(`psa_key_derivation_insert_input`, `psa_key_derivation_apply_inputs`), the
deferred driver setup in `psa_key_derivation_input_internal`, and the
derived-key creation flow of `psa_key_derivation_output_key_custom`.

- Repository: <https://github.com/ARM-software/psa-api/tree/sandbox/oberon>
- Commit: `91ac0aa6643123045de728fe0513daf0457b8e44` ("Release 2.1.1")
- Copyright The Mbed TLS Contributors, modified by Oberon microsystems AG
- License: Apache-2.0, see `LICENSE` in this directory. Upstream ships no
  NOTICE file.

Upstream describes the sandbox as not intended for production use and
without vulnerability handling; the same caveat applies to the code copied
from it here.

Changes made by NXP, on top of the upstream notice already present in the
file:

- Kept only the vendor (driver-only) KDF paths. Every builtin algorithm is
  served by the core's own implementation instead.
- Moved the staging state out of `psa_key_derivation_s` into the `kdf_ext`
  member of `psa_driver_key_derivation_context_t`, so the core's operation
  struct is unchanged.
- Replaced direct calls to core-private key-slot helpers with calls to the
  `mcux_psa_core_*` forwarders described above.
- Dropped the transparent-only check on the derivation secret; the vendor
  driver decides which key locations it accepts.
- Made `psa_key_derivation_output_key_ext()` conditional, because
  tf-psa-crypto 1.x removed it.

## Removal

Once the PSA core (mbedtls3x or tf-psa-crypto) provides key-derivation driver
dispatch, delete this directory, the core changes listed above, and the
`kdf_ext` Kconfig/cmake entries. Keep `psa_crypto_driver_wrappers_kdf.c`, which
then plugs into the core's wrapper set directly. Its prototypes already match
the sandbox `dispatch/psa_crypto_driver_wrappers.h`.
