# pake_ext — temporary SPAKE2+ support for tf-psa-crypto

## Purpose

PSA Certified Crypto API 1.3 revised the PAKE API and added SPAKE2+
(driver interface: [psa-api#342](https://github.com/GlobalPlatform/psa-api/issues/342)).
tf-psa-crypto does not implement it yet: its `psa_pake_*` functions support
only J-PAKE and reject SPAKE2+ before any driver is called.

`pake_ext` fills that gap until tf-psa-crypto catches up. It provides the
public `psa_pake_*` functions and:

- runs the SPAKE2+ state machine and dispatches to the SGI/PKC driver
  (`sgi/src/transparent/mcux_psa_sgi_spake2p.c`) through the
  `psa_driver_wrapper_pake_*` wrappers in
  `generated_files_tf_psa_crypto/psa_crypto_driver_wrappers.h`;
- forwards every other algorithm (J-PAKE) to tf-psa-crypto's unmodified
  implementation, renamed to `mbedtls_psa_core_pake_*`.

Built only when `PSA_USE_MCUX_SPAKE2P_DRIVER` is defined, which happens when
Kconfig `MCUX_COMPONENT_component.psa_crypto_driver.spake2p`
is selected (see `mcux.cmake`).

## Files

| File | Content |
| --- | --- |
| `src/mcux_psa_pake_ext.c` | Public `psa_pake_*` functions, SPAKE2+ state machine |
| `include/mcux_psa_pake_ext_ctx.h` | SPAKE2+ member of `psa_driver_pake_context_t` |
| `include/mcux_psa_pake_ext_core_rename.h` | Renames tf-psa-crypto's `psa_pake_*`; declares the `mcux_psa_core_*` forwarders |

## Changes in tf-psa-crypto

All guarded by `PSA_USE_MCUX_SPAKE2P_DRIVER`:

- `core/psa_crypto.c`: includes `mcux_psa_pake_ext_core_rename.h` before the
  PAKE section, and adds non-static forwarders to four of this file's
  static key-slot helpers (`psa_get_and_lock_key_slot_with_policy`,
  `psa_start_key_creation`, `psa_finish_key_creation`,
  `psa_fail_key_creation`). The transparent driver uses only the first
  forwarder; the other three are reserved for a future opaque SPAKE2+
  driver.
- `include/psa/crypto_driver_contexts_composites.h`: adds `mcux_spake2p_ctx`
  to `psa_driver_pake_context_t`.

## Origin and license

`src/mcux_psa_pake_ext.c` is adapted from `psa_pake_setup()` through
`psa_pake_abort()` in `core/psa_crypto.c`, plus a few macros from
`include/psa/crypto_extra.h`, of the Oberon microsystems AG PSA Crypto
sandbox:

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

- Kept only the SPAKE2+ branches. Removed J-PAKE (served by tf-psa-crypto's
  own implementation instead), SRP-6 and WPA3-SAE (neither side implements
  them), and their dedicated sequence-check helpers.
- Adapted the operation context to tf-psa-crypto's `psa_pake_operation_s` /
  `psa_driver_pake_context_t` layout instead of Oberon's own struct.
- Replaced direct calls to core-private key-slot helpers with calls to the
  `mcux_psa_core_*` forwarders described above.
- Added `PSA_KEY_TYPE_SPAKE2P_GET_FAMILY` and `PSA_PAKE_PRIMITIVE_GET_*`,
  which tf-psa-crypto's `psa/crypto_extra.h` lacks, under `#ifndef` guards.

## Removal

Once tf-psa-crypto implements the PSA Crypto API 1.3 PAKE driver model and
ships a SPAKE2+ driver interface, delete this directory, the tf-psa-crypto
changes listed above, and the `pake_ext` block in `mcux.cmake`. Keep
`mcux_psa_sgi_spake2p.c`, adapted to the upstream driver interface, as the
only remaining SPAKE2+ driver code.
