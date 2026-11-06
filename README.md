# MCUXpresso SDK : psa_crypto_driver

## Overview
This repository is for MCUXpresso SDK PSA crypto driver middleware delivery and it contains the components officially provided in NXP MCUXpresso SDK. This repository is part of the MCUXpresso SDK overall delivery which is composed of several sub-repositories/projects. Navigate to the top/parent repository [mcuxsdk](https://github.com/nxp-mcuxpresso/mcuxsdk-manifests/) for the complete delivery of MCUXpresso SDK to be able to build and run the examples that are based on this delivery.

The PSA crypto driver provides the driver interface used to run the PSA cryptographic API on top of NXP crypto hardware IP. It is split into one port layer per hardware IP.

## Documentation
The full documentation (architecture, key locations, build integration for MCUXpresso SDK and Zephyr, TF-M, and the device overview) is in the
[PSA Crypto Driver (NXP)](https://docs.mcuxpresso.nxp.com/mcuxsdk/latest/security/middleware_security/psa_crypto_driver/index.html)
section of the [MCUXpresso SDK Online Documentation](https://docs.mcuxpresso.nxp.com/mcuxsdk/latest/introduction/README.html).

## Setup
Instructions on how to install the MCUXpresso SDK provided from GitHub via west manifest [Getting Started with SDK - Detailed Installation Instructions](https://docs.mcuxpresso.nxp.com/mcuxsdk/latest/gsd/installation.html#installation)

## Contribution
Contributions are not currently accepted. Guidelines to contribute will be posted in the future.

---------------------------------
## Repo Specific Content

### Usage in Zephyr
This repository is also a Zephyr module (`zephyr/module.yml`). It is brought into a Zephyr workspace through the NXP HAL (`hal_nxp`), so no separate west entry is required. Port layers are selected with Kconfig. See `zephyr/Kconfig` and `zephyr/CMakeLists.txt` for the available options.

### Port Layers
Each port layer has its own readme with the supported key locations and accelerated algorithms.

* [ELS_PKC](els_pkc/els_pkc_readme.md)
* [SGI](sgi/sgi_readme.md)
* [PKC](pkc/pkc_readme.md)
* [ELE_S200](ele_s200/ele_s200_readme.md)
* [ELE_S1XX_4XX](ele_s1xx_4xx/ele_s1xx_4xx_readme.md)
* [ELE_HSEB](ele_hseb/ele_hseb_readme.md)
* [CAAM](caam/caam_readme.md)
* [DCP](dcp/dcp_readme.md)
* [CASPER](casper/casper_readme.md)
* [HASHCRYPT](hashcrypt/hashcrypt_readme.md)
* [ELA_CSEC](ela_csec/ela_csec_readme.md)

## License
This repository is under the **BSD-3-Clause** license. See the `LICENSE` file for details.
