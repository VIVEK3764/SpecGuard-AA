# D1 Benchmark Contracts Staging Folder (24/24 Present)

All **24** D1 benchmark contracts listed in [`corpus/phase_d/d1_labels_ALL.json`](../phase_d/d1_labels_ALL.json) are now present in this single directory.

- **16 files** were copied from existing folders in this repository (originals left untouched).
- **8 files** were downloaded directly from their official upstream GitHub repositories. Exact commit SHAs, upstream paths, raw URLs, and byte/line counts are recorded in [`SOURCE_PROVENANCE.json`](SOURCE_PROVENANCE.json).

> **Note:** `d1_labels_ALL.json` does not store original upstream commit SHAs. The 8 downloaded files match the exact versions/descriptions in `d1_labels_ALL.json` (`v0.6` for Kernel v2 session-key validators and Coinbase SmartWallet; `v0.7` for Coinbase/Pimlico/Safe/Alchemy). Standalone files may require their upstream Solidity dependencies (e.g., `solady`, `@erc6900`, `@safe-global`, relative `./` imports) before compiling with Slither/Forge.

## Downloaded From GitHub (8)

| # | Local Filename | Ver | Upstream Repo @ Commit SHA | Upstream Path | Bytes |
|---|---|---|---|---|---:|
| 1 | `ZeroDev_SessionKeyValidator.sol` | v0.6 | `zerodevapp/kernel@e00c66aa82` | `src/validator/SessionKeyValidator.sol` | 14,423 |
| 2 | `ZeroDev_ERC165SessionKeyValidator.sol` | v0.6 | `zerodevapp/kernel@e00c66aa82` | `src/validator/ERC165SessionKeyValidator.sol` | 2,821 |
| 3 | `Coinbase_SmartWallet.sol` | v0.6 | `coinbase/smart-wallet@a4e83fd36c` | `src/CoinbaseSmartWallet.sol` | 15,566 |
| 4 | `Coinbase_VerifyingPaymaster.sol` | v0.7 | `coinbase/verifying-paymaster@f42791eb05` | `src/VerifyingPaymaster.sol` | 18,105 |
| 5 | `Pimlico_SingletonPaymasterV7.sol` | v0.7 | `pimlicolabs/singleton-paymaster@1e2305d110` | `src/SingletonPaymasterV7.sol` | 14,667 |
| 6 | `Alchemy_ModularAccount6900_Base.sol` | v0.7 | `alchemyplatform/modular-account@ab9c0c2475` | `src/account/ModularAccountBase.sol` | 49,197 |
| 7 | `Safe_Safe4337Module.sol` | v0.7 | `safe-global/safe-modules@08dc99e55a` | `modules/4337/contracts/Safe4337Module.sol` | 20,776 |
| 8 | `Candide_SocialRecoveryModule.sol` | n/a | `candidelabs/candide-contracts@0420952321` | `contracts/modules/social_recovery/SocialRecoveryModule.sol` | 20,211 |

## Copied From Local Repository (16)

- From `corpus/curated_real_contracts/` (11):
  `ZeroDev_ECDSAValidator.sol`, `SoulWallet_PasskeyAccount.sol`, `Pimlico_ERC20PaymasterV07.sol`, `ZeroDev_Kernel.sol`, `EthInfinitism_SimpleAccount.sol`, `EthInfinitism_Simple7702Account.sol`, `Alchemy_LightAccount.sol`, `Alchemy_MultiOwnerLightAccount.sol`, `ZeroDev_Kernel7702.sol`, `Alchemy_LightAccountFactory.sol`, `ZeroDev_KernelFactory.sol`
- From `contracts/src/worked_examples/` (4):
  `SessionAccount.sol`, `ExpirySessionAccount.sol`, `DelegatedAccount.sol`, `CouponPaymaster.sol`
- From `benchmark/stage1_fact_extraction/contracts/` (1):
  `VerifyingPaymaster.sol`
