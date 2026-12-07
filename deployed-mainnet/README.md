# Deployed mainnet facet sources

The LEMNI Diamond on Polygon (`0x02011c7B7D9C6dfc563c92197557e8BE490a85b4`) is an EIP-2535 diamond with 27 facets.

- **Eighteen facets, one library and one standalone verifier have a folder here** (tables below). Each folder holds the exact compiler input (`standard-input.json`), the compiler version (`solc-version.txt` in the newer folders) and the same sources as files; compiling it reproduces the deployed runtime bytecode.
- **The other nine facets are built from the source at the root of this repository**: DiamondLoupeFacet, OwnershipFacet, FeeExemptionFacet, WalletWhitelistFacet, GovernanceFacet, AttestorLivenessFacet, FalconGovernedCutFacet, LAIPV3Facet and TimelockBreakGlassFacet. Compiling the root source produces exactly their deployed executable code.

Compiler for all: solc 0.8.25, optimizer enabled, runs = 1, viaIR, EVM version cancun. OpenZeppelin Contracts 4.9.6 and Chainlink Contracts 1.2.0 are imported by some facets and are included in each `standard-input.json`.

## 2026-12-05 and 2026-12-06: LAIP_AGM

LAIP_AGM is the holder-only signing path: a wallet proves knowledge of its LAIP key on-chain through `LaipHiddenKeyVerifier`, with no attestor server taking part in a transfer. Two governance cuts (`diamondCutWithFalcon`, Gnosis Safe + Falcon-512 signature) put it live:

- **2026-12-05 13:06 UTC**, cut [`0x860a6827…24254`](https://polygonscan.com/tx/0x860a6827c6e6879aa6a858fdb3425debfd7ddb22b8f457ac4cc1abb9ef324254): three facets added (LaipAgmFacet, LaipAgmCapabilitiesFacet, RingAgmFacet; 33 functions) and five replaced (44 functions). The Diamond went from 24 to 27 facets.
- **2026-12-06 23:47 UTC**, cut [`0xf200d00a…e1fae`](https://polygonscan.com/tx/0xf200d00a724c579f804465dd71312b30984ff05c538b20e1d1b502ecd5ce1fae): LaipAgmFacet replaced (12 functions, replace-only). The only source change is in `registerLaipAgmKey`: the check that refused a ring (multi-signature) account was removed, so a ring account can record a LAIP_AGM key like any other wallet and sign as a member on the LAIP_AGM ring route. Single-holder spending from a ring account is still refused in `LibLemnicoin`. The facet it replaced, `0x3DeE5e1995192dC7Be8A642f831120925B469C22`, was live for 35 hours, differs by that one line, and serves no function on the Diamond now; it has no folder here.

Every folder below was checked against the chain before publication: compiling its `standard-input.json` gives the deployed runtime bytecode exactly. Source commit (private development repo): `2619d69`.

| Contract | Deployed address | Replaced |
|---|---|---|
| LaipHiddenKeyVerifier (standalone, not a facet) | `0x74b148cDdbbf53AAE8bb5fbFbaa656a941D7b35B` | new |
| LaipAgmFacet | `0x29add3C657751f6d48CDcdc38f0a0601f1bb1C3B` | `0x3DeE5e1995192dC7Be8A642f831120925B469C22` |
| LaipAgmCapabilitiesFacet | `0x52D1B13cE3A84B1c010D585461ad26A4bd11e541` | new |
| RingAgmFacet | `0x031Da68DeEC8d98FA58E83B3bB1C8676AFd7Fcdc` | new |
| LAIPV3TransferFacet | `0x507d27dA989D4dA3c20d82492983180538C95562` | `0xf294C454A38BAF3E5F415e1E4bD3dF40Fa7A3a32` |
| LAIPV3CapabilitiesFacet | `0x17a3704ec19cf3a191Bbe2134567cc3346AdFC14` | `0x8003ecb5E52f3344b0BA094CB5b7C2d45fD40917` |
| RingTransferFacet | `0xd13992b0Eb3F769ddA7209bE2ABB86FAEecB72f9` | `0x2Ca4f424dD16EA5F9e479739782680a95a0dc033` |
| RingV3TransferFacet | `0xbF081bF1010B451458C1A7C68A58f4e60B110ABf` | `0x9d0eaC52678E12D1F67De5797Fb9Da5fD241eade` |
| RingFacet | `0x23529f8fB2BE03FDbA0FA134D19190210a2988c4` | the earlier RingFacet, which was built from the root source |

All nine are verified on Sourcify as exact matches, creation and runtime bytecode, metadata hash included (for example [LaipAgmFacet](https://repo.sourcify.dev/137/0x29add3C657751f6d48CDcdc38f0a0601f1bb1C3B)).

## 2026-11-11: circuit breaker v2 and a verifiable KeyManagementFacet

Live since 2026-11-11 17:24 UTC: governance cut [`0x23e1c136…ed42c`](https://polygonscan.com/tx/0x23e1c136ceeff2f3f35d1ce82de1a5c4a8474285828c96ed3fb1973bed3ed42c) (`diamondCutWithFalcon`, Gnosis Safe 2-of-3 + Falcon-512 signature, governance nonce 16). The cut was replace-only: 86 functions moved from the nine old facets to the nine new ones; nothing was added or removed, and the Diamond still had 24 facets.

- **Circuit breaker v2** (`LibERC20._beforeTokenTransfer`): each token counts once per 24-hour window. LEMNI a wallet received in the current window and sends on is not counted again, so moving the same tokens back and forth between wallets can no longer add more to the window than the tokens actually moved. The threshold is unchanged at 1,100,000 LEMNI per 24 h. Two mappings are appended at the end of `AppStorage` (`cbReceivedWindow`, `cbReceived`); no existing storage moved. The breaker is compiled into every facet that moves tokens, so eight facets were rebuilt.
- **KeyManagementFacet**: the same executable code as the facet it replaced, rebuilt against a newly deployed `LAIPBigInt3072` library whose address is given to the compiler (`settings.libraries` in its `standard-input.json`), so facet and library both verify as exact matches.

These folders reproduce the deployed bytecode byte for byte, metadata hash included. Source commit (private development repo): `779dfbd6`.

| Contract | Deployed address | Replaced |
|---|---|---|
| LAIPBigInt3072 (library) | `0x19672Af05925CDA00D61b062CD676D404d1dE108` | `0x3f7ce58bb476e8117bec8a5e7b6a217bf396ec97` |
| TokenFacet | `0x188a8999f082EF17e2B6539286AbD0D641dA985a` | `0xa17dFA47ceC417e9De49c8bBeE224A6A52A0FCA1` |
| SessionFacet | `0xd22c4Af3835137844a57b6769Bfd4224847084a5` | `0x5dFDd124b4f8a20aa86d48aB3E21737c82bB5749` |
| RecoveryFacet | `0x327E0A7DB099214581f483BE9bb190e68867a01c` | `0xd9649d57Cc7525d3916A83BD530852964f6A4260` |
| QuantumTransferFacet | `0x296438141AA79506f85F23Aab0074E31e7558Fb8` | `0x09BEb94Ab7D07e98440476b2A098077bC54A7421` |
| RingTransferFacet | `0x2Ca4f424dD16EA5F9e479739782680a95a0dc033` (retired 2026-12-05) | `0x55D2b353C1D241b6D4E50010104269e26Fb573Bf` |
| LAIPV3TransferFacet | `0xf294C454A38BAF3E5F415e1E4bD3dF40Fa7A3a32` (retired 2026-12-05) | `0x141Ad84D55a1293A299c15F99E24949f2D6A489C` |
| LAIPV3CapabilitiesFacet | `0x8003ecb5E52f3344b0BA094CB5b7C2d45fD40917` (retired 2026-12-05) | `0x863bCE8E76F8b8cf22DaCb520dbE0783427d7517` |
| RingV3TransferFacet | `0x9d0eaC52678E12D1F67De5797Fb9Da5fD241eade` (retired 2026-12-05) | `0x9929c2a360fE4Ac6DD4F58a3816DfaE95d44c828` |
| KeyManagementFacet | `0xfb9dC446439989FD6F8feCBBcf66476c82DFf15D` | `0xeD79D936AC4A8212500214361bF104e51ff9eF56` |

## Earlier revisions still live

These facets do not move tokens in a way the breaker applies to (owner-only timelock transfers, vesting releases, burns), so they were not rebuilt.

| Facet | Deployed address | Source date | Source commit (private development repo) |
|---|---|---|---|
| QuantumBurnFacet | `0xd273ae6D6d00F37acC99c48F1fB50082B70B513C` | 2026-09-26 | `6e9db5fdda` |
| TimeLockFacet | `0x92Fe5D93a416D109Cc8e7448545e23A472583640` | 2026-04-08 | `df58846765` |
| VestingFacet | `0x3Fd53Fc1b7d000b1B6DDaA765Ae5fA64c849D474` | 2026-09-26 | `6e9db5fdda` |
| VestingFacet | `0xaf0482CAdc57c2e0135Cb3647e19774e5F395C6B` | 2026-04-24 | `056560e4d4` |
| VestingFacet | `0x89a1F4d8C1a3aAC028412D0078990D094c07d49c` | 2026-04-08 | `df58846765` |

## GovernanceFacet supply cap (2026-11-06)

GovernanceFacet `0x535551A0b2eC14374242eED7196f2140cbBDB2AB` (cut in on 2026-11-06, governance nonce 14) is built from the root source. It caps `mint()` at 10,500,000 LEMNI, which is exactly the supply minted at genesis, so no LEMNI can ever be minted again. `maxSupply()` returns that cap on-chain. It replaced GovernanceFacet `0x0f66cf647B8446da308A3Ae3aC699Ca51Bc8D839` (1,000,000,000 cap, no getter), which no longer serves any function on the diamond. Both are verified on Polygonscan.

## Retired

`retired/` keeps the exact sources of the seven facets the 2026-11-11 cut replaced (2026-09-28 build, commit `6cd080e3f9`). It also keeps the four facets the 2026-12-05 LAIP_AGM cut replaced (the 2026-11-11 builds of LAIPV3TransferFacet, LAIPV3CapabilitiesFacet, RingTransferFacet and RingV3TransferFacet). None of them serves any function on the Diamond.

Note: some inputs use Hardhat-style source paths (`contracts/...`) because that is how they were compiled; the paths are part of the metadata hash, so they are kept as they are.
