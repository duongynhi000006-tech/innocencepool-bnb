# InnocencePool BNB v1.0.0

**Non-Custodial 1-of-8 BN254 LSAG Proof-of-Innocence Privacy Pools for BNB Chain — Aligned with 0xbow Privacy Pools Architecture**

> Submitted for **HackQuest BNB Privacy Hackathon — 0xbow Privacy Pools Track ($2,500 USD)**.  
> **Live Interactive Studio (GitHub Pages)**: [https://duongynhi000006-tech.github.io/innocencepool-bnb/](https://duongynhi000006-tech.github.io/innocencepool-bnb/) · **Demo Video**: [https://youtu.be/h_8E7po8Nr4](https://youtu.be/h_8E7po8Nr4) · **X Launch Post**: [https://x.com/chutuoc18/status/2137529110088045018](https://x.com/chutuoc18/status/2137529110088045018)  
> Verified timestamp: `2026-12-28 18:45 UTC+7` · **29 / 29 Automated Tests PASS** (`10` TypeScript + `19` Offline Foundry `Solc 0.8.24` in `58.1 ms`) · **0 Mocked Proofs · 0 Fabricated Tx Hashes · $0 Gas / 0 GPU**.

---

## 1. The Problem: Privacy Without Regulatory Risk — and Compliance Without Custodial Seizure

Traditional on-chain mixers suffer from two fatal flaws:

1. **Unscreened Anonymity Sets**: When exploit proceeds mix with legitimate users, innocent participants cannot prove dissociation from illicit funds without breaking their own privacy.
2. **Post-Withdrawal Linkage in Naive Commit-Reveal**: Plain hash-preimage withdrawals reveal which deposit funded the withdrawal the moment the secret is exposed.
3. **Custodial Censorship Traps**: Naive compliance allowlists that freeze excluded accounts turn privacy protocols into custodial banks.

**InnocencePool BNB** implements the core **0xbow `privacy-pools-core`** design (`Entrypoint` + `ASP_POSTMAN` `updateRoot(root, ipfsCID)` + `Withdrawal{processooor, scope, data}` + unstoppable non-custodial `ragequit()`) paired with **native EVM BN254 (`0x06 ecAdd` / `0x07 ecMul`) 1-of-8 Linkable Ring Signatures (LSAG)** and **Shared Key-Image DLEQ Ragequit**.

---

## 2. Architecture & Cryptographic Flow

```mermaid
flowchart LR
    D["Depositor (256-bit CSPRNG sk, pk = sk*G)"] -->|"deposit(pk) + fixed BNB"| EP["InnocenceEntrypoint (4,701 B Runtime / 19.1% EIP-170)"]
    EP -->|"register deposit"| POOL["InnocencePrivacyPool (7,758 B Runtime / 31.6% EIP-170)"]
    ASP["ASP_POSTMAN (Off-Chain Sanctions Screener)"] -->|"updateRoot(aspRoot, ipfsCID)"| EP
    POOL -->|"Approved Clean Ring K=8"| LSAG["1-of-8 BN254 LSAG Proof-of-Innocence (0x06 / 0x07)"]
    LSAG -->|"relay(Withdrawal, Proof) <= 421,629 gas"| REC["Fresh 0-BNB Stealth Recipient + Capped Relayer Fee (<= 200 bps)"]
    POOL -.->|"Excluded / Censored? Unstoppable Escape Hatch"| RQ["ragequit(keyImage, DLEQ) <= 188,741 gas"]
    RQ -.->|"100% BNB Refund to Original Depositor (Shared Nullifier I = sk*H_IMAGE)"| D
```

### Core Cryptographic Guarantees

| Property | Mechanism in InnocencePool BNB | Verified Enforcement |
| :--- | :--- | :--- |
| **True 1-of-K Post-Withdrawal Unlinkability** | BN254 LSAG proves knowledge of `sk_pi` for one hidden deposit `pk_pi` inside the `K=8` approved clean ring without revealing `pi` | `InnocencePoolVerifier.sol` native `0x06`/`0x07` + `test02` |
| **On-Chain ASP Proof-of-Innocence & Retroactive Exclusion** | `ASP_POSTMAN` publishes `aspRoot` computed as the iterated hash chain `acc = keccak256(acc, pk_i.x, pk_i.y)` initialized from `keccak256("InnocencePool:AspRing:v1")` + `ipfsCID`; `isApprovedAspRoot()` enforces `aspRoot != 0 && aspRoot == latestRoot()` so superseded roots immediately become invalid | `InnocenceEntrypoint.sol` + `test07`, `test19` |
| **Unstoppable Non-Custodial `ragequit()`** | Any original depositor — even if excluded by ASP or while `Entrypoint` is paused — proves `I = sk * H_IMAGE` via BN254 DLEQ and recovers 100% of BNB directly from the pool | `InnocencePrivacyPool.sol` + `test06` |
| **Cross-Path Nullifier Conservation** | Both private `relay()` LSAG and public `ragequit()` DLEQ consume the exact same deterministic key image `I = sk * H_IMAGE`, making `relay -> ragequit` and `ragequit -> relay` double-spends cryptographically impossible | `test03`, `test04`, `test05` |
| **0xbow `processooor` & Fee Lock** | `withdrawalContextHash` binds `chainId`, `pool`, `scope`, `processooor`, `recipient`, and `feeBps (<= 200)`, and every LSAG ring challenge `c_i` hashes both `aspRoot` and `withdrawalContextHash` | `test08`, `test09`, `test10`, `test11` |
| **Strict Solvency & Reentrancy Guard** | Exact invariant `pool.balance == outstandingDeposits * denomination` + custom non-reentrant lock verified via live `vm.etch` malicious receiver | `test17`, `test18` |

### 0xbow Privacy Pools v2 SDK Alignment & Groth16/LeanIMT Upgrade Path

InnocencePool BNB mirrors the **0xbow Privacy Pools v2 SDK** architecture directly across contract interfaces and off-chain note workflows while providing zero-trusted-setup BN254 auditability on Day 1:

| 0xbow Privacy Pools v2 SDK Primitive | InnocencePool BNB v1.0.0 Implementation | Production v2 Scaling Path |
| :--- | :--- | :--- |
| **`Entrypoint` & `Withdrawal{processooor, scope, data}`** | Exact matching struct & `relay()` flow in `I0xbowPrivacyPools.sol` / `InnocenceEntrypoint.sol` binding `chainId`, `scope`, `processooor`, `recipient`, and `feeBps <= 200` | Directly composable with live BSC 0xbow `Entrypoint` (`0xca1e0722...`) & `PoolVault` (`0x0Eb42804...`) |
| **ASP (`updateRoot(aspRoot, ipfsCID)`)** | `ASP_POSTMAN` publishes latest approved `aspRoot` + `ipfsCID`; `isApprovedAspRoot()` strictly rejects superseded/stale roots (`test07`, `test19`) | Drop-in swap from iterated `keccak256` ring root to **0xbow v2 LeanIMT (Poseidon)** ASP Merkle root |
| **Commitment & Nullifier Notes** | 256-bit CSPRNG spending key `sk`, BN254 public deposit key `pk = sk * G`, and shared deterministic key image nullifier `I = sk * H_IMAGE` (`src/bn254Lsag.ts`) | Drop-in **Poseidon** commitment/nullifier derivation inside **0xbow v2 SDK Notes** format |
| **Proof Verification (`relay`)** | Native EVM BN254 `0x06 ecAdd` / `0x07 ecMul` 1-of-8 LSAG inside isolated `InnocencePoolVerifier.sol` (zero trusted setup, zero external prover, `<= 421,629 gas`) | Modular verifier interface swaps `InnocencePoolVerifier.sol` to **Groth16 + LeanIMT** for `K >= 1,024` constant-gas sets |
| **Unstoppable Non-Custodial `ragequit()`** | Original depositor proves `I = sk * H_IMAGE` via BN254 DLEQ directly on `InnocencePrivacyPool.sol` (`<= 188,741 gas`), bypassing ASP or paused `Entrypoint` | Identical non-custodial escape guarantee with shared cross-path nullifier conservation (`test03..test06`) |

---

## 3. Verified Live BNB Chain Parity & Benchmarks

Every figure below is computed directly from reproducible test runs and read-only RPC proofs (`reports/live_verification_report.json === docs/data/verified_report.json`, `reportSha256 = 4740da5c6799898b87911888459a4661b66ca4ab0cfb2f86094c32fb8fa9a6d2`).

### Live BNB Chain Network Checks (`$0` Gas, Read-Only RPC)

- **BSC Mainnet (`chainId = 56`, Block `#141,978,291`, avg `537.06 ms`)**:
  - 0xbow `Entrypoint`: `0xca1e072236D231130059eeA6Bfceb7F4e9a1F0C3` — **`141 B` live deployed UUPS proxy bytecode** (`sha256: 5b41dcf3...77aed`).
  - 0xbow `PoolVault`: `0x0Eb42804BF897662aF851370eaeAdcDBEC1b97ed` — **`141 B` live deployed UUPS proxy bytecode** (`sha256: 5b41dcf3...77aed`).
- **BSC Testnet (`chainId = 97`, Block `#151,104,400`, `0.1 gwei`, avg `209.42 ms`)**:
  - Native BN254 `0x06 ecAdd` & `0x07 ecMul` precompile `eth_call` parity against TypeScript `@noble/curves/bn254` — **`EXACT MATCH`**.

### Solidity `0.8.24` Contract Sizes & Gas Benchmarks (Foundry `1.9.0`, Offline)

| Metric / Operation | Measured Result | Reference Budget |
| :--- | :--- | :--- |
| **`InnocenceEntrypoint` Runtime Size** | **`4,701 B`** (`4,899 B` initcode) | `19.1%` of EIP-170 (`24,576 B`) |
| **`InnocencePrivacyPool` Runtime Size** | **`7,758 B`** (`8,093 B` initcode) | `31.6%` of EIP-170 (`24,576 B`) |
| **`deposit(pk)`** | **`169,643 gas`** median (`186,743` max) | Fixed `0.10 / 0.50 / 1.00 BNB` pools |
| **`updateRoot(aspRoot, ipfsCID)`** | **`162,117 gas`** median & max | `ASP_POSTMAN` latest-root update |
| **`relay()` (1-of-8 BN254 LSAG)** | **`212,773 gas`** median (`421,629` max) | Native `0x06`/`0x07` on-chain verification |
| **`ragequit()` (Non-Custodial DLEQ)** | **`125,962 gas`** median (`188,741` max) | Unstoppable 100% depositor refund |
| **Combined Automated Test Suite** | **`29 / 29 PASS`** (`10` TS + `19` Foundry) | `0` failed, `0` skipped (`58.1 ms` Forge) |
| **Architecture Compliance Audit** | **`100 / 100 PASS`** vs **`29 / 100 FAIL`** | Hardened InnocencePool vs unscreened mixer control |

---

## 4. Repository Layout

```text
bnb_privacy_0xbow_innocencepool/
├── contracts/
│   ├── src/
│   │   ├── I0xbowPrivacyPools.sol      # 0xbow-aligned Entrypoint, Pool & Withdrawal structs
│   │   ├── InnocencePoolVerifier.sol   # Native BN254 0x06/0x07 LSAG & DLEQ verifier
│   │   ├── InnocenceEntrypoint.sol     # ASP_POSTMAN root registry, relayer router, 2-step ownership
│   │   └── InnocencePrivacyPool.sol    # Fixed BNB pools, shared keyImage nullifier, unstoppable ragequit()
│   └── test/
│       ├── GeneratedVectors.sol        # Deterministic TS -> Solidity 1-of-8 LSAG & DLEQ vectors
│       └── InnocencePool.t.sol         # 19 adversarial, retroactive-ASP & solvency Foundry tests (Solc 0.8.24)
├── src/
│   ├── constants.ts                    # Canonical BNB scopes (5601/5605/5610) & 0xbow BSC addresses
│   ├── bn254Lsag.ts                    # Pure BN254 LSAG signer/verifier, H_IMAGE, DLEQ, CSPRNG
│   ├── aspComplianceEngine.ts          # ASP sanctions screening & 7-check architecture auditor
│   ├── cli.ts                          # Fail-closed CLI (pools, generate-note, demo-proof, audit)
│   ├── scripts/
│   │   ├── exportSolidityVectors.ts    # Cross-language vector generator (RLP deterministic addresses)
│   │   └── verifyLive0xbowBsc.ts       # Read-only BSC 56/97 live RPC + report generator
│   └── test/
│       └── innocencepool.test.ts       # 10 TypeScript cryptographic, CLI & adversarial unit tests
├── docs/                               # Strict-CSP zero-dependency GitHub Pages web app
│   ├── index.html                      # 4-tab interactive workbench (Deposit, ASP, Attack/Ragequit, Ledger)
│   ├── styles.css                      # Responsive desktop/mobile stylesheet
│   ├── app.js                          # Pure-JS Keccak-256 parity + 256-bit CSPRNG + live SVG ASP chart
│   ├── data/verified_report.json       # Bit-exact mirror of reports/live_verification_report.json
│   ├── DEMO_VIDEO_SCRIPT_3MIN.md       # 2:30 walkthrough narration & visual script
│   └── X_POST_DRAFT.md                 # Plain-text social launch post & thread
├── reports/
│   ├── foundry_verification.json       # Exact Foundry 19/19 gas & runtime bytecode output
│   └── live_verification_report.json   # Verified BSC 56/97 + LSAG + architecture audit artifact
├── PRIVACY_AND_VERIFICATION_REPORT.md  # Full technical verification & security audit report
├── SHA256SUMS.txt                      # Deterministic SHA-256 manifest of all tracked source artifacts
├── foundry.toml
├── package.json
└── tsconfig.json
```

---

## 5. Quickstart & Reproducibility

### TypeScript SDK, CLI & Unit Tests (`10 / 10 PASS`)

```bash
npm install
npm run typecheck
npm test
npm run cli -- pools
npm run cli -- demo-proof
npm run cli -- audit-architecture
```

### Offline Solidity Verification (`19 / 19 PASS`)

```bash
forge test --offline -vv
```

### Live Read-Only BSC Mainnet (`56`) & Testnet (`97`) Verification (`$0` Gas)

```bash
npm run verify:live
```

### Live Strict-CSP Interactive Web App (GitHub Pages & Local)

Open the live deployment at [https://duongynhi000006-tech.github.io/innocencepool-bnb/](https://duongynhi000006-tech.github.io/innocencepool-bnb/) or serve locally:

```bash
npx serve docs
```

Inspect all 4 interactive tabs directly in any modern browser:
1. **Withdrawal Context & Key Studio**: Generates 256-bit CSPRNG deposit secrets and computes the exact Solidity `withdrawalContextHash` in browser pure-JS Keccak-256 (matching `GeneratedVectors.WITHDRAWAL_CTX_HASH` bit-for-bit).
2. **Interactive ASP Screener**: Interactive sanctions screener showing the 8-member approved clean ring (`3.0` bits entropy) vs excluded exploit deposit, with a pure-SVG compliance breakdown chart.
3. **Security & Ragequit Invariants**: Inspects all 7 adversarial & escape-hatch scenarios (excluded relay rejection, forward/reverse cross-path double-spend, recipient frontrun, fee hike, paused-entrypoint `ragequit()` escape, live `vm.etch` reentrancy) plus explicit trust boundaries.
4. **Live 0xbow & Foundry Ledger**: Displays verified BSC Mainnet (`56`) 0xbow proxy checks, BSC Testnet (`97`) BN254 precompile parity, EIP-170 contract sizes, and real Foundry gas metrics.

---

## 6. Honest Trust Boundaries & Disclosure

- **Ring Size vs Production Groth16 Scaling**: Native EVM `0x06`/`0x07` LSAG provides exact cryptographic 1-of-K hiding without trusted setup or external prover infrastructure (`K = 8` -> `3.0` bits anonymity at `421,629 gas` max). Larger production anonymity sets (`K = 1,024+`) in 0xbow v2 use Groth16 Merkle proofs with constant verification cost.
- **Non-Custodial ASP Role**: `ASP_POSTMAN` is trusted for accurate off-chain compliance screening (deciding which deposits enter `aspRoot`), but is strictly **non-custodial**: it can never steal funds, freeze user balances, or block `ragequit()`.
- **Relayer Network Visibility**: The authorized `processooor` relayer observes the target recipient address and broadcast timestamp, but cannot alter `recipient`, raise `feeBps`, learn spending key `sk`, or determine which of the `K` approved clean deposits funded the withdrawal.
- **Verification Scope**: Smart contracts are audited and verified via offline Foundry tests (`19/19`) and live read-only BSC Mainnet (`56`) / Testnet (`97`) RPC checks (`$0` gas). No unaudited mainnet user funds are held.

---

## License

MIT License — see [LICENSE](LICENSE).
