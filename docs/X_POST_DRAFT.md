SHORT POST (262 / 280 chars):
Built InnocencePool BNB for @HackQuest_ @BNBCHAIN Privacy Hackathon (@0xbowio Track): native EVM 1-of-8 BN254 LSAG Proof-of-Innocence (421k gas) + unstoppable non-custodial ragequit() sharing keyImage nullifier. 29/29 tests PASS, live BSC 0xbow parity! #BNBChain

THREAD 1/4:
Introducing InnocencePool BNB v1.0.0 for the HackQuest BNB Privacy Hackathon (0xbow Privacy Pools Track): compliant, non-custodial privacy pools on BNB Chain with zero mocked proofs and 29/29 verified TypeScript + Foundry Solc 0.8.24 tests. #BNBChain #PrivacyPools

THREAD 2/4:
How it works: Depositors enter fixed 0.10 / 0.50 / 1.00 BNB pools via InnocenceEntrypoint. ASP_POSTMAN enforces latestRoot() aspRoot + ipfsCID of clean deposits. Honest users withdraw via native 0x06/0x07 BN254 1-of-8 LSAG (421,629 gas max).

THREAD 3/4:
Non-custodial by math: Even if excluded by the ASP or if Entrypoint is paused, any original depositor recovers 100% of BNB via ragequit() DLEQ (188,741 gas max). Both relay() and ragequit() burn the exact same keyImage I = sk * H_IMAGE, blocking cross-path double-spends.

THREAD 4/4:
Verified live on BNB Chain ($0 gas read-only RPC): confirmed live 141 B 0xbow Entrypoint & PoolVault UUPS proxies at BSC Mainnet block #141,978,291, exact BN254 0x06/0x07 match at BSC Testnet #151,104,400, plus strict-CSP 4-tab demo app with pure-JS Keccak-256 parity.
