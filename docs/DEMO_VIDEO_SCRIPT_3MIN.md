# InnocencePool BNB v1.0.0 — 2:30 Demo Video Script

Track: HackQuest BNB Privacy Hackathon — 0xbow Privacy Pools Track ($2,500 USD)  
Target Runtime: 2 minutes 30 seconds (150 seconds)  
Tone: Technical, concise, zero hype, verified metrics only.

---

## Scene 1 — Hook and Problem Statement (0:00 to 0:25)

Visual:
- Open the InnocencePool BNB Strict-CSP web app on desktop (1440x900).
- Highlight the top KPI banner: 29 / 29 PASS, 421,629 gas max for 1-of-8 BN254 LSAG, 188,741 gas max for unstoppable ragequit, and Live 0xbow BSC Mainnet parity.

Voiceover:
"Privacy on BNB Chain faces a hard trilemma: unscreened mixers mix honest users with exploit funds, naive commit-reveal links deposits the moment you withdraw, and custodial allowlists let operators freeze balances. InnocencePool BNB solves all three by combining the 0xbow Privacy Pools architecture with native EVM 1-of-8 BN254 Linkable Ring Signatures and a non-custodial ragequit escape hatch."

---

## Scene 2 — Tab 1: Withdrawal Context and Key Studio (0:25 to 0:55)

Visual:
- Stay on Tab 1 (1. Withdrawal Context and Key Studio).
- Show the 256-bit CSPRNG secret generator powered by Web Crypto getRandomValues, and click Compute Withdrawal Context Hash with the default Scope 5601 vector (processooor 0x...cafE, recipient 0x...bEEF, fee 50 bps) to show the live pure-JS Keccak-256 withdrawalContextHash matching GeneratedVectors.sol bit-for-bit.
- Point to the 3 fixed BNB tiers: Scope 5601 (0.10 BNB), Scope 5605 (0.50 BNB), Scope 5610 (1.00 BNB) with relayer fee capped at 200 basis points.

Voiceover:
"Every depositor generates a fresh 256-bit CSPRNG spending key locally and deposits into fixed 0.10, 0.50, or 1.00 BNB pools through InnocenceEntrypoint. When preparing a private withdrawal to a fresh zero-BNB stealth wallet, our strict-CSP browser engine computes the exact Solidity withdrawalContextHash binding chainId, pool address, scope, authorized processooor, recipient, and fee cap, which is hashed alongside the approved ASP root into every ring signature challenge."

---

## Scene 3 — Tab 2: Interactive ASP Screener and Clean Ring Proof (0:55 to 1:30)

Visual:
- Switch to Tab 2 (2. Interactive ASP Screener).
- Show the 9 screened deposits: 8 clean deposits approved inside aspRoot with 3.0 bits of 1-of-8 hiding entropy, and 1 flagged exploit drainer excluded.
- Toggle a deposit compliance status and show the pure-SVG compliance breakdown chart updating cleanly with zero layout shift.

Voiceover:
"Off-chain compliance runs through the 0xbow ASP_POSTMAN role, which publishes an on-chain aspRoot and IPFS metadata CID. Here, 8 clean deposits form the approved anonymity ring, while 1 exploit deposit is excluded from aspRoot. Because our verifier checks a native BN254 1-of-8 LSAG proof using EVM precompiles 0x06 and 0x07, an honest depositor proves innocence without ever exposing which of the 8 deposits belongs to them."

---

## Scene 4 — Tab 3: Security and Ragequit Invariants (1:30 to 2:05)

Visual:
- Switch to Tab 3 (3. Security and Ragequit Invariants).
- Click through 3 attack cards: Relayer Recipient Frontrunning Swap, Cross-Path Double-Spend (relay then ragequit), and ASP Censorship / Paused Entrypoint Escape Test.
- Highlight the shared deterministic key image formula I equals sk times H_IMAGE and the Explicit Trust Boundaries card.

Voiceover:
"What happens if a depositor is excluded or censored by the ASP, even if the Entrypoint is paused? They call ragequit directly on the pool with a BN254 DLEQ proof and recover 100 percent of their BNB back to their original deposit address. Crucially, both private relay and public ragequit burn the exact same key image I equals sk times H_IMAGE, closing cross-path double-spends while keeping the ASP strictly non-custodial. Frontrunning recipient swaps, relayer fee hikes, cross-chain replay, and live vm.etch reentrancy all revert deterministically."

---

## Scene 5 — Tab 4: Live 0xbow BSC Parity, Foundry Suite and Close (2:05 to 2:30)

Visual:
- Switch to Tab 4 (Live 0xbow and Foundry Ledger).
- Highlight BSC Mainnet block 141,978,291 showing live 141-byte UUPS proxy bytecode at both 0xbow Entrypoint and PoolVault, BSC Testnet block 151,104,400 verifying exact BN254 0x06 and 0x07 precompile parity, and the Foundry offline suite summary: 19 Solidity tests plus 10 TypeScript tests equals 29 of 29 PASS, 4,701 bytes Entrypoint runtime and 7,758 bytes PrivacyPool runtime, Architecture Score 100 of 100 versus 29 of 100 for an unscreened mixer.

Voiceover:
"Every number is verifiable from scratch. We confirmed live 0xbow UUPS proxies on BSC Mainnet at block 141,978,291, verified native BN254 precompile parity on BSC Testnet at block 151,104,400, and passed 29 of 29 automated TypeScript and offline Foundry tests in 58.1 milliseconds, with Entrypoint runtime at 19.1 percent and PrivacyPool runtime at 31.6 percent of EIP-170. InnocencePool BNB brings compliant, non-custodial privacy to BNB Chain. Thank you for watching."
