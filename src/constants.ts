// SPDX-License-Identifier: MIT
/**
 * InnocencePool BNB — 0xbow Privacy Pools Architecture Constants,
 * Live BSC Mainnet (56) 0xbow Contract Registry & Fixed-Denomination Pool Specs.
 */

export interface PrivacyPoolTierSpec {
  readonly scope: bigint;
  readonly label: string;
  readonly denominationBnb: string;
  readonly denominationWei: bigint;
  readonly maxRelayerFeeBps: number;
}

/**
 * Fixed-denomination BNB Privacy Pools matching 0xbow's scope-indexed pool architecture.
 * Fixed denominations prevent exact-amount deposit-to-withdrawal correlation.
 */
export const PRIVACY_POOL_TIERS: readonly PrivacyPoolTierSpec[] = [
  {
    scope: 5601n,
    label: '0.10 BNB Compliant Privacy Pool',
    denominationBnb: '0.10',
    denominationWei: 100_000_000_000_000_000n,
    maxRelayerFeeBps: 200, // 2.00% hard relayer fee cap
  },
  {
    scope: 5605n,
    label: '0.50 BNB Compliant Privacy Pool',
    denominationBnb: '0.50',
    denominationWei: 500_000_000_000_000_000n,
    maxRelayerFeeBps: 200,
  },
  {
    scope: 5610n,
    label: '1.00 BNB Compliant Privacy Pool',
    denominationBnb: '1.00',
    denominationWei: 1_000_000_000_000_000_000n,
    maxRelayerFeeBps: 200,
  },
] as const;

export function getPoolTierByScope(scope: bigint): PrivacyPoolTierSpec {
  const found = PRIVACY_POOL_TIERS.find((p) => p.scope === scope);
  if (!found) {
    throw new RangeError(`Unsupported InnocencePool scope: ${scope.toString()}`);
  }
  return found;
}

/**
 * Live 0xbow Privacy Pools v2 production deployment addresses on BNB Smart Chain Mainnet (56).
 * Verified read-only via live eth_getCode ($0 gas).
 */
export const OXBOW_BSC_CONTRACTS = {
  entrypoint: '0xca1e072236D231130059eeA6Bfceb7F4e9a1F0C3' as `0x${string}`,
  poolVault: '0x0Eb42804BF897662aF851370eaeAdcDBEC1b97ed' as `0x${string}`,
  chainId: 56,
  rpcUrl: 'https://bsc-rpc.publicnode.com',
  explorerUrl: 'https://bscscan.com',
} as const;

export const BSC_TESTNET_SPEC = {
  chainId: 97,
  chainIdHex: '0x61' as `0x${string}`,
  chainName: 'BNB Smart Chain Testnet',
  rpcUrl: 'https://bsc-testnet-rpc.publicnode.com',
  explorerUrl: 'https://testnet.bscscan.com',
} as const;

export const MIN_RING_SIZE = 2;
export const MAX_RING_SIZE = 16;
export const MAX_RELAYER_FEE_BPS = 200;
