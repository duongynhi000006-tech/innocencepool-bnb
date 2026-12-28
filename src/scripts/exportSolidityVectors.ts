// SPDX-License-Identifier: MIT
/**
 * Exports exact BN254 H_IMAGE generator + real TypeScript-generated 8-member LSAG Proof-of-Innocence
 * + Non-Custodial Ragequit DLEQ vectors into contracts/test/GeneratedVectors.sol for cross-language
 * verification inside Foundry using native EVM 0x06 (ecAdd) and 0x07 (ecMul) precompiles!
 */

import { mkdirSync, writeFileSync } from 'node:fs';
import { dirname, resolve } from 'node:path';
import { keccak_256 } from '@noble/hashes/sha3';
import {
  bigintToHex64,
  computeAspRingRoot,
  computeWithdrawalContextHash,
  createDepositNote,
  deriveVectorScalar,
  POOL_GENERATORS,
  signRagequitDleq,
  signRingProofOfInnocence,
  verifyRagequitDleq,
  verifyRingProofOfInnocence,
} from '../bn254Lsag.js';

function toEip55(hexAddr: string): `0x${string}` {
  const lower = hexAddr.toLowerCase().replace(/^0x/, '');
  const hashBytes = keccak_256(new TextEncoder().encode(lower));
  let hashHex = '';
  for (const b of hashBytes) hashHex += b.toString(16).padStart(2, '0');
  let out = '0x';
  for (let i = 0; i < 40; i += 1) {
    const ch = lower[i] ?? '0';
    const nib = Number.parseInt(hashHex[i] ?? '0', 16);
    out += nib >= 8 ? ch.toUpperCase() : ch;
  }
  return out as `0x${string}`;
}

function computeCreateAddress(deployerHex: string, nonce: number): `0x${string}` {
  const clean = deployerHex.toLowerCase().replace(/^0x/, '');
  const addrBytes = new Uint8Array(20);
  for (let i = 0; i < 20; i += 1) addrBytes[i] = Number.parseInt(clean.slice(i * 2, i * 2 + 2), 16);
  // RLP([20-byte addr, nonce]) for 1 <= nonce <= 127: 0xd6, 0x94, addr(20), nonce(1)
  const rlp = new Uint8Array(23);
  rlp[0] = 0xd6;
  rlp[1] = 0x94;
  rlp.set(addrBytes, 2);
  rlp[22] = nonce;
  const h = keccak_256(rlp);
  let hex = '0x';
  for (let i = 12; i < 32; i += 1) hex += (h[i] ?? 0).toString(16).padStart(2, '0');
  return toEip55(hex);
}

function u256Hex(v: bigint): string {
  return `0x${bigintToHex64(v)}`;
}

function main(): void {
  const foundryTestRunner = '0x7FA9385bE102ac3EAc297483Dd6233D62b3e1496';
  const expectedEntrypoint = computeCreateAddress(foundryTestRunner, 1);
  const expectedPool = computeCreateAddress(foundryTestRunner, 2);
  const chainId = 97n;
  const scope = 5601n; // 0.10 BNB pool

  // 8 clean ASP-approved deposit notes (signer is hidden at index 3 of 0..7 -> 3.0 bits 1-of-8 hiding!)
  const cleanNotes = Array.from({ length: 8 }, (_, i) =>
    createDepositNote(deriveVectorScalar('InnocencePool:ForgeVec:Clean', `member-${i}`)),
  );
  const signerIndex = 3;
  const userNote = cleanNotes[signerIndex];
  if (!userNote) throw new Error('Missing signer note');

  // 9th deposit is an exploit-tainted depositor EXCLUDED from ASP clean ring, who can ONLY ragequit()!
  const excludedNote = createDepositNote(deriveVectorScalar('InnocencePool:ForgeVec:Excluded', 'drainer-0'));

  const ringPubKeys = cleanNotes.map((n) => n.pubKey);
  const aspRoot = computeAspRingRoot(ringPubKeys);

  const processooor = toEip55('0x000000000000000000000000000000000000cafe');
  const recipient = toEip55('0x000000000000000000000000000000000000beef');
  const excludedDepositor = toEip55('0x000000000000000000000000000000000000dead');
  const cleanUserDepositor = toEip55('0x0000000000000000000000000000000000001003');
  const feeBps = 50;

  const ctx = {
    chainId,
    poolAddress: expectedPool,
    scope,
    processooor,
    recipient,
    relayerFeeBps: feeBps,
  };
  const ctxHash = computeWithdrawalContextHash(ctx);

  const lsag = signRingProofOfInnocence({
    note: userNote,
    ringPubKeys,
    signerIndex,
    ctx,
    deterministicSeed: 'forge-lsag-v1',
  });
  if (!verifyRingProofOfInnocence({ ringPubKeys, expectedAspRoot: aspRoot, ctx, proof: lsag.proof })) {
    throw new Error('LSAG self-check failed');
  }

  // Deterministic deposit labels matching Solidity: keccak256(abi.encodePacked("InnocencePool:Label:v1", scope, nonce))
  const computeLabel = (nonce: bigint): `0x${string}` => {
    const tag = new TextEncoder().encode('InnocencePool:Label:v1');
    const sc = new Uint8Array(32);
    const no = new Uint8Array(32);
    const scHex = bigintToHex64(scope);
    const noHex = bigintToHex64(nonce);
    for (let i = 0; i < 32; i += 1) {
      sc[i] = Number.parseInt(scHex.slice(i * 2, i * 2 + 2), 16);
      no[i] = Number.parseInt(noHex.slice(i * 2, i * 2 + 2), 16);
    }
    const merged = new Uint8Array(tag.length + 64);
    merged.set(tag, 0);
    merged.set(sc, tag.length);
    merged.set(no, tag.length + 32);
    const h = keccak_256(merged);
    let out = '0x';
    for (const b of h) out += b.toString(16).padStart(2, '0');
    return out as `0x${string}`;
  };

  // In Foundry setUp(): deposit nonces 1..8 are cleanNotes[0..7] (so userNote is nonce=4), nonce 9 is excludedNote!
  const userLabel = computeLabel(4n);
  const excludedLabel = computeLabel(9n);

  const rqExcluded = signRagequitDleq({
    chainId,
    poolAddress: expectedPool,
    label: excludedLabel,
    depositor: excludedDepositor,
    note: excludedNote,
    deterministicSeed: 'forge-rq-excluded',
  });
  if (!verifyRagequitDleq(chainId, expectedPool, rqExcluded)) {
    throw new Error('Excluded ragequit DLEQ self-check failed');
  }

  const rqUser = signRagequitDleq({
    chainId,
    poolAddress: expectedPool,
    label: userLabel,
    depositor: cleanUserDepositor,
    note: userNote,
    deterministicSeed: 'forge-rq-user',
  });
  if (!verifyRagequitDleq(chainId, expectedPool, rqUser)) {
    throw new Error('User ragequit DLEQ self-check failed');
  }

  const sol = `// SPDX-License-Identifier: MIT
pragma solidity 0.8.24;

/// @notice Real TypeScript-generated 8-member BN254 LSAG Proof-of-Innocence + Ragequit DLEQ vectors.
/// Verified on-chain in Foundry via native EVM 0x06 (ecAdd) and 0x07 (ecMul) precompiles!
library GeneratedVectors {
    uint256 internal constant CHAIN_ID = 97;
    uint256 internal constant SCOPE = 5601;
    uint256 internal constant DENOMINATION_WEI = 0.1 ether;

    address internal constant EXPECTED_ENTRYPOINT = ${expectedEntrypoint};
    address internal constant EXPECTED_POOL = ${expectedPool};
    address internal constant PROCESSOOOR = ${processooor};
    address internal constant RECIPIENT = ${recipient};
    address internal constant CLEAN_USER_DEPOSITOR = ${cleanUserDepositor};
    address internal constant EXCLUDED_DEPOSITOR = ${excludedDepositor};
    uint16 internal constant FEE_BPS = ${feeBps};

    uint256 internal constant H_IMAGE_X = ${u256Hex(POOL_GENERATORS.H_IMAGE.x)};
    uint256 internal constant H_IMAGE_Y = ${u256Hex(POOL_GENERATORS.H_IMAGE.y)};

    bytes32 internal constant ASP_ROOT = ${aspRoot};
    bytes32 internal constant WITHDRAWAL_CTX_HASH = ${ctxHash};
    bytes32 internal constant USER_LABEL = ${userLabel};
    bytes32 internal constant EXCLUDED_LABEL = ${excludedLabel};
    bytes32 internal constant USER_NULLIFIER_HASH = ${userNote.nullifierHash};
    bytes32 internal constant EXCLUDED_NULLIFIER_HASH = ${excludedNote.nullifierHash};

    uint256 internal constant USER_KI_X = ${u256Hex(userNote.keyImage.x)};
    uint256 internal constant USER_KI_Y = ${u256Hex(userNote.keyImage.y)};
    uint256 internal constant LSAG_C0 = ${u256Hex(lsag.proof.c0)};

    uint256 internal constant EXCLUDED_PK_X = ${u256Hex(excludedNote.pubKey.x)};
    uint256 internal constant EXCLUDED_PK_Y = ${u256Hex(excludedNote.pubKey.y)};
    uint256 internal constant EXCLUDED_KI_X = ${u256Hex(excludedNote.keyImage.x)};
    uint256 internal constant EXCLUDED_KI_Y = ${u256Hex(excludedNote.keyImage.y)};
    uint256 internal constant EXCLUDED_RQ_RG_X = ${u256Hex(rqExcluded.rG.x)};
    uint256 internal constant EXCLUDED_RQ_RG_Y = ${u256Hex(rqExcluded.rG.y)};
    uint256 internal constant EXCLUDED_RQ_RH_X = ${u256Hex(rqExcluded.rH.x)};
    uint256 internal constant EXCLUDED_RQ_RH_Y = ${u256Hex(rqExcluded.rH.y)};
    uint256 internal constant EXCLUDED_RQ_S = ${u256Hex(rqExcluded.s)};

    uint256 internal constant USER_RQ_RG_X = ${u256Hex(rqUser.rG.x)};
    uint256 internal constant USER_RQ_RG_Y = ${u256Hex(rqUser.rG.y)};
    uint256 internal constant USER_RQ_RH_X = ${u256Hex(rqUser.rH.x)};
    uint256 internal constant USER_RQ_RH_Y = ${u256Hex(rqUser.rH.y)};
    uint256 internal constant USER_RQ_S = ${u256Hex(rqUser.s)};

    function ringPubKeysX() internal pure returns (uint256[8] memory xs) {
${cleanNotes.map((n, i) => `        xs[${i}] = ${u256Hex(n.pubKey.x)};`).join('\n')}
    }

    function ringPubKeysY() internal pure returns (uint256[8] memory ys) {
${cleanNotes.map((n, i) => `        ys[${i}] = ${u256Hex(n.pubKey.y)};`).join('\n')}
    }

    function lsagResponses() internal pure returns (uint256[] memory s) {
        s = new uint256[](8);
${lsag.proof.responses.map((r, i) => `        s[${i}] = ${u256Hex(r)};`).join('\n')}
    }
}
`;

  const outPath = resolve(process.cwd(), 'contracts/test/GeneratedVectors.sol');
  mkdirSync(dirname(outPath), { recursive: true });
  writeFileSync(outPath, sol, 'utf8');

  process.stdout.write(
    `${JSON.stringify(
      {
        ok: true,
        outPath,
        expectedEntrypoint,
        expectedPool,
        H_IMAGE: [u256Hex(POOL_GENERATORS.H_IMAGE.x), u256Hex(POOL_GENERATORS.H_IMAGE.y)],
        aspRoot,
        userNullifierHash: userNote.nullifierHash,
      },
      null,
      2,
    )}\n`,
  );
}

main();
