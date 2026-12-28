#!/usr/bin/env node
// SPDX-License-Identifier: MIT
/**
 * InnocencePool BNB CLI — Fail-Closed Command Interface for 0xbow Privacy Pools Architecture.
 * Commands: --version, --help, pools, generate-note, demo-proof, audit-architecture
 */

import {
  auditPrivacyPoolArchitecture,
  buildAspAssociationSet,
  HARDENED_INNOCENCE_POOL_CONFIG,
  UNSCREENED_TORNADO_CONTROL_CONFIG,
} from './aspComplianceEngine.js';
import {
  bigintToHex64,
  createDepositNote,
  deriveVectorScalar,
  generateRandomScalar,
  signRagequitDleq,
  signRingProofOfInnocence,
  verifyRagequitDleq,
  verifyRingProofOfInnocence,
} from './bn254Lsag.js';
import {
  BSC_TESTNET_SPEC,
  OXBOW_BSC_CONTRACTS,
  PRIVACY_POOL_TIERS,
} from './constants.js';

const VERSION = '1.0.0';

function getArg(args: readonly string[], flag: string): string | undefined {
  const idx = args.indexOf(flag);
  if (idx === -1 || idx + 1 >= args.length) return undefined;
  return args[idx + 1];
}

function printHelp(): void {
  process.stdout.write(
    [
      `InnocencePool BNB CLI v${VERSION} — 0xbow Privacy Pools Architecture (BNB Chain)`,
      '',
      'Usage:',
      '  innocencepool --version',
      '  innocencepool --help',
      '  innocencepool pools',
      '  innocencepool generate-note [--sk <0x64hex>]',
      '  innocencepool demo-proof [--ring-size <2..16>]',
      '  innocencepool audit-architecture [--control-unscreened]',
      '',
    ].join('\n'),
  );
}

function main(): void {
  const args = process.argv.slice(2);
  const cmd = args[0];

  if (!cmd || cmd === '--help' || cmd === '-h') {
    printHelp();
    return;
  }
  if (cmd === '--version' || cmd === '-v') {
    process.stdout.write(`innocencepool-bnb-0xbow v${VERSION}\n`);
    return;
  }

  if (cmd === 'pools') {
    process.stdout.write(
      `${JSON.stringify(
        {
          oxbowBscMainnet: OXBOW_BSC_CONTRACTS,
          bscTestnet: BSC_TESTNET_SPEC,
          pools: PRIVACY_POOL_TIERS.map((p) => ({
            scope: p.scope.toString(),
            label: p.label,
            denominationBnb: p.denominationBnb,
            denominationWei: p.denominationWei.toString(),
            maxRelayerFeeBps: p.maxRelayerFeeBps,
          })),
        },
        null,
        2,
      )}\n`,
    );
    return;
  }

  if (cmd === 'generate-note') {
    const skArg = getArg(args, '--sk');
    let sk: bigint;
    let source: string;
    if (skArg !== undefined) {
      if (!/^0x[0-9a-fA-F]{64}$/.test(skArg)) {
        throw new Error('Invalid --sk: expected 32-byte 0x-prefixed hex string (66 chars)');
      }
      sk = BigInt(skArg);
      source = 'user-supplied-32B-hex';
    } else {
      sk = generateRandomScalar();
      source = 'csprng-256bit';
    }
    const note = createDepositNote(sk);
    process.stdout.write(
      `${JSON.stringify(
        {
          secretSource: source,
          pubKey: [`0x${bigintToHex64(note.pubKey.x)}`, `0x${bigintToHex64(note.pubKey.y)}`],
          keyImage: [`0x${bigintToHex64(note.keyImage.x)}`, `0x${bigintToHex64(note.keyImage.y)}`],
          nullifierHash: note.nullifierHash,
          keepSecretOffline: 'Secret scalar sk is intentionally omitted from stdout for OPSEC',
        },
        null,
        2,
      )}\n`,
    );
    return;
  }

  if (cmd === 'demo-proof') {
    const kStr = getArg(args, '--ring-size') ?? '8';
    const k = Number(kStr);
    if (!Number.isInteger(k) || k < 2 || k > 16) {
      throw new RangeError('--ring-size must be an integer between 2 and 16');
    }

    const signerIndex = Math.min(3, k - 1);
    const cleanNotes = Array.from({ length: k }, (_, i) =>
      createDepositNote(i === signerIndex ? generateRandomScalar() : deriveVectorScalar('cli-demo', `clean-${i}`)),
    );
    const hackerNote = createDepositNote(deriveVectorScalar('cli-demo', 'hacker-excluded'));

    const entries = [
      ...cleanNotes.map((n, i) => ({
        label: `0x${(i + 1).toString(16).padStart(64, '0')}` as `0x${string}`,
        depositor: `0x000000000000000000000000000000000000100${i.toString(16)}` as `0x${string}`,
        pubKey: n.pubKey,
        riskTag: 'CLEAN' as const,
        reason: 'Passed 0xbow ASP risk screening',
      })),
      {
        label: `0x${'ff'.padStart(64, '0')}` as `0x${string}`,
        depositor: '0x000000000000000000000000000000000000DEAD' as `0x${string}`,
        pubKey: hackerNote.pubKey,
        riskTag: 'EXPLOIT_DRAINER' as const,
        reason: 'Excluded from ASP clean set — eligible for non-custodial ragequit() only',
      },
    ];

    const asp = buildAspAssociationSet(entries);
    const ctx = {
      chainId: 97n,
      poolAddress: '0x5615dEB798BB3E4dFa0139dFa1b3D433Cc23b72f' as const,
      scope: 5601n,
      processooor: '0x000000000000000000000000000000000000cafE' as const,
      recipient: '0x000000000000000000000000000000000000bEEF' as const,
      relayerFeeBps: 50,
    };
    const userNote = cleanNotes[signerIndex];
    if (!userNote) throw new Error('Missing user note');

    const signed = signRingProofOfInnocence({
      note: userNote,
      ringPubKeys: asp.approvedPubKeys,
      signerIndex,
      ctx,
    });
    const verified = verifyRingProofOfInnocence({
      ringPubKeys: asp.approvedPubKeys,
      expectedAspRoot: asp.aspRoot,
      ctx,
      proof: signed.proof,
    });

    const rq = signRagequitDleq({
      chainId: 97n,
      poolAddress: ctx.poolAddress,
      label: `0x${'ff'.padStart(64, '0')}`,
      depositor: '0x000000000000000000000000000000000000DEAD',
      note: hackerNote,
    });
    const rqOk = verifyRagequitDleq(97n, ctx.poolAddress, rq);

    process.stdout.write(
      `${JSON.stringify(
        {
          ringSizeK: k,
          anonymityEntropyBits: asp.anonymityEntropyBits,
          excludedIllicitDeposits: asp.excludedCount,
          aspRoot: asp.aspRoot,
          lsagProofOfInnocenceVerified: verified,
          excludedDepositorRagequitDleqVerified: rqOk,
          nullifierHash: userNote.nullifierHash,
        },
        null,
        2,
      )}\n`,
    );
    return;
  }

  if (cmd === 'audit-architecture') {
    const unscreened = args.includes('--control-unscreened');
    const report = auditPrivacyPoolArchitecture(
      unscreened ? UNSCREENED_TORNADO_CONTROL_CONFIG : HARDENED_INNOCENCE_POOL_CONFIG,
    );
    process.stdout.write(`${JSON.stringify(report, null, 2)}\n`);
    if (report.overallVerdict !== 'COMPLIANT_PRIVACY_PASS') {
      process.exitCode = 2;
    }
    return;
  }

  throw new Error(`Unknown command: ${cmd}`);
}

try {
  main();
} catch (err) {
  process.stderr.write(`Error: ${err instanceof Error ? err.message : String(err)}\n`);
  process.exitCode = 2;
}
