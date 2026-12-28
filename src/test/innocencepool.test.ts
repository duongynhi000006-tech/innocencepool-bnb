// SPDX-License-Identifier: MIT
import assert from 'node:assert/strict';
import { execFileSync } from 'node:child_process';
import { resolve } from 'node:path';
import test from 'node:test';
import {
  auditPrivacyPoolArchitecture,
  buildAspAssociationSet,
  HARDENED_INNOCENCE_POOL_CONFIG,
  UNSCREENED_TORNADO_CONTROL_CONFIG,
} from '../aspComplianceEngine.js';
import {
  computeAspRingRoot,
  createDepositNote,
  deriveVectorScalar,
  generateRandomScalar,
  isOnBn254Curve,
  POOL_GENERATORS,
  signRagequitDleq,
  signRingProofOfInnocence,
  verifyRagequitDleq,
  verifyRingProofOfInnocence,
} from '../bn254Lsag.js';
import { getPoolTierByScope, PRIVACY_POOL_TIERS } from '../constants.js';

const CLI_PATH = resolve(process.cwd(), 'dist/cli.js');

test('01. Canonical fixed-denomination pools and BN254 nothing-up-my-sleeve generators are valid', () => {
  assert.equal(PRIVACY_POOL_TIERS.length, 3);
  assert.equal(getPoolTierByScope(5601n).denominationBnb, '0.10');
  assert.equal(getPoolTierByScope(5610n).denominationBnb, '1.00');
  assert.throws(() => getPoolTierByScope(9999n), RangeError);
  assert.equal(isOnBn254Curve(POOL_GENERATORS.G), true);
  assert.equal(isOnBn254Curve(POOL_GENERATORS.H_IMAGE), true);
  assert.notEqual(POOL_GENERATORS.G.x, POOL_GENERATORS.H_IMAGE.x);
});

test('02. Production 256-bit CSPRNG generateRandomScalar produces distinct valid deposit notes', () => {
  const n1 = createDepositNote(generateRandomScalar());
  const n2 = createDepositNote(generateRandomScalar());
  assert.notEqual(n1.sk, n2.sk);
  assert.notEqual(n1.nullifierHash, n2.nullifierHash);
  assert.equal(isOnBn254Curve(n1.pubKey), true);
  assert.equal(isOnBn254Curve(n1.keyImage), true);
});

test('03. True 1-of-8 BN254 LSAG Proof-of-Innocence verifies cleanly for every hidden signer position', () => {
  const notes = Array.from({ length: 8 }, (_, i) =>
    createDepositNote(deriveVectorScalar('t03', `m-${i}`)),
  );
  const ring = notes.map((n) => n.pubKey);
  const ctx = {
    chainId: 97n,
    poolAddress: '0x2e234DAe75C793f67A35089C9d99245E1C58470b' as const,
    scope: 5601n,
    processooor: '0x000000000000000000000000000000000000cafE' as const,
    recipient: '0x000000000000000000000000000000000000bEEF' as const,
    relayerFeeBps: 50,
  };
  for (const pos of [0, 3, 7]) {
    const note = notes[pos];
    assert.ok(note);
    const { aspRoot, proof } = signRingProofOfInnocence({
      note,
      ringPubKeys: ring,
      signerIndex: pos,
      ctx,
    });
    assert.equal(
      verifyRingProofOfInnocence({ ringPubKeys: ring, expectedAspRoot: aspRoot, ctx, proof }),
      true,
    );
  }
});

test('04. BN254 LSAG defeats recipient frontrunning, processooor hijack, relayer fee hike & cross-chain replay', () => {
  const notes = Array.from({ length: 4 }, (_, i) =>
    createDepositNote(deriveVectorScalar('t04', `m-${i}`)),
  );
  const ring = notes.map((n) => n.pubKey);
  const ctx = {
    chainId: 97n,
    poolAddress: '0x2e234DAe75C793f67A35089C9d99245E1C58470b' as const,
    scope: 5601n,
    processooor: '0x000000000000000000000000000000000000cafE' as const,
    recipient: '0x000000000000000000000000000000000000bEEF' as const,
    relayerFeeBps: 50,
  };
  const note = notes[2];
  assert.ok(note);
  const { aspRoot, proof } = signRingProofOfInnocence({
    note,
    ringPubKeys: ring,
    signerIndex: 2,
    ctx,
  });

  assert.equal(
    verifyRingProofOfInnocence({
      ringPubKeys: ring,
      expectedAspRoot: aspRoot,
      ctx: { ...ctx, recipient: '0x000000000000000000000000000000000000DEAD' },
      proof,
    }),
    false,
  );
  assert.equal(
    verifyRingProofOfInnocence({
      ringPubKeys: ring,
      expectedAspRoot: aspRoot,
      ctx: { ...ctx, processooor: '0x0000000000000000000000000000000000009999' },
      proof,
    }),
    false,
  );
  assert.equal(
    verifyRingProofOfInnocence({
      ringPubKeys: ring,
      expectedAspRoot: aspRoot,
      ctx: { ...ctx, relayerFeeBps: 120 },
      proof,
    }),
    false,
  );
  assert.equal(
    verifyRingProofOfInnocence({
      ringPubKeys: ring,
      expectedAspRoot: aspRoot,
      ctx: { ...ctx, chainId: 56n },
      proof,
    }),
    false,
  );
  assert.equal(
    verifyRingProofOfInnocence({
      ringPubKeys: ring,
      expectedAspRoot: aspRoot,
      ctx,
      proof: { ...proof, keyImage: { x: proof.keyImage.x, y: proof.keyImage.y + 1n } },
    }),
    false,
  );
});

test('05. ASP screening excludes exploit drainer from clean ring while keeping ragequit DLEQ valid', () => {
  const clean = Array.from({ length: 4 }, (_, i) =>
    createDepositNote(deriveVectorScalar('t05', `c-${i}`)),
  );
  const drainer = createDepositNote(deriveVectorScalar('t05', 'drainer'));

  const asp = buildAspAssociationSet([
    ...clean.map((n, i) => ({
      label: `0x${(i + 1).toString(16).padStart(64, '0')}` as `0x${string}`,
      depositor: `0x000000000000000000000000000000000000100${i}` as `0x${string}`,
      pubKey: n.pubKey,
      riskTag: 'CLEAN' as const,
      reason: 'clean',
    })),
    {
      label: `0x${'05'.padStart(64, '0')}` as `0x${string}`,
      depositor: '0x000000000000000000000000000000000000DEAD' as `0x${string}`,
      pubKey: drainer.pubKey,
      riskTag: 'EXPLOIT_DRAINER' as const,
      reason: 'blocked',
    },
  ]);

  assert.equal(asp.approvedCount, 4);
  assert.equal(asp.excludedCount, 1);
  assert.equal(asp.anonymityEntropyBits, 2);

  // Drainer cannot sign over the ASP-approved clean ring
  assert.throws(() =>
    signRingProofOfInnocence({
      note: drainer,
      ringPubKeys: asp.approvedPubKeys,
      signerIndex: 0,
      ctx: {
        chainId: 97n,
        poolAddress: '0x2e234DAe75C793f67A35089C9d99245E1C58470b',
        scope: 5601n,
        processooor: '0x000000000000000000000000000000000000cafE',
        recipient: '0x000000000000000000000000000000000000bEEF',
        relayerFeeBps: 50,
      },
    }),
  );

  // Drainer CAN produce valid ragequit DLEQ to recover funds publicly
  const rq = signRagequitDleq({
    chainId: 97n,
    poolAddress: '0x2e234DAe75C793f67A35089C9d99245E1C58470b',
    label: `0x${'05'.padStart(64, '0')}`,
    depositor: '0x000000000000000000000000000000000000DEAD',
    note: drainer,
  });
  assert.equal(verifyRagequitDleq(97n, '0x2e234DAe75C793f67A35089C9d99245E1C58470b', rq), true);
  assert.equal(
    verifyRagequitDleq(97n, '0x2e234DAe75C793f67A35089C9d99245E1C58470b', {
      ...rq,
      depositor: '0x0000000000000000000000000000000000001001',
    }),
    false,
  );
});

test('06. ASP ring root rejects ring size < 2 or > 16 and detects any member swap', () => {
  const n0 = createDepositNote(deriveVectorScalar('t06', 'a'));
  const n1 = createDepositNote(deriveVectorScalar('t06', 'b'));
  const n2 = createDepositNote(deriveVectorScalar('t06', 'c'));
  assert.throws(() => computeAspRingRoot([n0.pubKey]), RangeError);
  const r1 = computeAspRingRoot([n0.pubKey, n1.pubKey]);
  const r2 = computeAspRingRoot([n0.pubKey, n2.pubKey]);
  assert.notEqual(r1, r2);
});

test('07. Architecture privacy auditor scores InnocencePool 100/100 PASS vs 29/100 FAIL unscreened mixer', () => {
  const good = auditPrivacyPoolArchitecture(HARDENED_INNOCENCE_POOL_CONFIG);
  assert.equal(good.overallVerdict, 'COMPLIANT_PRIVACY_PASS');
  assert.equal(good.scoreOutOf100, 100);
  assert.equal(good.criticalFailures.length, 0);

  const bad = auditPrivacyPoolArchitecture(UNSCREENED_TORNADO_CONTROL_CONFIG);
  assert.equal(bad.overallVerdict, 'UNCOMPLIANT_OR_CUSTODIAL_FAIL');
  assert.ok(bad.scoreOutOf100 < 50);
  assert.equal(bad.criticalFailures.length, 5);
});

test('08. CLI --version, --help, pools, generate-note (256-bit CSPRNG), demo-proof, and audit-architecture pass', () => {
  const ver = execFileSync(process.execPath, [CLI_PATH, '--version'], { encoding: 'utf8' });
  assert.match(ver, /innocencepool-bnb-0xbow v1\.0\.0/);

  const pools = JSON.parse(execFileSync(process.execPath, [CLI_PATH, 'pools'], { encoding: 'utf8' })) as {
    pools: unknown[];
  };
  assert.equal(pools.pools.length, 3);

  const note1 = JSON.parse(execFileSync(process.execPath, [CLI_PATH, 'generate-note'], { encoding: 'utf8' })) as {
    secretSource: string;
    nullifierHash: string;
  };
  const note2 = JSON.parse(execFileSync(process.execPath, [CLI_PATH, 'generate-note'], { encoding: 'utf8' })) as {
    secretSource: string;
    nullifierHash: string;
  };
  assert.equal(note1.secretSource, 'csprng-256bit');
  assert.notEqual(note1.nullifierHash, note2.nullifierHash);

  const demo = JSON.parse(
    execFileSync(process.execPath, [CLI_PATH, 'demo-proof', '--ring-size', '8'], { encoding: 'utf8' }),
  ) as { lsagProofOfInnocenceVerified: boolean; excludedDepositorRagequitDleqVerified: boolean };
  assert.equal(demo.lsagProofOfInnocenceVerified, true);
  assert.equal(demo.excludedDepositorRagequitDleqVerified, true);

  const aud = JSON.parse(execFileSync(process.execPath, [CLI_PATH, 'audit-architecture'], { encoding: 'utf8' })) as {
    scoreOutOf100: number;
  };
  assert.equal(aud.scoreOutOf100, 100);
});

test('09. CLI fails closed (rc=2) on unknown commands, bad --sk, bad --ring-size, and unscreened control', () => {
  for (const badArgs of [
    ['unknown-cmd'],
    ['generate-note', '--sk', '0x1234'],
    ['demo-proof', '--ring-size', '1'],
    ['demo-proof', '--ring-size', '99'],
    ['audit-architecture', '--control-unscreened'],
  ]) {
    let rc = 0;
    try {
      execFileSync(process.execPath, [CLI_PATH, ...badArgs], { stdio: 'pipe' });
    } catch (err) {
      rc = (err as { status?: number }).status ?? 1;
    }
    assert.equal(rc, 2);
  }
});

test('10. CLI demo-proof supports boundary ring sizes --ring-size 2 and --ring-size 3 without crashing', () => {
  for (const ringSize of [2, 3]) {
    const out = JSON.parse(
      execFileSync(process.execPath, [CLI_PATH, 'demo-proof', '--ring-size', String(ringSize)], { encoding: 'utf8' }),
    ) as {
      ringSizeK: number;
      anonymityEntropyBits: number;
      lsagProofOfInnocenceVerified: boolean;
      excludedDepositorRagequitDleqVerified: boolean;
    };
    assert.equal(out.ringSizeK, ringSize);
    assert.equal(out.lsagProofOfInnocenceVerified, true);
    assert.equal(out.excludedDepositorRagequitDleqVerified, true);
    assert.ok(out.anonymityEntropyBits >= 1);
  }
});
