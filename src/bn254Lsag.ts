// SPDX-License-Identifier: MIT
/**
 * BN254 (alt_bn128) True Zero-Knowledge 1-of-K Linkable Ring Signature (LSAG) Proof-of-Innocence
 * and Non-Custodial Ragequit DLEQ Prover/Verifier.
 *
 * Matches contracts/src/InnocencePoolVerifier.sol bit-for-bit using native EVM 0x06/0x07 precompiles:
 *   - True 1-of-K computational hiding: deposit index pi is NEVER revealed on withdrawal!
 *   - Unlinkable Key Image I = sk * H_IMAGE prevents double-spending across BOTH private relay() AND public ragequit().
 *   - ASP Exclusion Proof: an excluded deposit key NOT in aspRoot mathematically cannot forge a ring proof.
 *   - Binds 0xbow Withdrawal{processooor, scope, data(recipient, relayerFeeBps)} + chainId + pool address.
 */

import { randomBytes } from 'node:crypto';
import { bn254 } from '@noble/curves/bn254';
import { keccak_256 } from '@noble/hashes/sha3';
import { MAX_RING_SIZE, MIN_RING_SIZE } from './constants.js';

export const BN254_P =
  21888242871839275222246405745257275088696311157297823662689037894645226208583n;
export const BN254_Q =
  21888242871839275222246405745257275088548364400416034343698204186575808495617n;
const BN254_SQRT_EXP = (BN254_P + 1n) / 4n;

export interface G1Point {
  readonly x: bigint;
  readonly y: bigint;
}

export interface DepositNote {
  readonly sk: bigint;
  readonly pubKey: G1Point;
  readonly keyImage: G1Point;
  readonly nullifierHash: `0x${string}`;
}

export interface WithdrawalContext {
  readonly chainId: bigint;
  readonly poolAddress: `0x${string}`;
  readonly scope: bigint;
  readonly processooor: `0x${string}`;
  readonly recipient: `0x${string}`;
  readonly relayerFeeBps: number;
}

export interface RingProofOfInnocence {
  readonly keyImage: G1Point;
  readonly c0: bigint;
  readonly responses: readonly bigint[];
}

export interface RagequitDleqProof {
  readonly label: `0x${string}`;
  readonly depositor: `0x${string}`;
  readonly pubKey: G1Point;
  readonly keyImage: G1Point;
  readonly rG: G1Point;
  readonly rH: G1Point;
  readonly s: bigint;
}

function modP(a: bigint): bigint {
  const r = a % BN254_P;
  return r >= 0n ? r : r + BN254_P;
}

export function modQ(a: bigint): bigint {
  const r = a % BN254_Q;
  return r >= 0n ? r : r + BN254_Q;
}

function modPow(base: bigint, exp: bigint, mod: bigint): bigint {
  let result = 1n;
  let b = base % mod;
  let e = exp;
  while (e > 0n) {
    if ((e & 1n) === 1n) result = (result * b) % mod;
    e >>= 1n;
    b = (b * b) % mod;
  }
  return result;
}

export function bigintToHex64(v: bigint): string {
  if (v < 0n || v >= 1n << 256n) throw new RangeError(`uint256 out of range: ${v.toString()}`);
  return v.toString(16).padStart(64, '0');
}

function hexToBytesExact(hex: string, len: number): Uint8Array {
  const clean = hex.startsWith('0x') || hex.startsWith('0X') ? hex.slice(2) : hex;
  if (clean.length !== len * 2 || !/^[0-9a-fA-F]+$/.test(clean)) {
    throw new RangeError(`Expected ${len}-byte hex string`);
  }
  const out = new Uint8Array(len);
  for (let i = 0; i < len; i += 1) {
    out[i] = Number.parseInt(clean.slice(i * 2, i * 2 + 2), 16);
  }
  return out;
}

function u256ToBytes32(v: bigint): Uint8Array {
  return hexToBytesExact(bigintToHex64(v), 32);
}

function u16ToBytes2(v: number): Uint8Array {
  if (!Number.isInteger(v) || v < 0 || v > 0xffff) throw new RangeError(`uint16 out of range: ${v}`);
  return Uint8Array.of((v >>> 8) & 0xff, v & 0xff);
}

function bytesToBigint(b: Uint8Array): bigint {
  let h = '';
  for (const x of b) h += x.toString(16).padStart(2, '0');
  return BigInt(`0x${h}`);
}

export function bytesToHex0x(b: Uint8Array): `0x${string}` {
  let out = '0x';
  for (const x of b) out += x.toString(16).padStart(2, '0');
  return out as `0x${string}`;
}

function concatBytes(parts: readonly Uint8Array[]): Uint8Array {
  let total = 0;
  for (const p of parts) total += p.length;
  const out = new Uint8Array(total);
  let off = 0;
  for (const p of parts) {
    out.set(p, off);
    off += p.length;
  }
  return out;
}

export function isOnBn254Curve(pt: G1Point): boolean {
  if (pt.x <= 0n || pt.x >= BN254_P || pt.y <= 0n || pt.y >= BN254_P) return false;
  return modP(pt.y * pt.y) === modP(modP(pt.x * pt.x) * pt.x + 3n);
}

/**
 * Deterministic nothing-up-my-sleeve try-and-increment hash-to-curve onto BN254 G1 (canonical even y).
 */
export function hashToBn254G1(domain: string): G1Point {
  const dom = new TextEncoder().encode(domain);
  for (let ctr = 0; ctr < 1024; ctr += 1) {
    const h = keccak_256(concatBytes([dom, u256ToBytes32(BigInt(ctr))]));
    const x = modP(bytesToBigint(h));
    if (x === 0n) continue;
    const rhs = modP(modP(x * x) * x + 3n);
    let y = modPow(rhs, BN254_SQRT_EXP, BN254_P);
    if (modP(y * y) === rhs) {
      if ((y & 1n) === 1n) y = BN254_P - y;
      const pt: G1Point = { x, y };
      if (isOnBn254Curve(pt)) return pt;
    }
  }
  throw new Error(`hashToBn254G1 failed for ${domain}`);
}

export const POOL_GENERATORS = {
  G: { x: 1n, y: 2n } as G1Point,
  H_IMAGE: hashToBn254G1('InnocencePool:BN254:H_IMAGE:v1'),
} as const;

function toProj(pt: G1Point) {
  if (!isOnBn254Curve(pt)) throw new Error('Point not on BN254 G1');
  return bn254.G1.ProjectivePoint.fromAffine({ x: pt.x, y: pt.y });
}

export function g1Mul(pt: G1Point, scalar: bigint): G1Point {
  const s = modQ(scalar);
  if (s === 0n) throw new Error('Zero scalar multiplication disallowed');
  const res = toProj(pt).multiply(s).toAffine();
  return { x: res.x, y: res.y };
}

export function g1Add(a: G1Point, b: G1Point): G1Point {
  const res = toProj(a).add(toProj(b)).toAffine();
  return { x: res.x, y: res.y };
}

/**
 * Production 256-bit CSPRNG non-zero scalar mod BN254_Q.
 */
export function generateRandomScalar(): bigint {
  for (let attempt = 0; attempt < 32; attempt += 1) {
    const raw = new Uint8Array(randomBytes(32));
    const s = modQ(bytesToBigint(raw));
    if (s > 0n) return s;
  }
  throw new Error('Failed to generate non-zero CSPRNG scalar');
}

/**
 * @internal Deterministic test-vector helper ONLY — production notes MUST use generateRandomScalar().
 */
export function deriveVectorScalar(domain: string, label: string): bigint {
  const h = keccak_256(
    concatBytes([new TextEncoder().encode(domain), new TextEncoder().encode(':'), new TextEncoder().encode(label)]),
  );
  const s = modQ(bytesToBigint(h));
  return s === 0n ? 1n : s;
}

export function computeNullifierHash(keyImage: G1Point): `0x${string}` {
  return bytesToHex0x(keccak_256(concatBytes([u256ToBytes32(keyImage.x), u256ToBytes32(keyImage.y)])));
}

export function createDepositNote(sk: bigint = generateRandomScalar()): DepositNote {
  const cleanSk = modQ(sk);
  if (cleanSk === 0n) throw new RangeError('Secret key sk must be non-zero mod BN254_Q');
  const pubKey = g1Mul(POOL_GENERATORS.G, cleanSk);
  const keyImage = g1Mul(POOL_GENERATORS.H_IMAGE, cleanSk);
  const nullifierHash = computeNullifierHash(keyImage);
  return { sk: cleanSk, pubKey, keyImage, nullifierHash };
}

/**
 * Exact Solidity parity: computes canonical ASP Association Set Ring Root from approved clean deposit pubKeys.
 */
export function computeAspRingRoot(ringPubKeys: readonly G1Point[]): `0x${string}` {
  if (ringPubKeys.length < MIN_RING_SIZE || ringPubKeys.length > MAX_RING_SIZE) {
    throw new RangeError(`ASP ring size must be ${MIN_RING_SIZE}..${MAX_RING_SIZE}`);
  }
  let acc = keccak_256(new TextEncoder().encode('InnocencePool:AspRing:v1'));
  for (const pt of ringPubKeys) {
    if (!isOnBn254Curve(pt)) throw new Error('ASP ring contains off-curve point');
    acc = keccak_256(concatBytes([acc, u256ToBytes32(pt.x), u256ToBytes32(pt.y)]));
  }
  return bytesToHex0x(acc);
}

/**
 * Exact Solidity parity: computes 0xbow Withdrawal{processooor, scope, data(recipient, relayerFeeBps)} context hash.
 */
export function computeWithdrawalContextHash(ctx: WithdrawalContext): `0x${string}` {
  const raw = concatBytes([
    new TextEncoder().encode('InnocencePool:WithdrawCtx:v1'),
    u256ToBytes32(ctx.chainId),
    hexToBytesExact(ctx.poolAddress, 20),
    u256ToBytes32(ctx.scope),
    hexToBytesExact(ctx.processooor, 20),
    hexToBytesExact(ctx.recipient, 20),
    u16ToBytes2(ctx.relayerFeeBps),
  ]);
  return bytesToHex0x(keccak_256(raw));
}

function computeRingLinkChallenge(
  aspRoot: `0x${string}`,
  ctxHash: `0x${string}`,
  keyImage: G1Point,
  lPoint: G1Point,
  rPoint: G1Point,
): bigint {
  const raw = concatBytes([
    new TextEncoder().encode('InnocencePool:LSAG:v1'),
    hexToBytesExact(aspRoot, 32),
    hexToBytesExact(ctxHash, 32),
    u256ToBytes32(keyImage.x),
    u256ToBytes32(keyImage.y),
    u256ToBytes32(lPoint.x),
    u256ToBytes32(lPoint.y),
    u256ToBytes32(rPoint.x),
    u256ToBytes32(rPoint.y),
  ]);
  const c = modQ(bytesToBigint(keccak_256(raw)));
  if (c === 0n) throw new Error('Degenerate zero LSAG challenge');
  return c;
}

/**
 * Generate a TRUE zero-knowledge 1-of-K BN254 LSAG Proof-of-Innocence over an ASP-approved clean ring.
 * Hides exact signer index signerIndex completely while binding WithdrawalContext & keyImage!
 */
export function signRingProofOfInnocence(params: {
  readonly note: DepositNote;
  readonly ringPubKeys: readonly G1Point[];
  readonly signerIndex: number;
  readonly ctx: WithdrawalContext;
  readonly deterministicSeed?: string;
}): { readonly aspRoot: `0x${string}`; readonly ctxHash: `0x${string}`; readonly proof: RingProofOfInnocence } {
  const { note, ringPubKeys, signerIndex, ctx, deterministicSeed } = params;
  const k = ringPubKeys.length;
  if (k < MIN_RING_SIZE || k > MAX_RING_SIZE) {
    throw new RangeError(`Ring size must be ${MIN_RING_SIZE}..${MAX_RING_SIZE}`);
  }
  if (!Number.isInteger(signerIndex) || signerIndex < 0 || signerIndex >= k) {
    throw new RangeError(`Invalid signerIndex ${signerIndex}`);
  }
  const signerPub = ringPubKeys[signerIndex];
  if (!signerPub || signerPub.x !== note.pubKey.x || signerPub.y !== note.pubKey.y) {
    throw new Error('Deposit public key is NOT in the ASP-approved clean ring (excluded by ASP!)');
  }

  const aspRoot = computeAspRingRoot(ringPubKeys);
  const ctxHash = computeWithdrawalContextHash(ctx);

  const pickScalar = (tag: string): bigint =>
    deterministicSeed ? deriveVectorScalar(`InnocencePool:Det:${deterministicSeed}`, tag) : generateRandomScalar();

  const alpha = pickScalar('alpha');
  const responses: bigint[] = new Array<bigint>(k).fill(0n);
  const challenges: bigint[] = new Array<bigint>(k).fill(0n);

  for (let i = 0; i < k; i += 1) {
    if (i !== signerIndex) {
      responses[i] = pickScalar(`resp-${i}`);
    }
  }

  const lStart = g1Mul(POOL_GENERATORS.G, alpha);
  const rStart = g1Mul(POOL_GENERATORS.H_IMAGE, alpha);
  challenges[(signerIndex + 1) % k] = computeRingLinkChallenge(aspRoot, ctxHash, note.keyImage, lStart, rStart);

  for (let step = 1; step < k; step += 1) {
    const idx = (signerIndex + step) % k;
    const sI = responses[idx];
    const cI = challenges[idx];
    const pI = ringPubKeys[idx];
    if (sI === undefined || cI === undefined || !pI) throw new Error('Ring construction error');
    const lI = g1Add(g1Mul(POOL_GENERATORS.G, sI), g1Mul(pI, cI));
    const rI = g1Add(g1Mul(POOL_GENERATORS.H_IMAGE, sI), g1Mul(note.keyImage, cI));
    challenges[(idx + 1) % k] = computeRingLinkChallenge(aspRoot, ctxHash, note.keyImage, lI, rI);
  }

  const cPi = challenges[signerIndex];
  const c0 = challenges[0];
  if (cPi === undefined || c0 === undefined) throw new Error('Missing ring challenge');
  const sPi = modQ(alpha - modQ(cPi * note.sk));
  if (sPi === 0n) throw new Error('Degenerate zero LSAG response scalar');
  responses[signerIndex] = sPi;

  return {
    aspRoot,
    ctxHash,
    proof: {
      keyImage: note.keyImage,
      c0,
      responses,
    },
  };
}

/**
 * Verify a BN254 LSAG Proof-of-Innocence (exact mirror of InnocencePoolVerifier.sol).
 */
export function verifyRingProofOfInnocence(params: {
  readonly ringPubKeys: readonly G1Point[];
  readonly expectedAspRoot: `0x${string}`;
  readonly ctx: WithdrawalContext;
  readonly proof: RingProofOfInnocence;
}): boolean {
  try {
    const { ringPubKeys, expectedAspRoot, ctx, proof } = params;
    const k = ringPubKeys.length;
    if (k < MIN_RING_SIZE || k > MAX_RING_SIZE || proof.responses.length !== k) return false;
    if (!isOnBn254Curve(proof.keyImage) || proof.c0 <= 0n || proof.c0 >= BN254_Q) return false;

    const computedRoot = computeAspRingRoot(ringPubKeys);
    if (computedRoot.toLowerCase() !== expectedAspRoot.toLowerCase()) return false;
    const ctxHash = computeWithdrawalContextHash(ctx);

    let c = proof.c0;
    for (let i = 0; i < k; i += 1) {
      const pI = ringPubKeys[i];
      const sI = proof.responses[i];
      if (!pI || sI === undefined || !isOnBn254Curve(pI) || sI <= 0n || sI >= BN254_Q) {
        return false;
      }
      const lI = g1Add(g1Mul(POOL_GENERATORS.G, sI), g1Mul(pI, c));
      const rI = g1Add(g1Mul(POOL_GENERATORS.H_IMAGE, sI), g1Mul(proof.keyImage, c));
      c = computeRingLinkChallenge(computedRoot, ctxHash, proof.keyImage, lI, rI);
    }
    return c === proof.c0;
  } catch {
    return false;
  }
}

function computeRagequitChallenge(
  chainId: bigint,
  poolAddress: `0x${string}`,
  label: `0x${string}`,
  depositor: `0x${string}`,
  pubKey: G1Point,
  keyImage: G1Point,
  rG: G1Point,
  rH: G1Point,
): bigint {
  const raw = concatBytes([
    new TextEncoder().encode('InnocencePool:Ragequit:v1'),
    u256ToBytes32(chainId),
    hexToBytesExact(poolAddress, 20),
    hexToBytesExact(label, 32),
    hexToBytesExact(depositor, 20),
    u256ToBytes32(pubKey.x),
    u256ToBytes32(pubKey.y),
    u256ToBytes32(keyImage.x),
    u256ToBytes32(keyImage.y),
    u256ToBytes32(rG.x),
    u256ToBytes32(rG.y),
    u256ToBytes32(rH.x),
    u256ToBytes32(rH.y),
  ]);
  const e = modQ(bytesToBigint(keccak_256(raw)));
  if (e === 0n) throw new Error('Degenerate zero ragequit challenge');
  return e;
}

/**
 * Generate a BN254 DLEQ proof for non-custodial ragequit() proving keyImage I = sk * H_IMAGE
 * matches the deposit's pubKey P = sk * G, preventing cross-path relay() <-> ragequit() double-spends!
 */
export function signRagequitDleq(params: {
  readonly chainId: bigint;
  readonly poolAddress: `0x${string}`;
  readonly label: `0x${string}`;
  readonly depositor: `0x${string}`;
  readonly note: DepositNote;
  readonly deterministicSeed?: string;
}): RagequitDleqProof {
  const kNonce = params.deterministicSeed
    ? deriveVectorScalar(`InnocencePool:RqNonce:${params.deterministicSeed}`, params.label)
    : generateRandomScalar();
  const rG = g1Mul(POOL_GENERATORS.G, kNonce);
  const rH = g1Mul(POOL_GENERATORS.H_IMAGE, kNonce);
  const e = computeRagequitChallenge(
    params.chainId,
    params.poolAddress,
    params.label,
    params.depositor,
    params.note.pubKey,
    params.note.keyImage,
    rG,
    rH,
  );
  const s = modQ(kNonce + modQ(e * params.note.sk));
  if (s === 0n) throw new Error('Degenerate zero ragequit scalar');
  return {
    label: params.label,
    depositor: params.depositor,
    pubKey: params.note.pubKey,
    keyImage: params.note.keyImage,
    rG,
    rH,
    s,
  };
}

export function verifyRagequitDleq(
  chainId: bigint,
  poolAddress: `0x${string}`,
  proof: RagequitDleqProof,
): boolean {
  try {
    if (
      !isOnBn254Curve(proof.pubKey) ||
      !isOnBn254Curve(proof.keyImage) ||
      !isOnBn254Curve(proof.rG) ||
      !isOnBn254Curve(proof.rH)
    ) {
      return false;
    }
    if (proof.s <= 0n || proof.s >= BN254_Q) return false;
    const e = computeRagequitChallenge(
      chainId,
      poolAddress,
      proof.label,
      proof.depositor,
      proof.pubKey,
      proof.keyImage,
      proof.rG,
      proof.rH,
    );
    const lhs1 = g1Mul(POOL_GENERATORS.G, proof.s);
    const rhs1 = g1Add(proof.rG, g1Mul(proof.pubKey, e));
    if (lhs1.x !== rhs1.x || lhs1.y !== rhs1.y) return false;

    const lhs2 = g1Mul(POOL_GENERATORS.H_IMAGE, proof.s);
    const rhs2 = g1Add(proof.rH, g1Mul(proof.keyImage, e));
    return lhs2.x === rhs2.x && lhs2.y === rhs2.y;
  } catch {
    return false;
  }
}
