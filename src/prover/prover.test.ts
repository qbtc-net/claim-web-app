import { hex } from '@scure/base';
import { sha256 } from '@noble/hashes/sha2.js';
import { secp256k1 } from '@noble/curves/secp256k1.js';
import { describe, expect, it } from 'vitest';
import proverSource from '../../prover/src/prover.rs?raw';
import { bitcoinSignedMessageDigest, claimWitness } from '../claim';
import { devWallet } from '../dev';
import { type StepId, estimateDone, overallProgress, steps } from './steps';
import { type Device, whyUnsupported } from './support';

describe('progress', () => {
  it('only goes forward and ends at 1', () => {
    const points = steps.flatMap((s) => [0, 0.5, 1].map((d) => overallProgress(s.id, d)));
    expect(points[0]).toBe(0);
    expect(points.at(-1)).toBeCloseTo(1);
    expect(points).toEqual([...points].sort((a, b) => a - b));
  });
  it('never estimates a step as finished', () => {
    expect(estimateDone('prepare', 0)).toBe(0);
    expect(estimateDone('prepare', 1e9)).toBeLessThan(1);
  });
  it('knows every step the prover reports', () => {
    const reported = [...proverSource.matchAll(/progress\("([^"]+)"\)/g)].map((m) => m[1]);
    expect(reported.length).toBeGreaterThan(0);
    const known: StepId[] = steps.map((s) => s.id);
    expect(known.slice(4)).toEqual(reported);
  });
});

describe('whyUnsupported', () => {
  const laptop: Device = { mobile: false, memory: 8, isolated: true, simd: true };
  it('accepts a laptop, also when the browser does not tell its memory', () => {
    expect(whyUnsupported('qbtc-1', laptop)).toBeUndefined();
    expect(whyUnsupported('qbtc-1', { ...laptop, memory: undefined })).toBeUndefined();
  });
  it.each([
    ['another chain', 'qbtc', {}, /proving key of qbtc-1/],
    ['a phone', 'qbtc-1', { mobile: true }, /Phones/],
    ['little memory', 'qbtc-1', { memory: 2 }, /too little memory/],
    ['an old browser', 'qbtc-1', { simd: false }, /too old/],
    ['a page without isolation', 'qbtc-1', { isolated: false }, /README/],
  ])('refuses %s', (_, chain, change, reason) => {
    expect(whyUnsupported(chain, { ...laptop, ...change })).toMatch(reason);
  });
});

describe('claimWitness', () => {
  it('holds a valid signature by the key whose hash it names', async () => {
    const wallet = devWallet();
    const message = 'qbtc-claim-v1|qbtc-1|a|b';
    const { witness, pubKeyHash } = claimWitness(await wallet.sign(wallet.addresses[0].address, message), message);
    for (const v of Object.values(witness)) expect(v).toMatch(/^[0-9a-f]{64}$/);
    expect(witness.message_hash).toBe(hex.encode(bitcoinSignedMessageDigest(message)));
    const key = secp256k1.Point.fromHex('04' + witness.public_key_x + witness.public_key_y);
    expect(hex.encode(sha256(key.toBytes(true)))).toBe(pubKeyHash);
    const sig = hex.decode(witness.signature_r + witness.signature_s);
    expect(secp256k1.verify(sig, hex.decode(witness.message_hash), key.toBytes(true), { prehash: false, lowS: false })).toBe(true);
  });
});
