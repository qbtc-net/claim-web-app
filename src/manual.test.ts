import { describe, expect, it } from 'vitest';
import { parseClaim, zkproverCommand } from './manual';
import type { ClaimSession } from './session';

const session: ClaimSession = {
  chainId: 'qbtc-1',
  address: 'bc1qaddress',
  utxos: [{ txid: 'aa', vout: 0 }, { txid: 'bb', vout: 3 }],
  total: '5',
  destination: 'qbtc1dest',
  referrer: '',
  signature: 'H+/=',
  claimsDisabled: false,
  mocked: false,
};
const hash = 'ab'.repeat(32);
const claim = {
  claimer: 'qbtc1dest',
  bitcoin_address: 'bc1qaddress',
  utxos: [{ txid: 'bb', vout: 3 }, { txid: 'aa' }],
  proof: '0f'.repeat(584),
  pub_key_hash_sha256: hash,
};

describe('zkproverCommand', () => {
  it('names every part of the claim', () => {
    const c = zkproverCommand({ ...session, referrer: 'qbtc1ref' });
    for (const part of ['--chain-id qbtc-1', '--utxo aa:0', '--utxo bb:3', "--signature 'H+/='", '--referrer qbtc1ref']) expect(c).toContain(part);
    expect(zkproverCommand(session)).not.toContain('referrer');
  });
});

describe('parseClaim', () => {
  const parse = (change: object) => parseClaim(JSON.stringify({ ...claim, ...change }), session, hash);
  it('accepts the claim of this page, whatever the order of the outputs', () => {
    expect(parse({})).toMatchObject({ ok: true, claim: { proof: claim.proof, utxos: session.utxos } });
  });
  it.each([
    [{ bitcoin_address: 'x' }, /another Bitcoin address/],
    [{ claimer: 'x' }, /to another address/],
    [{ referrer: 'x' }, /referrer/],
    [{ utxos: [{ txid: 'aa', vout: 0 }] }, /other outputs/],
    [{ utxos: [null] }, /other outputs/],
    [{ proof: 'ff' }, /incomplete/],
    [{ pub_key_hash_sha256: 'x' }, /another public key/],
  ])('refuses %j', (change, reason) => {
    expect(parse(change)).toMatchObject({ ok: false, reason: expect.stringMatching(reason) });
  });
  it.each(['', 'null', '{}', 'not json'])('refuses %j', (text) => {
    expect(parseClaim(text, session, hash).ok).toBe(false);
  });
});
