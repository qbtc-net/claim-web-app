import { describe, expect, it } from 'vitest';
import { ServiceError } from './api';
import { checkBtcAddress, checkQbtcAddress, checkSignature, claimMessageText } from './claim';
import type { Config } from './config';
import { type MockOutcome, devWallet, mockProofService, placeholderUtxo, sampleQbtcAddress } from './dev';

const cfg = {} as Config;
const DEST = 'qbtc1w938gcedvdkxz6td94mk2c3dv3jhxaqplu3uw3';

describe('devWallet', () => {
  it('has one claimable bc1q address and signs so the normal signature check passes', async () => {
    // Several keys, so both recovery ids are seen.
    for (let i = 0; i < 8; i++) {
      const wallet = devWallet();
      expect(wallet.addresses).toHaveLength(1);
      const addr = checkBtcAddress(wallet.addresses[0].address);
      if (!addr.ok) throw new Error(addr.reason);
      expect(addr.kind).toBe('p2wpkh');
      const message = claimMessageText('qbtc-1', addr.address, DEST);
      const check = checkSignature(await wallet.sign(addr.address, message), message, addr.hash160);
      expect(check).toMatchObject({ ok: true });
      // The signature is bound to the message: another destination must fail.
      const other = claimMessageText('qbtc-1', addr.address, sampleQbtcAddress('qbtc'));
      expect(checkSignature(await wallet.sign(addr.address, message), other, addr.hash160).ok).toBe(false);
    }
  });

  it('uses a new key each time and refuses other addresses', async () => {
    const a = devWallet();
    const b = devWallet();
    expect(a.addresses[0].address).not.toBe(b.addresses[0].address);
    await expect(a.sign(b.addresses[0].address, 'x')).rejects.toThrow('no key');
  });
});

describe('sampleQbtcAddress', () => {
  it('passes the destination check', () => {
    expect(checkQbtcAddress(sampleQbtcAddress('qbtc'), 'qbtc').ok).toBe(true);
  });
});

describe('placeholderUtxo', () => {
  it('is claimable and marked as a placeholder', () => {
    const u = placeholderUtxo();
    expect(u.placeholder).toBe(true);
    expect(u.txid).toMatch(/^(deadbeef){8}$/);
    expect(u.status).toEqual({ state: 'claimable', entitled: BigInt(u.value) });
  });
});

describe('mockProofService', () => {
  const req = { signature: 's', bitcoin_address: 'bc1qx', utxos: [{ txid: 'deadbeef'.repeat(8), vout: 0 }], claimer_address: DEST, chain_id: 'qbtc-1' };
  const claim = { claimer: DEST, bitcoin_address: 'bc1qx', utxos: req.utxos, proof: 'p', pub_key_hash_sha256: 'h' };
  const service = (o: MockOutcome) => mockProofService(() => o, 0);

  it('proves and broadcasts on success', async () => {
    const s = service('success');
    const proved = await s.prove(cfg, req);
    expect(proved.message_text).toBe(`qbtc-claim-v1|qbtc-1|bc1qx|${DEST}`);
    expect(proved.tx_hash).toBeUndefined();
    expect((await s.prove(cfg, { ...req, broadcast: true })).tx_hash).toMatch(/^[0-9A-F]{64}$/);
    expect(await s.broadcast(cfg, claim)).toMatchObject({ destination: DEST, claimable_utxos: req.utxos });
  });

  it('answers 503 once when busy, then succeeds', async () => {
    const s = service('busy');
    await expect(s.prove(cfg, req)).rejects.toMatchObject({ status: 503 });
    expect((await s.prove(cfg, req)).proof).toBeTruthy();
  });

  it('fails the proof', async () => {
    await expect(service('prove-fails').prove(cfg, req)).rejects.toBeInstanceOf(ServiceError);
  });

  it('fails only the submit step', async () => {
    const s = service('broadcast-fails');
    expect((await s.prove(cfg, req)).proof).toBeTruthy();
    await expect(s.broadcast(cfg, claim)).rejects.toBeInstanceOf(ServiceError);
    await expect(s.prove(cfg, { ...req, broadcast: true })).rejects.toBeInstanceOf(ServiceError);
  });

  it('reads the outcome on every call, so a retry can succeed', async () => {
    let o: MockOutcome = 'prove-fails';
    const s = mockProofService(() => o, 0);
    await expect(s.prove(cfg, req)).rejects.toThrow('mocked');
    o = 'success';
    expect((await s.prove(cfg, req)).proof).toBeTruthy();
  });
});
