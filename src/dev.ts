// Dev mode: a throwaway wallet, a placeholder output and a mocked
// proof-service, so every step of the flow can be tried without a Bitcoin
// wallet or claimable coins.
//
// main.ts imports this file only on the Vite dev server, and only when the URL
// has ?dev. A production build has no reference to it, so none of this code is
// in dist/.
import { secp256k1 } from '@noble/curves/secp256k1.js';
import { ripemd160 } from '@noble/hashes/legacy.js';
import { sha256 } from '@noble/hashes/sha2.js';
import { base64, bech32 } from '@scure/base';
import { type BroadcastResponse, type BtcUtxo, type ClaimMsg, type ProveRequest, type ProveResponse, ServiceError, type UtxoStatus } from './api';
import { bitcoinSignedMessageDigest, claimMessageText } from './claim';
import type { Config } from './config';
import type { SigningWallet } from './wallets/types';

/**
 * A wallet with a new random key that lives only in this page's memory. It has
 * one bc1q… address and signs the claim message for real (BIP-137), so the
 * page's normal signature check runs on what it returns.
 */
export function devWallet(): SigningWallet {
  const secretKey = secp256k1.utils.randomSecretKey();
  const hash160 = ripemd160(sha256(secp256k1.getPublicKey(secretKey, true)));
  const address = bech32.encode('bc', [0, ...bech32.toWords(hash160)]);
  return {
    name: 'Dev wallet',
    addresses: [{ address, label: 'throwaway key' }],
    confirmHint: 'Signing with the throwaway key…',
    async sign(addr, message) {
      if (addr !== address) throw new Error(`the dev wallet has no key for ${addr}`);
      // 'recovered' is recovery id || r || s; BIP-137 wants header || r || s,
      // where the header of a compressed key is 31 + recovery id.
      const sig = secp256k1.sign(bitcoinSignedMessageDigest(message), secretKey, { prehash: false, format: 'recovered' });
      return base64.encode(Uint8Array.of(31 + sig[0], ...sig.subarray(1)));
    },
  };
}

/** A random, valid qbtc address for the destination field. Nobody holds its key. */
export function sampleQbtcAddress(prefix: string): string {
  return bech32.encode(prefix, bech32.toWords(crypto.getRandomValues(new Uint8Array(20))));
}

export interface PlaceholderUtxo extends BtcUtxo {
  placeholder: true;
  status: UtxoStatus;
}

/**
 * A claimable output that exists nowhere: not on Bitcoin and not on the qbtc
 * chain. The txid is deadbeef… so it cannot be taken for a real one.
 */
export function placeholderUtxo(): PlaceholderUtxo {
  const value = 42_000_000;
  return { txid: 'deadbeef'.repeat(8), vout: 0, value, placeholder: true, status: { state: 'claimable', entitled: BigInt(value) } };
}

export type MockOutcome = 'success' | 'busy' | 'prove-fails' | 'broadcast-fails';

export const mockOutcomes: [MockOutcome, string][] = [
  ['success', 'Claim succeeds'],
  ['busy', 'Prover is busy once, then the claim succeeds'],
  ['prove-fails', 'Proof generation fails'],
  ['broadcast-fails', 'Proof is made, submitting it fails'],
];

const MOCK_TX_HASH = 'DEADBEEF'.repeat(8);

/**
 * Stands in for the proof-service while a placeholder output is selected. It
 * sends nothing over the network. outcome is read on every call, so the result
 * can be changed between a failure and the retry.
 */
export function mockProofService(outcome: () => MockOutcome, delayMs = 3000) {
  const wait = () => new Promise((r) => setTimeout(r, delayMs));
  let busyAnswers = 1;
  return {
    async prove(_cfg: Config, req: ProveRequest): Promise<ProveResponse> {
      await wait();
      const o = outcome();
      if (o === 'busy' && busyAnswers > 0) {
        busyAnswers--;
        throw new ServiceError('mocked: all proving slots are busy', 503);
      }
      if (o === 'prove-fails') throw new ServiceError('mocked: proof generation failed', 500, 'mock_prove_failed');
      if (o === 'broadcast-fails' && req.broadcast) throw new ServiceError('mocked: the chain refused the claim', 502, 'mock_broadcast_failed');
      return {
        proof: 'mock-proof',
        pub_key_hash_sha256: '00'.repeat(32),
        message_text: claimMessageText(req.chain_id, req.bitcoin_address, req.claimer_address, req.referrer_address),
        tx_hash: req.broadcast ? MOCK_TX_HASH : undefined,
      };
    },
    async broadcast(_cfg: Config, msg: ClaimMsg): Promise<BroadcastResponse> {
      await wait();
      if (outcome() === 'broadcast-fails') throw new ServiceError('mocked: the chain refused the claim', 502, 'mock_broadcast_failed');
      return { tx_hash: MOCK_TX_HASH, broadcaster: 'mock', destination: msg.claimer, claimable_utxos: msg.utxos };
    },
  };
}
