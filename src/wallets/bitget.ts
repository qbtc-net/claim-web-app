import { ripemd160 } from '@noble/hashes/legacy.js';
import { sha256 } from '@noble/hashes/sha2.js';
import { hex } from '@scure/base';
import { checkBtcAddress, checkSignature } from '../claim';
import type { SigningWallet } from './types';

interface BitgetIdentity {
  address?: string;
  addressType?: string;
  publicKey?: string;
}

interface BitgetBitcoinProvider {
  isBitKeep?: boolean;
  requestAccounts(): Promise<string[]>;
  getAccounts(): Promise<string[]>;
  getPublicKey(): Promise<string>;
  request(method: string, params: unknown): Promise<unknown>;
  currentIdentity?: BitgetIdentity;
}

declare global {
  interface Window {
    bitkeep?: { unisat?: BitgetBitcoinProvider };
  }
}

/** First receive address of Bitget's default account, for each claimable type. */
const SIGNING_PATH = {
  p2wpkh: "m/84'/0'/0'/0/0",
  p2pkh: "m/44'/0'/0'/0/0",
} as const;

export function bitgetInstalled(): boolean {
  return Boolean(bitcoinProvider());
}

function bitcoinProvider(): BitgetBitcoinProvider | undefined {
  const provider = window.bitkeep?.unisat;
  if (
    provider?.isBitKeep &&
    typeof provider.requestAccounts === 'function' &&
    typeof provider.getAccounts === 'function' &&
    typeof provider.getPublicKey === 'function' &&
    typeof provider.request === 'function'
  ) {
    return provider;
  }
  return undefined;
}

async function walletRequest<T>(request: () => Promise<T>): Promise<T> {
  try {
    return await request();
  } catch (error) {
    if (error && typeof error === 'object' && 'message' in error && typeof error.message === 'string') {
      throw new Error(error.message, { cause: error });
    }
    throw error;
  }
}

function publicKeyHash160(publicKeyHex: string): Uint8Array {
  if (!/^(02|03)[0-9a-f]{64}$/i.test(publicKeyHex)) {
    throw new Error('Bitget did not return a compressed public key for the connected address.');
  }
  return ripemd160(sha256(hex.decode(publicKeyHex)));
}

function sameBytes(a: Uint8Array, b: Uint8Array): boolean {
  return a.length === b.length && a.every((byte, i) => byte === b[i]);
}

function addressLabel(address: string): string | undefined {
  const checked = checkBtcAddress(address);
  if (checked.ok) return checked.kind === 'p2wpkh' ? 'Native SegWit' : 'Legacy';
  if (address.toLowerCase().startsWith('bc1p')) return 'Taproot';
  return undefined;
}

/**
 * Bitget exposes the selected Bitcoin address and that address's public key.
 * A claimable address is kept only when the public key hashes to it, because
 * the later signature has to recover the same key.
 */
async function readSignableAccounts(provider: BitgetBitcoinProvider): Promise<{ address: string; publicKey: string; label?: string }[]> {
  const requested = await walletRequest(() => provider.requestAccounts());
  const current = await walletRequest(() => provider.getAccounts());
  const listed = [...new Set([...(Array.isArray(current) ? current : []), ...(Array.isArray(requested) ? requested : [])])];
  if (listed.length === 0) throw new Error('Bitget did not return a Bitcoin address.');

  const publicKey = (await walletRequest(() => provider.getPublicKey())).toLowerCase();
  const keyHash = publicKeyHash160(publicKey);

  const accounts = listed.flatMap((address) => {
    if (typeof address !== 'string' || !address) return [];
    const checked = checkBtcAddress(address);
    const label = addressLabel(address);
    if (!checked.ok) return [{ address, publicKey, label }];
    if (!sameBytes(checked.hash160, keyHash)) return [];
    return [{ address: checked.address, publicKey, label }];
  });

  if (accounts.length === 0) {
    throw new Error('Bitget returned a Bitcoin address that does not match the connected public key.');
  }
  return accounts;
}

export async function connectBitgetWallet(): Promise<SigningWallet> {
  const provider = bitcoinProvider();
  if (!provider) throw new Error('Bitget Wallet’s Bitcoin provider is unavailable. Install or update the extension and reload this page.');

  const accounts = await readSignableAccounts(provider);
  const byAddress = new Map(accounts.map((account) => [account.address, account]));

  return {
    name: 'Bitget Wallet',
    addresses: accounts.map((account) => ({ address: account.address, label: account.label })),
    confirmHint: 'Confirm the Bitcoin message signature in Bitget Wallet.',
    async sign(address, message) {
      const selected = checkBtcAddress(address);
      if (!selected.ok) throw new Error(selected.reason);
      const offered = byAddress.get(selected.address);
      if (!offered) throw new Error('Bitget did not offer this Bitcoin address. Connect the wallet again.');

      const current = await readSignableAccounts(provider);
      const stillOffered = current.find((account) => account.address === selected.address && account.publicKey === offered.publicKey);
      if (!stillOffered) throw new Error('Bitget is no longer on this Bitcoin address. Connect the wallet again.');

      // Public signMessage ignores the selected address and signs with the
      // default Taproot key. The path selects the key for this address.
      const signature = await walletRequest(() =>
        provider.request('dappsSignMessage', {
          message,
          __type: 'ecdsa',
          address: selected.address,
          path: SIGNING_PATH[selected.kind],
        }),
      );
      if (typeof signature !== 'string') throw new Error('Bitget did not return a signature string.');

      const checked = checkSignature(signature, message, selected.hash160);
      if (!checked.ok) {
        throw new Error(`${checked.reason} In Bitget, select the first Native SegWit or Legacy address of the account and connect again.`);
      }
      if (hex.encode(checked.pubKeyHash160) !== hex.encode(publicKeyHash160(offered.publicKey))) {
        throw new Error('Bitget signed with a different key than the connected address.');
      }
      return checked.signature;
    },
  };
}
