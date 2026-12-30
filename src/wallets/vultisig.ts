// The Vultisig extension. One vault holds both sides of a claim: the Bitcoin
// key that signs it and, when the vault has a post-quantum (ML-DSA) key, the
// qbtc address that receives it.
//
// The extension connects a site to one vault at a time, for every chain.
// Choosing another vault for the qbtc address therefore also changes the vault
// that would sign, which signWithVultisig checks for.
import type { SigningWallet } from './types';

interface VultisigChainProvider {
  request(req: { method: string; params: unknown[] }): Promise<unknown>;
}

interface VultisigBitcoinProvider extends VultisigChainProvider {
  /** Returns a base64 BIP-137 signature. Missing in versions that cannot sign Bitcoin messages. */
  signMessage?(message: string, type?: 'ecdsa' | 'bip137'): Promise<string>;
}

declare global {
  interface Window {
    vultisig?: {
      bitcoin?: VultisigBitcoinProvider;
      qbtc?: VultisigChainProvider;
      ethereum?: VultisigChainProvider;
    };
  }
}

/** EIP-1193 code the extension uses when the chosen vault has no address for the chain. */
const UNAUTHORIZED = 4100;

/** The first address a provider returns. get_accounts never opens a popup, request_accounts may. */
async function account(provider: VultisigChainProvider, method: 'get_accounts' | 'request_accounts'): Promise<string | undefined> {
  const accounts = await provider.request({ method, params: [] });
  return Array.isArray(accounts) && typeof accounts[0] === 'string' && accounts[0] !== '' ? accounts[0] : undefined;
}

export const vultisigInstalled = () => !!window.vultisig?.bitcoin;

/** True when the extension can give a qbtc address, which older versions could do before they could sign. */
export const vultisigHasQbtc = () => !!window.vultisig?.qbtc;

/**
 * The qbtc address of the connected vault, without opening a popup. Undefined
 * when the vault has none, or when no vault is connected.
 */
export async function connectedQbtcAddress(): Promise<string | undefined> {
  const qbtc = window.vultisig?.qbtc;
  return qbtc && account(qbtc, 'get_accounts');
}

/**
 * Asks Vultisig for a qbtc address. The extension lets the user choose a vault
 * unless the connected one already has an address. Undefined means the chosen
 * vault has none; a closed popup and other failures throw.
 */
export async function requestQbtcAddress(): Promise<string | undefined> {
  const { qbtc, bitcoin } = window.vultisig ?? {};
  if (!qbtc) throw new Error('this version of the extension does not support qbtc. Update it, then reload this page.');
  try {
    return await account(qbtc, 'request_accounts');
  } catch (e) {
    if ((e as { code?: unknown } | null)?.code !== UNAUTHORIZED) throw e;
    // The same code means "no vault at all". A connected vault has a Bitcoin address.
    if (bitcoin && (await account(bitcoin, 'get_accounts'))) return undefined;
    throw new Error('the extension gave no access to a vault. Open Vultisig and check that it has one.');
  }
}

/** Ends the site's session, so the next request_accounts lets the user choose a vault. */
async function disconnectVultisig(): Promise<void> {
  // Despite the name and the provider, this covers every chain, not just Ethereum.
  await window.vultisig?.ethereum?.request({ method: 'wallet_revokePermissions', params: [{ eth_accounts: {} }] });
}

/**
 * Signs with the vault that holds the address. If the site is connected to
 * another vault, it disconnects first, so the extension asks which one to use:
 * a signature from the wrong vault would only fail after every device signed.
 */
async function signWithVultisig(address: string, message: string): Promise<string> {
  const bitcoin = window.vultisig?.bitcoin;
  if (!bitcoin?.signMessage) throw new Error('the extension is no longer available. Reload this page.');
  let current = await account(bitcoin, 'request_accounts');
  if (current !== address) {
    await disconnectVultisig();
    current = await account(bitcoin, 'request_accounts');
  }
  if (current !== address) {
    throw new Error(`the connected vault has the address ${current ?? '(none)'}, not ${address}. Sign again and choose the vault that holds your bitcoin.`);
  }
  return bitcoin.signMessage(message, 'ecdsa');
}

export async function connectVultisig(): Promise<SigningWallet> {
  const bitcoin = window.vultisig!.bitcoin!;
  if (!bitcoin.signMessage) {
    throw new Error('this version of the extension cannot sign Bitcoin messages. Update it, then reload this page.');
  }
  const address = await account(bitcoin, 'request_accounts');
  if (!address) throw new Error('the vault has no Bitcoin address.');
  return {
    name: 'Vultisig',
    addresses: [{ address }],
    sign: signWithVultisig,
    qbtcAddress: connectedQbtcAddress,
    disconnect: disconnectVultisig,
    confirmHint: 'Confirm in the Vultisig extension, and on your other devices if this is a Secure Vault. If it asks you to connect, choose the vault that holds this Bitcoin address.',
  };
}
