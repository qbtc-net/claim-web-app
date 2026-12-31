// Browser-extension wallets that sign BIP-137 ("ECDSA") messages.
// Each talks to the provider object the extension injects into the page.
import type { SigningWallet } from './types';
import { bitgetInstalled, connectBitgetWallet } from './bitget';

interface UnisatProvider {
  isBitKeep?: boolean;
  requestAccounts(): Promise<string[]>;
  signMessage(message: string, type?: 'ecdsa' | 'bip322-simple'): Promise<string>;
}

interface OkxBitcoinProvider {
  connect(): Promise<{ address: string; publicKey: string }>;
  signMessage(message: string, type?: 'ecdsa' | 'bip322-simple'): Promise<string>;
}

interface XverseRpcResponse<T> {
  result?: T;
  error?: { code?: number; message?: string };
}

interface XverseProvider {
  request(method: string, params: unknown): Promise<XverseRpcResponse<unknown>>;
}

declare global {
  interface Window {
    unisat?: UnisatProvider;
    okxwallet?: { bitcoin?: OkxBitcoinProvider };
    XverseProviders?: { BitcoinProvider?: XverseProvider };
  }
}

export interface ExtensionInfo {
  id: 'unisat' | 'okx' | 'xverse' | 'bitget';
  name: string;
  installUrl: string;
  installed: () => boolean;
  connect: () => Promise<SigningWallet>;
  note?: string;
}

const confirmHint = 'Confirm the signature request in the extension popup.';

async function xverseCall<T>(method: string, params: unknown): Promise<T> {
  const provider = window.XverseProviders?.BitcoinProvider;
  if (!provider) throw new Error('Xverse is not installed');
  const res = (await provider.request(method, params)) as XverseRpcResponse<T>;
  if (res.error || res.result === undefined) throw new Error(res.error?.message ?? `Xverse ${method} failed`);
  return res.result;
}

export const extensions: ExtensionInfo[] = [
  {
    id: 'unisat',
    name: 'UniSat',
    installUrl: 'https://unisat.io/download',
    // Bitget replaces window.unisat with its own provider. That provider signs
    // Bitcoin messages with the default Taproot key, so UniSat is offered only
    // when the injected object is not Bitget.
    installed: () => !!window.unisat && !window.unisat.isBitKeep,
    async connect() {
      const unisat = window.unisat!;
      const accounts = await unisat.requestAccounts();
      return {
        name: 'UniSat',
        addresses: accounts.map((address) => ({ address })),
        // UniSat signs with the active account; the page checks the key afterwards.
        sign: (_address, message) => unisat.signMessage(message, 'ecdsa'),
        confirmHint,
      };
    },
    note: 'Set the address type to Native SegWit (P2WPKH) or Legacy (P2PKH) in UniSat settings.',
  },
  {
    id: 'okx',
    name: 'OKX Wallet',
    installUrl: 'https://www.okx.com/web3',
    installed: () => !!window.okxwallet?.bitcoin,
    async connect() {
      const okx = window.okxwallet!.bitcoin!;
      const { address } = await okx.connect();
      return {
        name: 'OKX Wallet',
        addresses: [{ address }],
        sign: (_address, message) => okx.signMessage(message, 'ecdsa'),
        confirmHint,
      };
    },
    note: 'Choose a Native SegWit or Legacy Bitcoin address in OKX Wallet.',
  },
  {
    id: 'xverse',
    name: 'Xverse',
    installUrl: 'https://www.xverse.app/download',
    installed: () => !!window.XverseProviders?.BitcoinProvider,
    async connect() {
      const { addresses } = await xverseCall<{ addresses: { address: string; purpose: string; addressType: string }[] }>(
        'getAddresses',
        { purposes: ['payment', 'ordinals'], message: 'Choose the address to claim QBTC for.' },
      );
      return {
        name: 'Xverse',
        addresses: addresses.map((a) => ({ address: a.address, label: `${a.purpose} · ${a.addressType}` })),
        async sign(address, message) {
          const r = await xverseCall<{ signature: string }>('signMessage', { address, message, protocol: 'ECDSA' });
          return r.signature;
        },
        confirmHint,
      };
    },
    note: 'Xverse’s default payment address starts with 3 and cannot claim. Switch it to Native SegWit in Xverse settings.',
  },
  {
    id: 'bitget',
    name: 'Bitget Wallet',
    installUrl: 'https://web3.bitget.com/',
    installed: bitgetInstalled,
    connect: connectBitgetWallet,
    note: 'Switch Bitget to a Native SegWit or Legacy address. Taproot cannot claim.',
  },
];
