import { secp256k1 } from '@noble/curves/secp256k1.js';
import { ripemd160 } from '@noble/hashes/legacy.js';
import { sha256 } from '@noble/hashes/sha2.js';
import { base64, bech32 } from '@scure/base';
import { afterEach, describe, expect, it, vi } from 'vitest';
import { bitcoinSignedMessageDigest, checkBtcAddress, checkSignature, claimMessageText } from '../claim';
import { connectVultisig, connectedQbtcAddress, requestQbtcAddress, vultisigHasQbtc, vultisigInstalled } from './vultisig';

const DEST = 'qbtc1w938gcedvdkxz6td94mk2c3dv3jhxaqplu3uw3';

interface Vault {
  btc: string;
  secretKey: Uint8Array;
  qbtc?: string;
}

function vault(qbtc?: string): Vault {
  const secretKey = secp256k1.utils.randomSecretKey();
  const hash160 = ripemd160(sha256(secp256k1.getPublicKey(secretKey, true)));
  return { btc: bech32.encode('bc', [0, ...bech32.toWords(hash160)]), secretKey, qbtc };
}

const rpcError = (code: number, message: string) => Object.assign(new Error(message), { code });

/**
 * Behaves like the extension's providers: one connected vault for all chains,
 * and a popup only when that vault has no address for the chain. picks is what
 * the user chooses in each popup, 'close' being the window's X.
 */
function installExtension(picks: (Vault | 'close')[] = [], opts: { canSign?: boolean } = {}) {
  let connected: Vault | undefined;
  const popups = vi.fn();
  const provider = (addressOf: (v: Vault) => string | undefined) => ({
    async request({ method }: { method: string }) {
      const current = connected && addressOf(connected);
      if (method === 'get_accounts') return current ? [current] : [];
      if (method !== 'request_accounts') throw new Error(`unexpected ${method}`);
      if (current) return [current];
      popups();
      const pick = picks.shift();
      if (!pick) throw rpcError(4100, 'Unauthorized');
      if (pick === 'close') throw rpcError(4001, 'User rejected the request');
      connected = pick;
      const address = addressOf(pick);
      if (!address) throw rpcError(4100, 'Unauthorized');
      return [address];
    },
  });
  const signMessage = vi.fn(async (message: string, _type?: string) => {
    const sig = secp256k1.sign(bitcoinSignedMessageDigest(message), connected!.secretKey, { prehash: false, format: 'recovered' });
    // The extension uses the P2WPKH header, 39 + recovery id.
    return base64.encode(Uint8Array.of(39 + sig[0], ...sig.subarray(1)));
  });
  const vultisig = {
    bitcoin: { ...provider((v) => v.btc), ...(opts.canSign === false ? {} : { signMessage }) },
    qbtc: provider((v) => v.qbtc),
    ethereum: {
      async request({ method }: { method: string }) {
        if (method !== 'wallet_revokePermissions') throw new Error(`unexpected ${method}`);
        connected = undefined;
      },
    },
  };
  vi.stubGlobal('window', { vultisig });
  return { popups, signMessage };
}

afterEach(() => vi.unstubAllGlobals());

describe('detection', () => {
  it('sees the extension only when it is there', () => {
    vi.stubGlobal('window', {});
    expect(vultisigInstalled()).toBe(false);
    expect(vultisigHasQbtc()).toBe(false);
    installExtension();
    expect(vultisigInstalled()).toBe(true);
    expect(vultisigHasQbtc()).toBe(true);
  });
});

describe('connectVultisig', () => {
  it('reads both addresses of the vault with one popup', async () => {
    const v = vault(DEST);
    const { popups } = installExtension([v]);
    const wallet = await connectVultisig();
    expect(wallet.addresses).toEqual([{ address: v.btc }]);
    expect(await wallet.qbtcAddress!()).toBe(DEST);
    expect(popups).toHaveBeenCalledOnce();
  });

  it('finds no qbtc address in a vault without an ML-DSA key, and opens no popup for it', async () => {
    const { popups } = installExtension([vault()]);
    const wallet = await connectVultisig();
    expect(await wallet.qbtcAddress!()).toBeUndefined();
    expect(popups).toHaveBeenCalledOnce();
  });

  it('refuses a version that cannot sign, before asking to connect', async () => {
    const { popups } = installExtension([vault()], { canSign: false });
    await expect(connectVultisig()).rejects.toThrow('cannot sign Bitcoin messages');
    expect(popups).not.toHaveBeenCalled();
  });

  it('offers the choice of vault again after disconnecting', async () => {
    const first = vault();
    const second = vault(DEST);
    const { popups } = installExtension([first, second]);
    const wallet = await connectVultisig();
    // Still connected: the same vault again, without a popup.
    expect((await connectVultisig()).addresses[0].address).toBe(first.btc);
    expect(popups).toHaveBeenCalledOnce();
    await wallet.disconnect!();
    expect((await connectVultisig()).addresses[0].address).toBe(second.btc);
    expect(popups).toHaveBeenCalledTimes(2);
  });

  it('passes on a closed popup', async () => {
    installExtension(['close']);
    await expect(connectVultisig()).rejects.toThrow('User rejected');
  });
});

describe('signing', () => {
  it('returns a signature the page accepts, for both recovery ids', async () => {
    for (let i = 0; i < 8; i++) {
      const v = vault(DEST);
      const { signMessage } = installExtension([v]);
      const wallet = await connectVultisig();
      const message = claimMessageText('qbtc-1', v.btc, DEST);
      const addr = checkBtcAddress(v.btc);
      if (!addr.ok) throw new Error(addr.reason);
      expect(checkSignature(await wallet.sign(v.btc, message), message, addr.hash160)).toMatchObject({ ok: true });
      expect(signMessage).toHaveBeenCalledWith(message, 'ecdsa');
    }
  });

  it('asks for the Bitcoin vault again after another vault gave the qbtc address', async () => {
    const holder = vault();
    const receiver = vault(DEST);
    const { popups } = installExtension([holder, receiver, holder]);
    const wallet = await connectVultisig();
    expect(await requestQbtcAddress()).toBe(DEST);
    const message = claimMessageText('qbtc-1', holder.btc, DEST);
    const addr = checkBtcAddress(holder.btc);
    if (!addr.ok) throw new Error(addr.reason);
    expect(checkSignature(await wallet.sign(holder.btc, message), message, addr.hash160).ok).toBe(true);
    expect(popups).toHaveBeenCalledTimes(3);
  });

  it('does not sign with the wrong vault', async () => {
    const holder = vault();
    const other = vault(DEST);
    const { signMessage } = installExtension([holder, other, other]);
    const wallet = await connectVultisig();
    await requestQbtcAddress();
    await expect(wallet.sign(holder.btc, 'x')).rejects.toThrow('choose the vault that holds your bitcoin');
    expect(signMessage).not.toHaveBeenCalled();
  });
});

describe('requestQbtcAddress', () => {
  it('connects on its own, for users who sign with another wallet', async () => {
    installExtension([vault(DEST)]);
    expect(await connectedQbtcAddress()).toBeUndefined();
    expect(await requestQbtcAddress()).toBe(DEST);
    expect(await connectedQbtcAddress()).toBe(DEST);
  });

  it('works in a version that cannot sign yet', async () => {
    installExtension([vault(DEST)], { canSign: false });
    expect(await requestQbtcAddress()).toBe(DEST);
  });

  it('tells a vault without a qbtc address from other failures', async () => {
    installExtension([vault()]);
    expect(await requestQbtcAddress()).toBeUndefined();
    installExtension(['close']);
    await expect(requestQbtcAddress()).rejects.toThrow('User rejected');
    installExtension([]);
    await expect(requestQbtcAddress()).rejects.toThrow('no access to a vault');
  });
});
