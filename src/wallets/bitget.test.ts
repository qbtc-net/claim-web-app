import { secp256k1 } from '@noble/curves/secp256k1.js';
import { base64, hex } from '@scure/base';
import { afterEach, describe, expect, it, vi } from 'vitest';
import { bitcoinSignedMessageDigest, checkBtcAddress, checkSignature, claimMessageText } from '../claim';
import { bitgetInstalled, connectBitgetWallet } from './bitget';
import { extensions } from './extension';

const legacy = '1EmAqBwEnJn9YEPHMi2woBxrs8S7syYt6a';
const segwit = 'bc1qjm6zf4fzxmjf860t6qqhuqc5pys3ccrrn0mejg';
const taproot = 'bc1p9h4cgdm8jsz6r44t7xvk97rfmsdehgxlqys0hv2lxqcqtgsx6dxsprqptp';
const destination = 'qbtc1qqqsyqcyq5rqwzqfpg9scrgwpugpzysnzs23v9a';
const message = (address: string) => claimMessageText('qbtc-1', address, destination, '');

const fixtures = [
  { address: legacy, signature: 'IF2zSwjkN0vZdy9E8I2CokpdJqbm0tn0JouJRzRzRV6kNOkH92IHZlQPYhtx3mh2BIpwTKajB0K5xy37jOGQDKM=' },
  { address: segwit, signature: 'KGnnLeSDHYNnzTR/LoYpi32wuBqoWMaaGlIHYDYZ8ZlbHMUkAvrD59LwPjGgTDC+NQ6ahqqUlE2DegpOCQ2h2Iw=' },
];

function publicKeyOf(signature: string, text: string): string {
  const raw = base64.decode(signature);
  const recovery = (raw[0] - 27) & 3;
  const recovered = Uint8Array.of(recovery, ...raw.subarray(1));
  return hex.encode(secp256k1.recoverPublicKey(recovered, bitcoinSignedMessageDigest(text), { prehash: false }));
}

function install(address = segwit, signature = fixtures[1].signature, publicKey = publicKeyOf(signature, message(address))) {
  const requestAccounts = vi.fn(async () => [address]);
  const getAccounts = vi.fn(async () => [address]);
  const getPublicKey = vi.fn(async () => publicKey);
  const request = vi.fn(async () => signature);
  const unisat = {
    isBitKeep: true,
    requestAccounts,
    getAccounts,
    getPublicKey,
    request,
    signMessage: vi.fn(),
    currentIdentity: { address, publicKey },
  };
  vi.stubGlobal('window', { bitkeep: { unisat }, unisat });
  return { requestAccounts, getAccounts, getPublicKey, request, publicKey };
}

afterEach(() => vi.unstubAllGlobals());

describe('Bitget Wallet browser extension', () => {
  it('detects Bitget and does not treat its UniSat-compatible provider as UniSat', () => {
    vi.stubGlobal('window', {});
    expect(bitgetInstalled()).toBe(false);
    vi.stubGlobal('window', { unisat: { requestAccounts: vi.fn(), signMessage: vi.fn() } });
    expect(bitgetInstalled()).toBe(false);
    expect(extensions.find((extension) => extension.id === 'unisat')?.installed()).toBe(true);

    install();
    expect(bitgetInstalled()).toBe(true);
    expect(extensions.find((extension) => extension.id === 'bitget')?.installed()).toBe(true);
    expect(extensions.find((extension) => extension.id === 'unisat')?.installed()).toBe(false);
  });

  it('lists Bitget with the production browser wallets', () => {
    expect(extensions.some((extension) => extension.id === 'bitget')).toBe(true);
  });

  it('keeps the connected address only when its public key matches', async () => {
    const { requestAccounts, getAccounts, getPublicKey, request } = install();
    const wallet = await connectBitgetWallet();
    expect(wallet.addresses).toEqual([{ address: segwit, label: 'Native SegWit' }]);
    expect(requestAccounts).toHaveBeenCalledOnce();
    expect(getAccounts).toHaveBeenCalledOnce();
    expect(getPublicKey).toHaveBeenCalledOnce();
    expect(request).not.toHaveBeenCalled();
  });

  it('drops a claimable address whose public key belongs to another address', async () => {
    install(segwit, fixtures[1].signature, '03ca9463b7a61cf2acb540858b73ca8a6ecde722999b8d278afefbf553da799a07');
    await expect(connectBitgetWallet()).rejects.toThrow('does not match the connected public key');
  });

  it('still returns a Taproot address so the page can refuse it', async () => {
    install(taproot, fixtures[1].signature, '03ca9463b7a61cf2acb540858b73ca8a6ecde722999b8d278afefbf553da799a07');
    const wallet = await connectBitgetWallet();
    expect(wallet.addresses).toEqual([{ address: taproot, label: 'Taproot' }]);
    expect(checkBtcAddress(taproot).ok).toBe(false);
  });

  it.each(fixtures)('signs $address with the matching derivation path and checks the key', async ({ address, signature }) => {
    const { request } = install(address, signature);
    const wallet = await connectBitgetWallet();
    expect(await wallet.sign(address, message(address))).toBe(signature);
    expect(request).toHaveBeenCalledExactlyOnceWith('dappsSignMessage', {
      message: message(address),
      __type: 'ecdsa',
      address,
      path: address.startsWith('bc1q') ? "m/84'/0'/0'/0/0" : "m/44'/0'/0'/0/0",
    });
    const checked = checkBtcAddress(address);
    expect(checked.ok && checkSignature(signature, message(address), checked.hash160).ok).toBe(true);
  });

  it('refuses to sign an address Bitget did not offer', async () => {
    const { request } = install();
    const wallet = await connectBitgetWallet();
    await expect(wallet.sign(legacy, message(legacy))).rejects.toThrow('did not offer this Bitcoin address');
    expect(request).not.toHaveBeenCalled();
  });

  it('rejects a signature made by another key', async () => {
    const { request } = install();
    request.mockResolvedValueOnce(fixtures[0].signature);
    const wallet = await connectBitgetWallet();
    await expect(wallet.sign(segwit, message(segwit))).rejects.toThrow('first Native SegWit or Legacy address');
  });
});
