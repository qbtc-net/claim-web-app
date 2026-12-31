import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest';
import { checkBtcAddress, checkSignature, claimMessageText } from '../claim';

const connect = vi.hoisted(() => ({ init: vi.fn(), getAddress: vi.fn(), signMessage: vi.fn() }));
vi.mock('@trezor/connect-web', () => ({ default: connect }));

const EMAIL = 'dev@qbtc.net';
const DEST = 'qbtc1qqqsyqcyq5rqwzqfpg9scrgwpugpzysnzs23v9a';

// Signatures from the same Go fixtures as claim.test.ts. Trezor Connect is
// mocked here so address selection and signature checking need no device.
const fixtures = [
  {
    kind: 'p2pkh', purpose: 44, address: '1EmAqBwEnJn9YEPHMi2woBxrs8S7syYt6a',
    signature: 'IF2zSwjkN0vZdy9E8I2CokpdJqbm0tn0JouJRzRzRV6kNOkH92IHZlQPYhtx3mh2BIpwTKajB0K5xy37jOGQDKM=',
  },
  {
    kind: 'p2wpkh', purpose: 84, address: 'bc1qjm6zf4fzxmjf860t6qqhuqc5pys3ccrrn0mejg',
    signature: 'KGnnLeSDHYNnzTR/LoYpi32wuBqoWMaaGlIHYDYZ8ZlbHMUkAvrD59LwPjGgTDC+NQ6ahqqUlE2DegpOCQ2h2Iw=',
  },
] as const;

beforeEach(() => {
  vi.resetModules();
  vi.resetAllMocks();
  vi.stubGlobal('window', { location: { origin: 'https://claim.qbtc.net' } });
  connect.init.mockResolvedValue(undefined);
});

afterEach(() => vi.unstubAllGlobals());

describe('connectTrezor', () => {
  it.each(fixtures)('scans and signs with a $kind address', async ({ kind, purpose, address, signature }) => {
    const results = Array.from({ length: 15 }, (_, i) => ({ address: i === 12 ? address : `mock-address-${i}` }));
    connect.getAddress.mockResolvedValue({ success: true, payload: results });
    connect.signMessage.mockResolvedValue({ success: true, payload: { address, signature } });

    const { connectTrezor } = await import('./trezor');
    const wallet = await connectTrezor(EMAIL, kind, 1);
    expect(connect.init).toHaveBeenCalledWith({
      manifest: { appName: 'qbtc claim', appUrl: 'https://claim.qbtc.net', email: EMAIL },
    });

    const base = `m/${purpose}'/0'/1'`;
    const paths = [
      ...Array.from({ length: 10 }, (_, i) => `${base}/0/${i}`),
      ...Array.from({ length: 5 }, (_, i) => `${base}/1/${i}`),
    ];
    expect(connect.getAddress).toHaveBeenCalledWith({ bundle: paths.map((path) => ({ path, coin: 'btc', showOnTrezor: false })) });
    expect(wallet.addresses).toHaveLength(15);
    expect(wallet.addresses[12]).toEqual({ address, label: `change #2 · ${base}/1/2` });

    const btc = checkBtcAddress(wallet.addresses[12].address);
    if (!btc.ok) throw new Error(btc.reason);
    expect(btc.kind).toBe(kind);
    const message = claimMessageText('qbtc-1', btc.address, DEST);
    const signed = await wallet.sign(btc.address, message);
    expect(connect.signMessage).toHaveBeenCalledWith({ path: `${base}/1/2`, message, coin: 'btc' });
    expect(checkSignature(signed, message, btc.hash160)).toMatchObject({ ok: true });
  });
});
