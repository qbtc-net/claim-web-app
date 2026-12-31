import { bech32, hex } from '@scure/base';
import { describe, expect, it } from 'vitest';
import type { UtxoStatus } from './api';
import {
  MAX_UTXOS_PER_CLAIM,
  bitcoinSignedMessageDigest,
  canSkipOutputSelection,
  checkBtcAddress,
  checkQbtcAddress,
  checkSignature,
  claimMessageText,
  extractSignature,
  formatBtc,
  ledgerSignatureToBase64,
} from './claim';

// Generated with the Go x/qbtc/zk package (ClaimMessageText,
// BitcoinSignedMessageDigest, btcec SignCompact), and checked there with
// ParseBIP137Signature and CheckPubKeyOwnsAddress, all from one key.
const DEST = 'qbtc1w938gcedvdkxz6td94mk2c3dv3jhxaqplu3uw3';
const REFERRER = 'qbtc1w938gcedvdkxz6td94mk2c3dwfjkvusz3l8xvh';
const P2PKH = '1EmAqBwEnJn9YEPHMi2woBxrs8S7syYt6a';
const P2WPKH = 'bc1qjm6zf4fzxmjf860t6qqhuqc5pys3ccrrn0mejg';
const GO_DEST = 'qbtc1qqqsyqcyq5rqwzqfpg9scrgwpugpzysnzs23v9a';
const fixtures = [
  {
    address: P2PKH,
    referrer: '',
    message: `qbtc-claim-v1|qbtc-1|${P2PKH}|${GO_DEST}`,
    digest: '4df57583ee7d21a996e89a78f6af7fe56cc38f72e3e04f25afb56b44848aeda4',
    signature: 'IF2zSwjkN0vZdy9E8I2CokpdJqbm0tn0JouJRzRzRV6kNOkH92IHZlQPYhtx3mh2BIpwTKajB0K5xy37jOGQDKM=',
  },
  {
    address: P2WPKH,
    referrer: '',
    message: `qbtc-claim-v1|qbtc-1|${P2WPKH}|${GO_DEST}`,
    digest: '0ef323999a7e0ee0fc6f2f51edef0af866b5b551f1bb50edfad096571bbca197',
    signature: 'KGnnLeSDHYNnzTR/LoYpi32wuBqoWMaaGlIHYDYZ8ZlbHMUkAvrD59LwPjGgTDC+NQ6ahqqUlE2DegpOCQ2h2Iw=',
  },
  {
    address: P2WPKH,
    referrer: 'qbtc1zzzz',
    message: `qbtc-claim-v1|qbtc-1|${P2WPKH}|${GO_DEST}|qbtc1zzzz`,
    digest: 'c0fc59c7463dc84303e18aca4ab535d3757e69377aa14da5c2e876c3fc4b8230',
    signature: '',
  },
];

describe('claim message', () => {
  it.each(fixtures)('matches the Go text and digest for $address $referrer', (f) => {
    const text = claimMessageText('qbtc-1', f.address, GO_DEST, f.referrer);
    expect(text).toBe(f.message);
    expect(hex.encode(bitcoinSignedMessageDigest(text))).toBe(f.digest);
  });

  it('uses a 3-byte varint for long messages', () => {
    // 253+ byte text switches the length prefix to 0xfd LL HH; just check it hashes.
    expect(bitcoinSignedMessageDigest('x'.repeat(300))).toHaveLength(32);
  });
});

describe('checkBtcAddress', () => {
  it('accepts P2PKH and P2WPKH', () => {
    expect(checkBtcAddress(P2PKH)).toMatchObject({ ok: true, kind: 'p2pkh', address: P2PKH });
    expect(checkBtcAddress(P2WPKH)).toMatchObject({ ok: true, kind: 'p2wpkh', address: P2WPKH });
  });
  it('canonicalises upper-case bech32', () => {
    expect(checkBtcAddress(P2WPKH.toUpperCase())).toMatchObject({ ok: true, address: P2WPKH });
  });
  it.each([
    ['3J98t1WpEZ73CNmQviecrnyiWrnqRhWNLy', /start.*3/],
    ['bc1qrp33g0q5c5txsp9arysrx4k6zdkfs4nce4xj0gdcccefvpysxf3qccfmv3', /P2WSH/],
    ['bc1p5d7rjq7g6rdk2yhzks9smlaqtedr4dekq08ge8ztwac72sfr9rusxg3297', /Taproot/],
    ['tb1qw508d6qejxtdg4y5r3zarvary0c5xw7kxpjzsx', /testnet/],
    ['mipcBbFg9gMiCh81Kj8tqqdgoZub1ZJRfn', /testnet/],
    ['1EmAqBwEnJn9YEPHMi2woBxrs8S7syYt6b', /not a valid/],
    ['bc1qjm6zf4fzxmjf860t6qqhuqc5pys3ccrrn0mejh', /checksum/],
  ])('rejects %s', (addr, reason) => {
    const r = checkBtcAddress(addr);
    expect(r.ok).toBe(false);
    if (!r.ok) expect(r.reason).toMatch(reason);
  });
});

describe('checkQbtcAddress', () => {
  it('accepts a canonical address', () => {
    expect(checkQbtcAddress(DEST, 'qbtc')).toEqual({ ok: true, address: DEST });
    expect(checkQbtcAddress(DEST.toUpperCase(), 'qbtc')).toEqual({ ok: true, address: DEST });
  });
  it('rejects a bad checksum, a wrong prefix and mixed case', () => {
    expect(checkQbtcAddress(GO_DEST, 'qbtc').ok).toBe(false);
    expect(checkQbtcAddress(DEST, 'qtbtc').ok).toBe(false);
    expect(checkQbtcAddress('Qbtc1w938gcedvdkxz6td94mk2c3dv3jhxaqplu3uw3', 'qbtc').ok).toBe(false);
    expect(checkQbtcAddress(REFERRER, 'qbtc').ok).toBe(true);
  });
  it('rejects a valid checksum with invalid bech32 padding', () => {
    const malformed = bech32.encode('qbtc', [...bech32.toWords(new Uint8Array(20)), 1]);
    expect(checkQbtcAddress(malformed, 'qbtc').ok).toBe(false);
  });
});

describe('checkSignature', () => {
  it.each(fixtures.filter((f) => f.signature))('accepts the Go signature for $address', (f) => {
    const addr = checkBtcAddress(f.address);
    if (!addr.ok) throw new Error('fixture address');
    expect(checkSignature(f.signature, f.message, addr.hash160)).toMatchObject({ ok: true, signature: f.signature });
  });

  it('rejects a signature for another message', () => {
    const [f] = fixtures;
    const addr = checkBtcAddress(f.address);
    if (!addr.ok) throw new Error('fixture address');
    const r = checkSignature(f.signature, f.message + 'x', addr.hash160);
    expect(r.ok).toBe(false);
  });

  it('explains a BIP-322 signature', () => {
    const r = checkSignature('AkcwRAIgZRfIY3p7/DoVTty6YZbWS71bc5Vct9p9Fia83eRmw2QCICK/ENGfwLtptFluMGs2KsqoNSk89pO7F29zJLUx9a/sASECx/EgAxlkQpQ9hYjgGu6EBCPMVPwVIVJqO4XCsMvViHI=', 'x', new Uint8Array(20));
    expect(r.ok).toBe(false);
    if (!r.ok) expect(r.reason).toMatch(/BIP-322/);
  });

  it('rejects an uncompressed-key header', () => {
    const sig = hex.decode('1b' + '11'.repeat(64));
    const r = checkSignature(btoa(String.fromCharCode(...sig)), 'x', new Uint8Array(20));
    expect(r.ok).toBe(false);
    if (!r.ok) expect(r.reason).toMatch(/uncompressed/);
  });
});

describe('extractSignature', () => {
  it('returns a bare signature without whitespace', () => {
    expect(extractSignature('  abc\n def= ')).toBe('abcdef=');
  });
  it('reads an armored block with an address line', () => {
    const block = [
      '-----BEGIN BITCOIN SIGNED MESSAGE-----',
      'qbtc-claim-v1|qbtc-1|bc1q…|qbtc1…',
      '-----BEGIN BITCOIN SIGNATURE-----',
      P2WPKH,
      '',
      'KGnnLeSDHYNnzTR/LoYpi32wuBqoWMaaGlIHYDYZ8ZlbHMUkAvrD59LwPjGgTDC+NQ6ahqqUlE2DegpOCQ2h2Iw=',
      '-----END BITCOIN SIGNATURE-----',
    ].join('\n');
    expect(extractSignature(block)).toBe(fixtures[1].signature);
  });
});

describe('ledgerSignatureToBase64', () => {
  it('rebuilds the Go P2PKH signature from v, r, s', () => {
    const raw = hex.encode(Uint8Array.from(atob(fixtures[0].signature), (c) => c.charCodeAt(0)));
    const v = parseInt(raw.slice(0, 2), 16) - 31;
    // Ledger strips leading zero bytes; the converter must pad them back.
    const r = raw.slice(2, 66).replace(/^(00)+/, '');
    const s = '00' + raw.slice(66);
    expect(ledgerSignatureToBase64(v, r, s)).toBe(fixtures[0].signature);
  });
});

describe('formatBtc', () => {
  it('formats satoshis', () => {
    expect(formatBtc(123456789n)).toBe('1.23456789');
    expect(formatBtc(5000)).toBe('0.00005000');
  });
});

describe('canSkipOutputSelection', () => {
  const claimable: UtxoStatus = { state: 'claimable', entitled: 1000n };
  const waiting: UtxoStatus = { state: 'waiting', entitled: 1000n, blocksRemaining: 3 };
  const many = (n: number) => Array.from({ length: n }, () => claimable);

  it('skips when everything claimable fits in one claim', () => {
    expect(canSkipOutputSelection([claimable], false)).toBe(true);
    expect(canSkipOutputSelection(many(MAX_UTXOS_PER_CLAIM), false)).toBe(true);
  });

  it('skips when other outputs are not claimable, since there is still nothing to choose', () => {
    expect(canSkipOutputSelection([claimable, waiting, { state: 'claimed' }, { state: 'not-indexed' }], false)).toBe(true);
  });

  it('shows the table when there is nothing to claim', () => {
    expect(canSkipOutputSelection([], false)).toBe(false);
    expect(canSkipOutputSelection([waiting, { state: 'claimed' }], false)).toBe(false);
  });

  it('shows the table when the claimable outputs do not fit in one claim', () => {
    expect(canSkipOutputSelection(many(MAX_UTXOS_PER_CLAIM + 1), false)).toBe(false);
  });

  it('shows the table when claims are not open, so the warning is seen', () => {
    expect(canSkipOutputSelection([claimable], true)).toBe(false);
  });

  it('shows the table when a check failed or is missing, since a claimable output may be hidden behind it', () => {
    expect(canSkipOutputSelection([claimable, { state: 'error', message: 'timed out' }], false)).toBe(false);
    expect(canSkipOutputSelection([claimable, undefined], false)).toBe(false);
  });
});
