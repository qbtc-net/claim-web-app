// Pure helpers for the claim flow. They mirror the Go code the chain and the
// proof-service run, so the page can catch a mistake before the user waits
// for a proof:
//   - claimMessageText          x/qbtc/zk/message.go ClaimMessageText
//   - bitcoinSignedMessageDigest x/qbtc/zk/message.go BitcoinSignedMessageDigest
//   - parseSignature            x/qbtc/zk/bip137.go ParseBIP137Signature
import { secp256k1 } from '@noble/curves/secp256k1.js';
import { ripemd160 } from '@noble/hashes/legacy.js';
import { sha256 } from '@noble/hashes/sha2.js';
import { base64, bech32, bech32m, createBase58check, hex } from '@scure/base';
import type { UtxoStatus } from './api';

export const CLAIM_MESSAGE_VERSION = 'qbtc-claim-v1';
export const MAX_UTXOS_PER_CLAIM = 50;

const base58check = createBase58check(sha256);

// ---------------------------------------------------------------------------
// Bitcoin addresses

export type BtcAddressKind = 'p2pkh' | 'p2wpkh';

export type BtcAddressCheck =
  | { ok: true; address: string; kind: BtcAddressKind; hash160: Uint8Array }
  | { ok: false; reason: string };

/**
 * Classifies a Bitcoin address. Only mainnet P2PKH (1…) and P2WPKH (short
 * bc1q…) can be claimed. The returned address is the canonical spelling the
 * chain stores (bech32 lower case), which is what the claim message must name.
 */
export function checkBtcAddress(input: string): BtcAddressCheck {
  const raw = input.trim();
  if (raw === '') return { ok: false, reason: 'Enter a Bitcoin address.' };

  if (/^(bc1|tb1|bcrt1)/i.test(raw)) {
    const address = raw.toLowerCase();
    if (raw !== address && raw !== raw.toUpperCase()) {
      return { ok: false, reason: 'This bech32 address mixes upper and lower case, so it is not valid.' };
    }
    if (!address.startsWith('bc1')) {
      return { ok: false, reason: 'This is a testnet address. Only mainnet Bitcoin can be claimed.' };
    }
    let words: number[];
    try {
      words = bech32.decode(address as `${string}1${string}`).words;
    } catch {
      try {
        bech32m.decode(address as `${string}1${string}`);
        return {
          ok: false,
          reason: 'Taproot addresses (bc1p…) cannot claim yet. Only 1… and short bc1q… addresses are eligible.',
        };
      } catch {
        return { ok: false, reason: 'This is not a valid Bitcoin address (bad checksum).' };
      }
    }
    const version = words[0];
    const program = bech32.fromWords(words.slice(1));
    if (version === 0 && program.length === 20) {
      return { ok: true, address, kind: 'p2wpkh', hash160: program };
    }
    if (version === 0 && program.length === 32) {
      return {
        ok: false,
        reason: 'This is a script address (long bc1q…, P2WSH), usually multisig. It cannot claim yet.',
      };
    }
    return { ok: false, reason: 'This address type cannot claim. Only 1… and short bc1q… addresses are eligible.' };
  }

  let payload: Uint8Array;
  try {
    payload = base58check.decode(raw);
  } catch {
    return { ok: false, reason: 'This is not a valid Bitcoin address.' };
  }
  if (payload.length !== 21) return { ok: false, reason: 'This is not a valid Bitcoin address.' };
  switch (payload[0]) {
    case 0x00:
      return { ok: true, address: raw, kind: 'p2pkh', hash160: payload.slice(1) };
    case 0x05:
      return {
        ok: false,
        reason:
          'Addresses starting with 3 (P2SH: multisig or wrapped SegWit) cannot claim yet. Use a 1… or short bc1q… address.',
      };
    case 0x6f:
    case 0xc4:
      return { ok: false, reason: 'This is a testnet address. Only mainnet Bitcoin can be claimed.' };
    default:
      return { ok: false, reason: 'This is not a valid Bitcoin address.' };
  }
}

// ---------------------------------------------------------------------------
// qbtc addresses

/**
 * Checks a qbtc bech32 address and returns its canonical (lower-case) form,
 * which is what the chain compares against.
 */
export function checkQbtcAddress(input: string, prefix: string): { ok: true; address: string } | { ok: false; reason: string } {
  const raw = input.trim();
  if (raw === '') return { ok: false, reason: 'Enter a qbtc address.' };
  if (raw !== raw.toLowerCase() && raw !== raw.toUpperCase()) {
    return { ok: false, reason: 'This address mixes upper and lower case, so it is not valid.' };
  }
  const address = raw.toLowerCase();
  let decoded: { prefix: string; words: number[] };
  try {
    decoded = bech32.decode(address as `${string}1${string}`, 120);
  } catch {
    return { ok: false, reason: `This is not a valid ${prefix} address (bad checksum).` };
  }
  if (decoded.prefix !== prefix) {
    return { ok: false, reason: `A qbtc address starts with "${prefix}1".` };
  }
  const len = bech32.fromWords(decoded.words).length;
  if (len !== 20 && len !== 32) return { ok: false, reason: 'This address has the wrong length.' };
  return { ok: true, address };
}

// ---------------------------------------------------------------------------
// Output selection

/**
 * True when step 2 leaves the user nothing to decide and nothing they must
 * read first, so the page can select every claimable output and move on:
 * every output was checked without an error, at least one is claimable, all
 * claimable ones fit in one claim, and claims are open on the network.
 */
export function canSkipOutputSelection(statuses: (UtxoStatus | undefined)[], claimsDisabled: boolean): boolean {
  if (claimsDisabled) return false;
  if (statuses.some((s) => !s || s.state === 'error')) return false;
  const claimable = statuses.filter((s) => s?.state === 'claimable').length;
  return claimable > 0 && claimable <= MAX_UTXOS_PER_CLAIM;
}

// ---------------------------------------------------------------------------
// Claim message

/** The exact text the user signs: qbtc-claim-v1|<chain-id>|<btc address>|<destination>[|<referrer>]. */
export function claimMessageText(chainId: string, bitcoinAddress: string, destination: string, referrer = ''): string {
  const fields = [CLAIM_MESSAGE_VERSION, chainId, bitcoinAddress, destination];
  if (referrer !== '') fields.push(referrer);
  return fields.join('|');
}

function varint(n: number): Uint8Array {
  if (n < 0xfd) return Uint8Array.of(n);
  if (n <= 0xffff) return Uint8Array.of(0xfd, n & 0xff, n >> 8);
  return Uint8Array.of(0xfe, n & 0xff, (n >> 8) & 0xff, (n >> 16) & 0xff, (n >>> 24) & 0xff);
}

function varstr(s: string): Uint8Array {
  const bytes = new TextEncoder().encode(s);
  return concat(varint(bytes.length), bytes);
}

function concat(...parts: Uint8Array[]): Uint8Array {
  const out = new Uint8Array(parts.reduce((n, p) => n + p.length, 0));
  let off = 0;
  for (const p of parts) {
    out.set(p, off);
    off += p.length;
  }
  return out;
}

/** BIP-137 digest: SHA256d(varstr("Bitcoin Signed Message:\n") || varstr(text)). */
export function bitcoinSignedMessageDigest(text: string): Uint8Array {
  return sha256(sha256(concat(varstr('Bitcoin Signed Message:\n'), varstr(text))));
}

// ---------------------------------------------------------------------------
// Signatures

export type SignatureCheck = { ok: true; signature: string; pubKeyHash160: Uint8Array } | { ok: false; reason: string };

const ARMOR_BEGIN = /-----BEGIN BITCOIN SIGNED MESSAGE-----/;
const ARMOR_SIG = /-----BEGIN (?:BITCOIN )?SIGNATURE-----\s*([\s\S]*?)\s*-----END (?:BITCOIN )?SIGNATURE-----/;

/**
 * Extracts the base64 signature from what a user pasted: a bare signature, or
 * an armored block (Electrum, Sparrow, Coldcard), where the signature is the
 * last line before END, after an optional address line.
 */
export function extractSignature(pasted: string): string {
  const text = pasted.trim();
  if (!ARMOR_BEGIN.test(text)) return text.replace(/\s+/g, '');
  const m = ARMOR_SIG.exec(text);
  if (!m) return '';
  const lines = m[1].split(/\r?\n/).map((l) => l.trim()).filter(Boolean);
  return lines.length ? lines[lines.length - 1] : '';
}

/** The public key that made a 65-byte BIP-137 signature of a message. */
function recoverKey(sig: Uint8Array, messageText: string) {
  const recovered = concat(Uint8Array.of((sig[0] - 27) & 3), sig.slice(1, 65));
  return secp256k1.Point.fromBytes(secp256k1.recoverPublicKey(recovered, bitcoinSignedMessageDigest(messageText), { prehash: false }));
}

/**
 * Checks a base64 signature the way the proof-service will, and recovers the
 * signing key to confirm it belongs to the address, so a wrong signature is
 * caught in the browser instead of after waiting for a proving slot.
 */
export function checkSignature(signatureB64: string, messageText: string, expectedHash160: Uint8Array): SignatureCheck {
  let sig: Uint8Array;
  try {
    sig = base64.decode(signatureB64);
  } catch {
    return { ok: false, reason: 'The signature is not valid base64.' };
  }
  if (sig.length !== 65) {
    return {
      ok: false,
      reason:
        `The signature is ${sig.length} bytes, not the 65 of a standard ("legacy" / BIP-137) message signature. ` +
        'Your wallet probably signed with BIP-322. Choose the ECDSA, "Standard" or "Legacy" signing format and sign again.',
    };
  }
  const header = sig[0];
  if (header < 27 || header > 42) {
    return { ok: false, reason: `The signature header byte ${header} is not a BIP-137 header (27–42).` };
  }
  if (header < 31) {
    return {
      ok: false,
      reason: 'This signature was made with an uncompressed public key. Only addresses from a compressed key can claim.',
    };
  }
  let compressed: Uint8Array;
  try {
    compressed = recoverKey(sig, messageText).toBytes(true);
  } catch {
    return { ok: false, reason: 'No public key can be recovered from this signature for this message.' };
  }
  const h160 = ripemd160(sha256(compressed));
  if (hex.encode(h160) !== hex.encode(expectedHash160)) {
    return {
      ok: false,
      reason:
        'This signature was not made by the key of this address, or not for exactly this message. ' +
        'Check that your wallet signed with the same address and that the message was copied in full.',
    };
  }
  return { ok: true, signature: base64.encode(sig), pubKeyHash160: h160 };
}

/** What the proof is made from, as the prover reads it (prover/src/claim.rs): 32-byte hex fields. All but the hash are secret. */
export interface ClaimWitness {
  message_hash: string;
  signature_r: string;
  signature_s: string;
  public_key_x: string;
  public_key_y: string;
}

/** The prover's input for a signature that checkSignature accepted, and the public key hash the claim names. */
export function claimWitness(signatureB64: string, messageText: string): { witness: ClaimWitness; pubKeyHash: string } {
  const sig = base64.decode(signatureB64);
  const key = recoverKey(sig, messageText);
  const xy = key.toBytes(false);
  return {
    witness: {
      message_hash: hex.encode(bitcoinSignedMessageDigest(messageText)),
      signature_r: hex.encode(sig.slice(1, 33)),
      signature_s: hex.encode(sig.slice(33, 65)),
      public_key_x: hex.encode(xy.slice(1, 33)),
      public_key_y: hex.encode(xy.slice(33, 65)),
    },
    pubKeyHash: hex.encode(sha256(key.toBytes(true))),
  };
}

/** Converts a Ledger signMessage result {v, r, s} to a compressed-key BIP-137 base64 signature. */
export function ledgerSignatureToBase64(v: number, r: string, s: string): string {
  const pad = (x: string) => {
    const stripped = x.replace(/^(00)+/, '');
    if (stripped.length > 64) throw new Error('Ledger returned an invalid signature');
    return stripped.padStart(64, '0');
  };
  return base64.encode(concat(Uint8Array.of(31 + v), hex.decode(pad(r)), hex.decode(pad(s))));
}

// ---------------------------------------------------------------------------
// Formatting

export function formatBtc(sats: bigint | number): string {
  const v = BigInt(sats);
  const whole = v / 100_000_000n;
  const frac = (v % 100_000_000n).toString().padStart(8, '0');
  return `${whole.toLocaleString('en-US')}.${frac}`;
}
