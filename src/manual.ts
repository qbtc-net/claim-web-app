// The "make the proof yourself" method: the zkprover command, and the check of
// the claim file it writes.
import type { ClaimMsg, UtxoRef } from './api';
import type { ClaimSession } from './session';

const PROOF_BYTES = 584;

/** The zkprover command that makes this claim. Every value is an address, a hash, a number or base64. */
export function zkproverCommand(s: ClaimSession): string {
  return [
    'zkprover prove',
    `--chain-id ${s.chainId}`,
    `--bitcoin-address ${s.address}`,
    `--claimer ${s.destination}`,
    s.referrer && `--referrer ${s.referrer}`,
    ...s.utxos.map((u) => `--utxo ${u.txid}:${u.vout}`),
    `--signature '${s.signature}'`,
    '--setup-dir ./zk-setup',
    '--output claim.json',
  ].filter(Boolean).join(' \\\n  ');
}

const outputs = (utxos: UtxoRef[]) => utxos.map((u) => `${u.txid}:${u.vout}`).sort().join();

/**
 * Reads the claim file and checks that it is for the claim on this page, so a
 * mix-up is caught here and not by the chain.
 */
export function parseClaim(text: string, s: ClaimSession, pubKeyHash: string): { ok: true; claim: ClaimMsg } | { ok: false; reason: string } {
  const no = (reason: string) => ({ ok: false as const, reason });
  let c: Partial<ClaimMsg> | null;
  try {
    c = JSON.parse(text) as Partial<ClaimMsg> | null;
  } catch {
    return no('This is not a claim file: it is not valid JSON.');
  }
  if (!c || typeof c !== 'object' || typeof c.proof !== 'string' || !Array.isArray(c.utxos)) {
    return no('This is not a claim file. Paste everything zkprover wrote to claim.json.');
  }
  if (c.bitcoin_address !== s.address) return no('The claim file is for another Bitcoin address.');
  if (c.claimer !== s.destination) return no('The claim file sends the QBTC to another address.');
  if ((c.referrer ?? '') !== s.referrer) return no('The claim file has another referrer.');
  const utxos = c.utxos.map((u) => ({ txid: String(u?.txid), vout: Number(u?.vout ?? 0) }));
  if (outputs(utxos) !== outputs(s.utxos)) return no('The claim file lists other outputs.');
  const proof = c.proof.toLowerCase();
  if (!/^[0-9a-f]*$/.test(proof) || proof.length !== PROOF_BYTES * 2) return no('The proof in the claim file is incomplete.');
  if (c.pub_key_hash_sha256?.toLowerCase() !== pubKeyHash) return no('The claim file was made with another public key.');
  return {
    ok: true,
    claim: { claimer: s.destination, bitcoin_address: s.address, utxos: s.utxos, proof, pub_key_hash_sha256: pubKeyHash, referrer: s.referrer || undefined },
  };
}
