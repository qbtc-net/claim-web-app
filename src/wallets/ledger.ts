// Ledger over WebHID (Chrome, Edge, Brave, Opera). Needs the Bitcoin app open.
import Btc from '@ledgerhq/hw-app-btc';
import TransportWebHID from '@ledgerhq/hw-transport-webhid';
import { ledgerSignatureToBase64 } from '../claim';
import { type HdPath, type ScriptKind, scanPaths } from './hardware';
import type { SigningWallet } from './types';

export const ledgerSupported = () => typeof navigator !== 'undefined' && 'hid' in navigator;

export async function connectLedger(kind: ScriptKind, account: number, onProgress: (done: number, total: number) => void): Promise<SigningWallet> {
  const transport = await TransportWebHID.create();
  const btc = new Btc({ transport, currency: 'bitcoin' });
  const paths: HdPath[] = scanPaths(kind, account, 10, 5);
  const byAddress = new Map<string, string>();
  const addresses: SigningWallet['addresses'] = [];
  try {
    for (const [i, p] of paths.entries()) {
      const { bitcoinAddress } = await btc.getWalletPublicKey(p.path.slice(2), { format: kind === 'p2wpkh' ? 'bech32' : 'legacy' });
      byAddress.set(bitcoinAddress, p.path);
      addresses.push({ address: bitcoinAddress, label: `${p.label} · ${p.path}` });
      onProgress(i + 1, paths.length);
    }
  } catch (e) {
    await transport.close();
    throw e;
  }
  return {
    name: 'Ledger',
    addresses,
    async sign(address, message) {
      const path = byAddress.get(address);
      if (!path) throw new Error('This address was not derived from the connected Ledger.');
      const msgHex = Array.from(new TextEncoder().encode(message), (b) => b.toString(16).padStart(2, '0')).join('');
      const { v, r, s } = await btc.signMessage(path.slice(2), msgHex);
      return ledgerSignatureToBase64(v, r, s);
    },
    confirmHint: 'Review the message on your Ledger and approve “Sign message”.',
  };
}
