// Derivation paths shared by the Ledger and Trezor integrations.
export type ScriptKind = 'p2wpkh' | 'p2pkh';

export const scriptKinds: { id: ScriptKind; label: string; purpose: number }[] = [
  { id: 'p2wpkh', label: 'Native SegWit (bc1q…)', purpose: 84 },
  { id: 'p2pkh', label: 'Legacy (1…)', purpose: 44 },
];

export interface HdPath {
  path: string;
  label: string;
}

/** Receive and change paths to scan for one account: m/purpose'/0'/account'/{0,1}/i. */
export function scanPaths(kind: ScriptKind, account: number, receive: number, change: number): HdPath[] {
  const purpose = scriptKinds.find((k) => k.id === kind)!.purpose;
  const base = `m/${purpose}'/0'/${account}'`;
  const out: HdPath[] = [];
  for (let i = 0; i < receive; i++) out.push({ path: `${base}/0/${i}`, label: `receive #${i}` });
  for (let i = 0; i < change; i++) out.push({ path: `${base}/1/${i}`, label: `change #${i}` });
  return out;
}
