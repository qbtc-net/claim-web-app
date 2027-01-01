// What step 5 needs from steps 1 to 4. Step 5 is a page of its own
// (prove.html): proving uses threads, which browsers allow only on a page
// isolated from other sites, and isolation would break the wallet pages that
// steps 1 to 4 open. The claim is handed over in sessionStorage, which stays in
// this tab and ends with it.
import type { UtxoRef } from './api';

export interface ClaimSession {
  chainId: string;
  address: string;
  utxos: UtxoRef[];
  /** Total entitlement in sats, as a decimal string. */
  total: string;
  destination: string;
  referrer: string;
  /** Base64 BIP-137 signature, already checked against the address. */
  signature: string;
  /** Claims were not open when the outputs were checked. */
  claimsDisabled: boolean;
  /** Dev mode: an output is fake, so nothing may reach the proof-service. */
  mocked: boolean;
}

const KEY = 'qbtc-claim';

export function saveSession(s: ClaimSession): void {
  sessionStorage.setItem(KEY, JSON.stringify(s));
}

export function loadSession(): ClaimSession | undefined {
  try {
    return (JSON.parse(sessionStorage.getItem(KEY) ?? 'null') as ClaimSession | null) ?? undefined;
  } catch {
    return undefined;
  }
}

export function clearSession(): void {
  sessionStorage.removeItem(KEY);
}
