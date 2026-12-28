// Trezor through Trezor Connect (popup at connect.trezor.io). Works with
// Trezor Suite / Bridge or WebUSB.
import TrezorConnect from '@trezor/connect-web';
import { type ScriptKind, scanPaths } from './hardware';
import type { SigningWallet } from './types';

let initialised: Promise<void> | undefined;

function init(email: string): Promise<void> {
  initialised ??= TrezorConnect.init({
    manifest: { appName: 'qbtc claim', appUrl: window.location.origin, email },
  }).catch((e: unknown) => {
    initialised = undefined;
    throw e;
  });
  return initialised;
}

function unwrap<T>(r: { success: true; payload: T } | { success: false; error: { message: string } }): T {
  if (!r.success) throw new Error(r.error.message);
  return r.payload;
}

export async function connectTrezor(email: string, kind: ScriptKind, account: number): Promise<SigningWallet> {
  await init(email);
  const paths = scanPaths(kind, account, 10, 5);
  const results = unwrap(
    await TrezorConnect.getAddress({ bundle: paths.map((p) => ({ path: p.path, coin: 'btc' as const, showOnTrezor: false })) }),
  );
  const byAddress = new Map<string, string>();
  const addresses = results.map((r, i) => {
    byAddress.set(r.address, paths[i].path);
    return { address: r.address, label: `${paths[i].label} · ${paths[i].path}` };
  });
  return {
    name: 'Trezor',
    addresses,
    async sign(address, message) {
      const path = byAddress.get(address);
      if (!path) throw new Error('This address was not derived from the connected Trezor.');
      return unwrap(await TrezorConnect.signMessage({ path, message, coin: 'btc' })).signature;
    },
    confirmHint: 'Follow the Trezor Connect popup and confirm the message on your Trezor.',
  };
}
