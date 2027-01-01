// Can this browser make the proof? It needs threads, SIMD, and about 2.3 GB of
// memory while proving.
import { PROVER_KEY } from '../../server/prover-key-hash.mjs';

/** What support depends on, as an argument so that it can be tested. */
export interface Device {
  mobile: boolean;
  /** GB, rounded down by the browser. Only Chromium tells. */
  memory?: number;
  isolated: boolean;
  simd: boolean;
}

// A module with one function that uses i8x16.splat.
const SIMD_MODULE = Uint8Array.of(0, 97, 115, 109, 1, 0, 0, 0, 1, 5, 1, 96, 0, 1, 123, 3, 2, 1, 0, 10, 10, 1, 8, 0, 65, 0, 253, 15, 253, 98, 11);

export function thisDevice(): Device {
  const nav = navigator as Navigator & { deviceMemory?: number; userAgentData?: { mobile: boolean } };
  // An iPad calls itself a Mac, but no Mac has a touch screen.
  const iPad = /Macintosh/.test(nav.userAgent) && nav.maxTouchPoints > 1;
  return {
    mobile: nav.userAgentData?.mobile || iPad || /Android|iPhone|iPad|Mobile/.test(nav.userAgent),
    memory: nav.deviceMemory,
    isolated: globalThis.crossOriginIsolated === true,
    simd: typeof WebAssembly === 'object' && WebAssembly.validate(SIMD_MODULE),
  };
}

/** Why this device cannot prove a claim for this chain, or undefined if it can. */
export function whyUnsupported(chainId: string, d: Device): string | undefined {
  if (chainId !== PROVER_KEY.chainId) return `This page has the proving key of ${PROVER_KEY.chainId} only, not of ${chainId}.`;
  if (d.mobile) return 'Phones and tablets do not give a page enough memory. Open this page on a computer.';
  if (d.memory !== undefined && d.memory < 4) return `This computer has too little memory (about ${d.memory} GB).`;
  if (!d.simd) return 'This browser is too old. Update it, or use a current Chrome, Edge or Firefox.';
  if (!d.isolated) return 'This page was opened without the isolation that proving needs. Whoever hosts it must send the headers for prove.html that the README lists.';
  return undefined;
}
