// Starts the proving worker and reports what it does.
import { PROVER_KEY } from '../../server/prover-key-hash.mjs';
import type { ClaimWitness } from '../claim';
import type { ProveJob, WorkerMessage } from './protocol';

export const proverKeyMegabytes = Math.round(PROVER_KEY.bytes / 1e6);

/**
 * Makes the proof on this device. The witness goes to a worker of this page and
 * nowhere else. Aborting stops it at once.
 */
export function proveOnDevice(
  witness: ClaimWitness,
  onMessage: (m: Extract<WorkerMessage, { type: 'step' | 'progress' }>) => void,
  signal: AbortSignal,
): Promise<Uint8Array> {
  return new Promise<Uint8Array>((resolve, reject) => {
    const worker = new Worker(new URL('./worker.ts', import.meta.url), { type: 'module' });
    const finish = (settle: () => void) => {
      // also stops its threads, and gives the memory back
      worker.terminate();
      signal.removeEventListener('abort', abort);
      settle();
    };
    const abort = () => finish(() => reject(new DOMException('Cancelled', 'AbortError')));
    signal.addEventListener('abort', abort);
    worker.onmessage = (e: MessageEvent<WorkerMessage>) => {
      const m = e.data;
      if (m.type === 'done') finish(() => resolve(m.proof));
      else if (m.type === 'error') finish(() => reject(new Error(m.message)));
      else onMessage(m);
    };
    worker.onerror = (e) => finish(() => reject(new Error(e.message || 'The prover could not be started.')));
    worker.postMessage({
      base: new URL('prover/', document.baseURI).href,
      key: { sha256: PROVER_KEY.sha256, bytes: PROVER_KEY.bytes },
      witness,
    } satisfies ProveJob);
  });
}
