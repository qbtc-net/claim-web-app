// Messages between the page and the proving worker.
import type { ClaimWitness } from '../claim';
import type { StepId } from './steps';

export interface ProveJob {
  /** Folder of the prover builds, and the key next to them. */
  base: string;
  key: { sha256: string; bytes: number };
  witness: ClaimWitness;
}

export type WorkerMessage =
  | { type: 'step'; id: StepId; title?: string }
  /** How far the current step is, 0 to 1, with a few words on it. */
  | { type: 'progress'; done: number; detail: string }
  | { type: 'done'; proof: Uint8Array }
  | { type: 'error'; message: string };
