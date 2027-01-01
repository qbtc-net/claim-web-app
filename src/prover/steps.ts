// The steps of proving in the browser, as the user sees them, and how far along
// the whole job is.

/**
 * In order. `weight` is the share of the time a step takes on a fast laptop,
 * in no unit. The ids from "witness" to "check" are the ones the prover
 * reports (prover/src/prover.rs).
 */
export const steps = [
  { id: 'start', title: 'Starting the prover', weight: 1 },
  { id: 'download', title: 'Downloading the proving key', weight: 30 },
  { id: 'warm-up', title: 'Warming up your browser', weight: 12 },
  { id: 'prepare', title: 'Preparing the circuit', weight: 18 },
  { id: 'witness', title: 'Checking your signature', weight: 3 },
  { id: 'commit to wires', title: 'Hiding your signature and public key', weight: 8 },
  { id: 'permutation', title: 'Connecting the circuit', weight: 4 },
  { id: 'interpolate', title: 'Building the polynomials', weight: 4 },
  { id: 'quotient', title: 'Computing the proof', weight: 9 },
  { id: 'commit to quotient', title: 'Sealing the proof', weight: 4 },
  { id: 'open', title: 'Finishing the proof', weight: 5 },
  { id: 'check', title: 'Verifying the proof', weight: 2 },
] as const;

export type StepId = (typeof steps)[number]['id'];

const total = steps.reduce((n, s) => n + s.weight, 0);

/** How much of the whole job is done, 0 to 1, when `done` (0 to 1) of step `id` is. */
export function overallProgress(id: StepId, done: number): number {
  const i = steps.findIndex((s) => s.id === id);
  const before = steps.slice(0, i).reduce((n, s) => n + s.weight, 0);
  return (before + steps[i].weight * Math.min(1, Math.max(0, done))) / total;
}

/**
 * A guess at how much of a step is done when the step cannot tell: it moves
 * quickly at first, then ever slower, and never gets to the end.
 */
export function estimateDone(id: StepId, elapsedMs: number): number {
  const expectedMs = steps.find((s) => s.id === id)!.weight * 400;
  return 0.95 * (1 - Math.exp(-elapsedMs / expectedMs));
}
