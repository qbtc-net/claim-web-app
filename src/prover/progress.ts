// The progress circle: how far the proof is, the step it is at, and the time.
import { h } from '../dom';
import { type StepId, estimateDone, overallProgress, steps } from './steps';

const SVG = 'http://www.w3.org/2000/svg';
const RADIUS = 34;
const LENGTH = 2 * Math.PI * RADIUS;

function circle(cls: string): SVGCircleElement {
  const c = document.createElementNS(SVG, 'circle');
  for (const [k, v] of Object.entries({ class: cls, cx: 40, cy: 40, r: RADIUS })) c.setAttribute(k, String(v));
  return c;
}

export interface ProgressCircle {
  el: HTMLElement;
  /** A step of the proof. Fills the circle as the steps pass. */
  step(id: StepId, title?: string): void;
  /** How far the current step is, 0 to 1, if it can tell. */
  progress(done: number, detail: string): void;
  /** Work with no known length: the circle only turns. */
  wait(title: string, detail?: string): void;
  /** Stops the clock. Call it when the work has ended, well or not. */
  stop(): void;
}

export function progressCircle(): ProgressCircle {
  const arc = circle('arc');
  arc.style.strokeDasharray = String(LENGTH);
  const svg = document.createElementNS(SVG, 'svg');
  svg.setAttribute('viewBox', '0 0 80 80');
  svg.setAttribute('aria-hidden', 'true');
  svg.append(circle('track'), arc);
  const percent = h('span', { class: 'percent' });
  // Screen readers hear each step once, and can ask for the percentage.
  const ring = h('div', { class: 'ring', role: 'progressbar', 'aria-label': 'Claim progress', 'aria-valuemin': 0, 'aria-valuemax': 100 });
  ring.append(svg, percent);
  const title = h('strong', { role: 'status' });
  const detail = h('span', { class: 'meta' });
  const clock = h('span', { class: 'meta' });
  const el = h('div', { class: 'proving' }, ring, h('div', { class: 'text' }, title, detail, clock));

  const started = performance.now();
  let current: { id: StepId; since: number; done?: number } | undefined;
  let shown = 0;

  function draw() {
    const now = performance.now();
    clock.textContent = `${Math.round((now - started) / 1000)} s`;
    if (!current) return;
    // never goes back, whatever a guess said before
    shown = Math.max(shown, overallProgress(current.id, current.done ?? estimateDone(current.id, now - current.since)));
    const p = Math.floor(shown * 100);
    arc.style.strokeDashoffset = String(LENGTH * (1 - shown));
    percent.textContent = `${p}%`;
    ring.setAttribute('aria-valuenow', String(p));
  }
  const timer = setInterval(draw, 200);

  return {
    el,
    step(id, name) {
      const i = steps.findIndex((s) => s.id === id);
      if (i < 0) return;
      current = { id, since: performance.now() };
      ring.classList.remove('turning');
      title.textContent = name ?? steps[i].title;
      detail.textContent = `Step ${i + 1} of ${steps.length}`;
      draw();
    },
    progress(done, text) {
      if (!current) return;
      current.done = done;
      detail.textContent = text;
    },
    wait(name, text = '') {
      current = undefined;
      ring.classList.add('turning');
      ring.removeAttribute('aria-valuenow');
      percent.textContent = '';
      arc.style.strokeDashoffset = String(LENGTH * 0.75);
      title.textContent = name;
      detail.textContent = text;
      draw();
    },
    stop() {
      clearInterval(timer);
    },
  };
}
