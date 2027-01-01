// DOM helpers shared by the two pages.
import { ServiceError } from './api';

export type Child = Node | string | false | null | undefined;
type Attrs = Record<string, string | boolean | number | EventListener | undefined>;

export function h<K extends keyof HTMLElementTagNameMap>(tag: K, attrs: Attrs = {}, ...children: Child[]): HTMLElementTagNameMap[K] {
  const el = document.createElement(tag);
  for (const [k, v] of Object.entries(attrs)) {
    if (v === undefined || v === false) continue;
    if (k.startsWith('on') && typeof v === 'function') el.addEventListener(k.slice(2), v);
    else if (k === 'class') el.className = String(v);
    else if (k === 'value') (el as HTMLInputElement).value = String(v);
    else if (k === 'checked' || k === 'disabled') (el as HTMLInputElement)[k] = Boolean(v);
    else el.setAttribute(k, v === true ? '' : String(v));
  }
  for (const c of children) if (c) el.append(c);
  return el;
}

export const $ = (id: string) => document.getElementById(id)!;

export function errorText(e: unknown): string {
  if (e instanceof ServiceError) return [e.message, e.code && `(${e.code})`, e.details && `: ${e.details}`].filter(Boolean).join(' ');
  if (e instanceof Error) return e.message;
  return String(e);
}

export const note = (kind: 'info' | 'warn' | 'error' | 'ok', ...children: Child[]) => h('div', { class: `note ${kind}` }, ...children);

/** Detail a step can do without on screen, folded behind "Learn more". */
export const more = (...children: Child[]) => h('details', { class: 'more' }, h('summary', {}, 'Learn more'), h('p', {}, ...children));

/** A button that copies the text of `el`. */
export function copyButton(el: HTMLElement): HTMLButtonElement {
  const button = h('button', {
    class: 'small',
    onclick: async () => {
      try {
        // navigator.clipboard exists only on HTTPS or localhost.
        await navigator.clipboard.writeText(el.textContent ?? '');
        button.textContent = 'Copied';
      } catch {
        window.getSelection()?.selectAllChildren(el);
        button.textContent = 'Selected: press Ctrl+C';
      }
      setTimeout(() => (button.textContent = 'Copy'), 2500);
    },
  }, 'Copy');
  return button;
}
