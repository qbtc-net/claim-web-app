import qrcode from 'qrcode-generator';
import type { ReferralPool } from './api';

/** A shareable link for a validated address, without the visitor's own referral or session parameters. */
export function referralLink(pageUrl: string, address: string): string {
  const url = new URL(pageUrl);
  url.search = '';
  url.hash = '';
  url.searchParams.set('ref', address);
  return url.href;
}

/** Render the exact share URL as a downloadable QR image, with a four-module quiet zone. */
export function referralQrPng(url: string): string {
  const qr = qrcode(0, 'M');
  qr.addData(url);
  qr.make();

  const cellSize = 8;
  const margin = 4 * cellSize;
  const canvas = document.createElement('canvas');
  canvas.width = canvas.height = qr.getModuleCount() * cellSize + 2 * margin;
  const ctx = canvas.getContext('2d');
  if (!ctx) throw new Error('Could not render referral QR code.');
  ctx.fillStyle = 'white';
  ctx.fillRect(0, 0, canvas.width, canvas.height);
  ctx.translate(margin, margin);
  qr.renderTo2dContext(ctx, cellSize);
  return canvas.toDataURL('image/png');
}

export function referralRewardText(pool?: ReferralPool): string {
  if (!pool) return 'Referral rewards are paid in QBTC from the referral pool. The current rate is unavailable.';
  if (pool.referrerRewardBps === 0) return 'The network currently offers no referrer reward.';
  const rate = pool.referrerRewardBps / 100;
  return `Earn up to ${rate}% of each referred claim in QBTC, subject to the referral pool balance.${pool.balance === 0n ? ' The pool is currently empty.' : ''}`;
}
