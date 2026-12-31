import type { ReferralPool } from './api';

/** A shareable link for a validated address, without the visitor's own referral or session parameters. */
export function referralLink(pageUrl: string, address: string): string {
  const url = new URL(pageUrl);
  url.search = '';
  url.hash = '';
  url.searchParams.set('ref', address);
  return url.href;
}

export function referralRewardText(pool?: ReferralPool): string {
  if (!pool) return 'Referral rewards are paid in QBTC from the referral pool. The current rate is unavailable.';
  if (pool.referrerRewardBps === 0) return 'The network currently offers no referrer reward.';
  const rate = pool.referrerRewardBps / 100;
  return `Earn up to ${rate}% of each referred claim in QBTC, subject to the referral pool balance.${pool.balance === 0n ? ' The pool is currently empty.' : ''}`;
}
