import { describe, expect, it } from 'vitest';
import { referralLink, referralRewardText } from './referral';

const address = 'qbtc1w938gcedvdkxz6td94mk2c3dv3jhxaqplu3uw3';

describe('referralLink', () => {
  it('shares the current deployment path with only the new referrer', () => {
    expect(referralLink('https://example.com/claim/?dev&ref=old&campaign=one#step3', address))
      .toBe(`https://example.com/claim/?ref=${address}`);
  });
});

describe('referralRewardText', () => {
  it('uses the network rate and discloses an empty pool', () => {
    expect(referralRewardText({ balance: 0n, referrerRewardBps: 500 }))
      .toContain('5% of each referred claim in QBTC');
    expect(referralRewardText({ balance: 0n, referrerRewardBps: 500 })).toContain('The pool is currently empty.');
  });
  it('supports fractional rates and a funded pool', () => {
    expect(referralRewardText({ balance: 100n, referrerRewardBps: 125 }))
      .toBe('Earn up to 1.25% of each referred claim in QBTC, subject to the referral pool balance.');
  });
  it('describes disabled or unavailable rewards without promising a payment', () => {
    expect(referralRewardText({ balance: 100n, referrerRewardBps: 0 })).toContain('no referrer reward');
    expect(referralRewardText()).toContain('current rate is unavailable');
  });
});
