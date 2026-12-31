import { assessRisk, compareRisk } from '@vio/risk-engine';
import { expect, it } from 'vitest';

it('uses ordinal severity, leaves missing severity unranked and breaks ties by fingerprint', () => {
  const now = new Date('2026-01-01T00:00:00Z');
  expect(assessRisk(null, now)).toBeUndefined();
  expect(assessRisk('medium', now, 'low')).toEqual({
    priority: 'medium',
    evaluationVersion: 'severity-ordinal-v1',
    evaluatedAt: now,
    factors: { confidence: 'low' },
  });
  const values = [
    { severity: null, fingerprint: 'c' },
    { severity: 'high', fingerprint: 'b' },
    { severity: 'medium', fingerprint: 'b' },
    { severity: 'high', fingerprint: 'a' },
  ] as const;
  expect([...values].sort(compareRisk)).toEqual([values[3], values[1], values[2], values[0]]);
});
