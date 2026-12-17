import { describe, it, expect } from 'vitest';
import { adjustSeverity, maxSeverity, severityRank } from '../src/severity.js';

describe('adjustSeverity', () => {
  it('leaves a private working-tree secret at its base severity', () => {
    expect(adjustSeverity('high', { visibility: 'private', inWorkingTree: true, paired: false })).toBe(
      'high',
    );
  });

  it('raises a public working-tree secret by one level, capped at high', () => {
    expect(adjustSeverity('medium', { visibility: 'public', inWorkingTree: true, paired: false })).toBe(
      'high',
    );
    // exposure alone never makes something critical
    expect(adjustSeverity('high', { visibility: 'public', inWorkingTree: true, paired: false })).toBe(
      'high',
    );
  });

  it('does not raise a secret that is only in history, even in a public repo', () => {
    expect(adjustSeverity('high', { visibility: 'public', inWorkingTree: false, paired: false })).toBe(
      'high',
    );
  });

  it('makes a paired AWS key critical (account takeover)', () => {
    expect(adjustSeverity('high', { visibility: 'private', inWorkingTree: true, paired: true })).toBe(
      'critical',
    );
  });

  it('keeps a paired key critical when exposure would otherwise cap it', () => {
    expect(adjustSeverity('high', { visibility: 'public', inWorkingTree: true, paired: true })).toBe(
      'critical',
    );
  });
});

describe('severity helpers', () => {
  it('orders severities', () => {
    expect(severityRank('critical')).toBeGreaterThan(severityRank('low'));
    expect(maxSeverity('low', 'high')).toBe('high');
  });
});
