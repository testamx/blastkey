import type { Severity } from './types.js';

export const SEVERITY_ORDER: Severity[] = ['low', 'medium', 'high', 'critical'];

export function severityRank(severity: Severity): number {
  return SEVERITY_ORDER.indexOf(severity);
}

export function maxSeverity(a: Severity, b: Severity): Severity {
  return severityRank(a) >= severityRank(b) ? a : b;
}

function bump(severity: Severity, cap: Severity = 'critical'): Severity {
  // raise by one level, but never above the cap and never below where we already are
  const current = severityRank(severity);
  const next = Math.max(current, Math.min(current + 1, severityRank(cap)));

  return SEVERITY_ORDER[next]!;
}

export interface Context {
  visibility: 'public' | 'private' | 'unknown';
  inWorkingTree: boolean;
  /** For an AWS secret key: is its matching access key id present in the same repo? */
  paired: boolean;
}

/**
 * Turn a rule's base severity into a finding severity using context. This is blastkey's whole point:
 * the same pattern is a different incident depending on where it sits and what it unlocks.
 */
export function adjustSeverity(base: Severity, ctx: Context): Severity {
  let severity = base;

  // A usable AWS key pair (id + secret together) is an account takeover waiting to happen:
  // this is the one context bump allowed to reach "critical".
  if (ctx.paired) {
    severity = bump(severity);
  }

  // Sitting in the current code of a public repo means bots can grab it right now, so it jumps the
  // queue — but exposure alone does not make a secret "critical", only more urgent. Cap at "high"
  // so critical stays reserved for confirmed account-takeover and verified live-admin keys.
  if (ctx.visibility === 'public' && ctx.inWorkingTree) {
    severity = bump(severity, 'high');
  }

  return severity;
}
