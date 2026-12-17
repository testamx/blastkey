import { createHash } from 'node:crypto';
import { RULES } from './patterns.js';
import { shannonEntropy } from './entropy.js';
import type { Rule } from './types.js';

export interface RawMatch {
  rule: Rule;
  value: string;
  redacted: string;
  fingerprint: string;
}

/** Show enough of a secret to recognise it, without printing the whole thing. */
export function redact(value: string): string {
  if (value.length <= 8) {
    return `${value[0] ?? ''}***`;
  }

  return `${value.slice(0, 4)}…${value.slice(-4)} (${value.length} chars)`;
}

/** A stable id for a secret value, so the same leak in many files/commits groups together. */
export function fingerprint(ruleId: string, value: string): string {
  return `${ruleId}:${createHash('sha256').update(value).digest('hex').slice(0, 16)}`;
}

/** A line carrying this marker is skipped, for deliberate example values and false positives. */
const ALLOW_MARKER = /blastkey:(?:allow|ignore)/i;

/** Run every rule against a single line of text. */
export function scanLine(line: string, options: { noEntropy: boolean }): RawMatch[] {
  if (ALLOW_MARKER.test(line)) {
    return [];
  }

  const matches: RawMatch[] = [];

  for (const rule of RULES) {
    const m = rule.regex.exec(line);

    if (!m) {
      continue;
    }

    const value = rule.group !== undefined ? m[rule.group] : m[0];

    if (!value) {
      continue;
    }

    if (!options.noEntropy && rule.minEntropy !== undefined && shannonEntropy(value) < rule.minEntropy) {
      continue;
    }

    matches.push({
      rule,
      value,
      redacted: redact(value),
      fingerprint: fingerprint(rule.id, value),
    });
  }

  return matches;
}
