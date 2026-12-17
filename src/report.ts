import pc from 'picocolors';
import { severityRank } from './severity.js';
import type { Finding, Severity } from './types.js';

const SEVERITY_STYLE: Record<Severity, (s: string) => string> = {
  critical: (s) => pc.bgRed(pc.white(` ${s} `)),
  high: (s) => pc.red(s),
  medium: (s) => pc.yellow(s),
  low: (s) => pc.dim(s),
};

function locationLabel(f: Finding): string {
  if (f.location.kind === 'working-tree') {
    return `${f.location.file}:${f.location.line}`;
  }

  const who = f.location.author ? ` by ${f.location.author.replace(/\s*<.*>$/, '')}` : '';
  const when = f.location.date ? ` on ${f.location.date}` : '';

  return `${f.location.file}:${f.location.line}  (history: ${f.location.commit}${when}${who})`;
}

export function renderText(findings: Finding[], scanned: number): string {
  const lines: string[] = [];

  if (findings.length === 0) {
    lines.push(pc.green(`✓ no secrets found in ${scanned} repo${scanned === 1 ? '' : 's'}`));
    return lines.join('\n');
  }

  const sorted = [...findings].sort((a, b) => severityRank(b.severity) - severityRank(a.severity));

  for (const f of sorted) {
    const tag = SEVERITY_STYLE[f.severity](f.severity.toUpperCase());

    lines.push(`${tag}  ${pc.bold(f.title)}  ${pc.dim(f.redacted)}`);
    lines.push(`      ${locationLabel(f)}`);

    if (f.verification) {
      if (f.verification.error) {
        lines.push(`      ${pc.dim(`verify: ${f.verification.error}`)}`);
      } else {
        const live = f.verification.live ? pc.red('LIVE') : pc.green('not live');
        const extra = [f.verification.identity, f.verification.capability].filter(Boolean).join(' · ');

        lines.push(`      ${live}${extra ? ` — ${extra}` : ''}`);
      }
    }

    lines.push('');
  }

  const counts = countBySeverity(findings);

  lines.push(
    pc.bold('summary: ') +
      (['critical', 'high', 'medium', 'low'] as Severity[])
        .filter((s) => counts[s] > 0)
        .map((s) => SEVERITY_STYLE[s](`${counts[s]} ${s}`))
        .join('  '),
  );
  lines.push(pc.dim('rotate every key above, then purge it from git history (see the README).'));

  return lines.join('\n');
}

export function countBySeverity(findings: Finding[]): Record<Severity, number> {
  const counts: Record<Severity, number> = { critical: 0, high: 0, medium: 0, low: 0 };

  for (const f of findings) {
    counts[f.severity] += 1;
  }

  return counts;
}

export function renderJson(findings: Finding[]): string {
  return JSON.stringify(
    {
      version: 1,
      tool: 'blastkey',
      findings: findings.map((f) => ({
        ruleId: f.ruleId,
        title: f.title,
        provider: f.provider,
        severity: f.severity,
        secret: f.redacted,
        fingerprint: f.fingerprint,
        location: f.location,
        verification: f.verification,
      })),
    },
    null,
    2,
  );
}
