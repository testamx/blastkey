import { readFileSync, statSync } from 'node:fs';
import { join } from 'node:path';
import { scanLine } from './detect.js';
import { listTrackedFiles, scanHistory } from './git.js';
import { adjustSeverity } from './severity.js';
import { isPlaceholder, loadIgnore, makeMatcher } from './ignore.js';
import type { Finding, RepoTarget, ScanOptions, Severity } from './types.js';

const MAX_FILE_BYTES = 2 * 1024 * 1024;
const BINARY_EXT =
  /\.(png|jpe?g|gif|webp|ico|pdf|zip|gz|tar|bz2|7z|rar|mp[34]|mov|avi|woff2?|ttf|eot|otf|wasm|exe|dll|so|dylib|class|jar|lock)$/i;

function looksBinary(buf: Buffer): boolean {
  const sample = buf.subarray(0, 8000);

  return sample.includes(0);
}

/** Scan one repository: its current files and, with --history, every line ever committed. */
export async function scanRepo(target: RepoTarget, options: ScanOptions): Promise<Finding[]> {
  const findings: Finding[] = [];
  const seen = new Set<string>(); // fingerprint + location, to avoid exact duplicates
  const providersSeen = { awsId: false, awsSecret: false };
  const ignored = makeMatcher(loadIgnore(target.path));

  const record = (
    rule: ReturnType<typeof scanLine>[number]['rule'],
    raw: ReturnType<typeof scanLine>[number],
    location: Finding['location'],
  ) => {
    if (ignored(location.file) || isPlaceholder(raw.value)) {
      return;
    }

    if (rule.id === 'aws-access-key-id') providersSeen.awsId = true;
    if (rule.id === 'aws-secret-access-key') providersSeen.awsSecret = true;

    const dedupeKey = `${raw.fingerprint}@${JSON.stringify(location)}`;

    if (seen.has(dedupeKey)) {
      return;
    }
    seen.add(dedupeKey);

    findings.push({
      ruleId: rule.id,
      title: rule.title,
      provider: rule.provider,
      severity: rule.baseSeverity, // adjusted below once the whole repo is known
      redacted: raw.redacted,
      fingerprint: raw.fingerprint,
      location,
      raw: options.collectValues ? raw.value : undefined,
    });
  };

  // ---- working tree ----
  let files: string[] = [];

  try {
    files = listTrackedFiles(target.path);
  } catch {
    files = [];
  }

  for (const rel of files) {
    if (BINARY_EXT.test(rel) || ignored(rel)) {
      continue;
    }

    const abs = join(target.path, rel);

    let buf: Buffer;

    try {
      if (statSync(abs).size > MAX_FILE_BYTES) {
        continue;
      }
      buf = readFileSync(abs);
    } catch {
      continue;
    }

    if (looksBinary(buf)) {
      continue;
    }

    const lines = buf.toString('utf8').split(/\r?\n/);

    lines.forEach((text, i) => {
      for (const raw of scanLine(text, { noEntropy: options.noEntropy })) {
        record(raw.rule, raw, { kind: 'working-tree', file: rel, line: i + 1 });
      }
    });
  }

  // ---- history ----
  if (options.history) {
    await scanHistory(target.path, { depth: options.historyDepth }, (hl) => {
      for (const raw of scanLine(hl.text, { noEntropy: options.noEntropy })) {
        record(raw.rule, raw, {
          kind: 'history',
          file: hl.file,
          line: hl.line,
          commit: hl.commit.slice(0, 12),
          date: hl.date,
          author: hl.author,
        });
      }
    });
  }

  // ---- context-aware severity ----
  const paired = providersSeen.awsId && providersSeen.awsSecret;

  for (const finding of findings) {
    const isPair = finding.ruleId === 'aws-secret-access-key' && paired;

    finding.severity = adjustSeverity(finding.severity, {
      visibility: target.visibility ?? 'unknown',
      inWorkingTree: finding.location.kind === 'working-tree',
      paired: isPair,
    });
  }

  return findings;
}

export function filterBySeverity(findings: Finding[], min: Severity): Finding[] {
  const order: Severity[] = ['low', 'medium', 'high', 'critical'];
  const minRank = order.indexOf(min);

  return findings.filter((f) => order.indexOf(f.severity) >= minRank);
}
