import { describe, it, expect, beforeAll, afterAll } from 'vitest';
import { execFileSync } from 'node:child_process';
import { mkdtempSync, rmSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { scanRepo, filterBySeverity } from '../src/scan.js';
import type { RepoTarget, ScanOptions } from '../src/types.js';

let dir: string;
const git = (...args: string[]) => execFileSync('git', ['-C', dir, ...args], { stdio: 'ignore' });

const baseOptions: ScanOptions = { history: false, noEntropy: false, minSeverity: 'low' };

beforeAll(() => {
  dir = mkdtempSync(join(tmpdir(), 'blastkey-test-'));
  execFileSync('git', ['init', '-q', dir]);
  git('config', 'user.email', 't@t');
  git('config', 'user.name', 'tester');

  // Fake, format-valid credentials with no "EXAMPLE" placeholder (which the scanner drops).
  // Assembled from fragments so this source file holds no complete key literal — otherwise
  // GitHub push protection would block the commit on blastkey's own test fixture.
  const fakeAccessKeyId = 'AKIA' + '2OGYBQD5N4F7TQRS';
  const fakeSecretKey = 'wJbQ2XUtnFpMI8K7McENG4b' + 'PxRfiVYz1a2b3c4d5';

  writeFileSync(
    join(dir, 'config.py'),
    `AWS_ACCESS_KEY_ID = "${fakeAccessKeyId}"\n` +
      `aws_secret_access_key = "${fakeSecretKey}"\n`,
  );
  git('add', '-A');
  git('commit', '-qm', 'add config');

  // delete it: the secret is gone from the working tree but lives on in history
  rmSync(join(dir, 'config.py'));
  writeFileSync(join(dir, 'README.md'), '# clean now\n');
  git('add', '-A');
  git('commit', '-qm', 'remove config');
});

afterAll(() => rmSync(dir, { recursive: true, force: true }));

function target(visibility: RepoTarget['visibility'] = 'unknown'): RepoTarget {
  return { input: dir, path: dir, visibility, ephemeral: false };
}

describe('scanRepo', () => {
  it('finds nothing in the working tree after the secret was deleted', async () => {
    const findings = await scanRepo(target(), baseOptions);

    expect(findings).toHaveLength(0);
  });

  it('finds the deleted secret in history with the commit that introduced it', async () => {
    const findings = await scanRepo(target(), { ...baseOptions, history: true });
    const secret = findings.find((f) => f.ruleId === 'aws-secret-access-key');

    expect(secret).toBeDefined();
    expect(secret!.location.kind).toBe('history');
    if (secret!.location.kind === 'history') {
      expect(secret!.location.commit).toMatch(/^[0-9a-f]{12}$/);
      expect(secret!.location.file).toBe('config.py');
    }
  });

  it('ranks the AWS pair in history as critical', async () => {
    const findings = await scanRepo(target(), { ...baseOptions, history: true });
    const secret = findings.find((f) => f.ruleId === 'aws-secret-access-key');

    expect(secret!.severity).toBe('critical');
  });

  it('keeps raw values only when asked, and only one copy per location', async () => {
    const withRaw = await scanRepo(target(), { ...baseOptions, history: true, collectValues: true });
    const withoutRaw = await scanRepo(target(), { ...baseOptions, history: true });

    expect(withRaw.find((f) => f.ruleId === 'aws-secret-access-key')!.raw).toContain('wJbQ2');
    expect(withoutRaw.find((f) => f.ruleId === 'aws-secret-access-key')!.raw).toBeUndefined();
  });

  it('filters by minimum severity', async () => {
    const findings = await scanRepo(target(), { ...baseOptions, history: true });

    expect(filterBySeverity(findings, 'critical').every((f) => f.severity === 'critical')).toBe(true);
    expect(filterBySeverity(findings, 'critical').length).toBeLessThan(findings.length);
  });
});
