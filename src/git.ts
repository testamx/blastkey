import { execFileSync, spawn } from 'node:child_process';
import { createInterface } from 'node:readline';
import { mkdtempSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';

export function isGitRepo(path: string): boolean {
  try {
    execFileSync('git', ['-C', path, 'rev-parse', '--is-inside-work-tree'], { stdio: 'ignore' });
    return true;
  } catch {
    return false;
  }
}

/** Tracked files, as git sees them (so .gitignore is already respected). */
export function listTrackedFiles(path: string): string[] {
  const out = execFileSync('git', ['-C', path, 'ls-files', '-z'], {
    encoding: 'utf8',
    maxBuffer: 256 * 1024 * 1024,
  });

  return out.split('\0').filter(Boolean);
}

/** Clone a remote repo shallowly into a temp dir; returns the local path. */
export function cloneRepo(url: string, full: boolean): string {
  const dir = mkdtempSync(join(tmpdir(), 'blastkey-'));
  const args = ['clone', '--quiet'];

  if (!full) {
    args.push('--depth', '1');
  }

  args.push(url, dir);
  execFileSync('git', args, { stdio: 'ignore' });

  return dir;
}

export interface HistoryLine {
  file: string;
  line: number;
  text: string;
  commit: string;
  author?: string;
  date?: string;
}

/**
 * Stream every line ever *added* in history, with the commit it came from. This is how a secret
 * that was committed and later deleted is still found: the deletion is a new commit, but the line
 * that introduced it lives forever in the object store.
 */
export function scanHistory(
  path: string,
  options: { depth?: number; since?: string },
  onLine: (line: HistoryLine) => void,
): Promise<void> {
  const args = ['-C', path, 'log', '-p', '--all', '--no-color', '--no-merges', '--date=short'];

  if (options.depth) {
    args.push(`--max-count=${options.depth}`);
  }

  if (options.since) {
    args.push(`--since=${options.since}`);
  }

  return new Promise((resolve, reject) => {
    const child = spawn('git', args, { stdio: ['ignore', 'pipe', 'ignore'] });
    const rl = createInterface({ input: child.stdout });

    let commit = '';
    let author: string | undefined;
    let date: string | undefined;
    let file = '';
    let newLineNo = 0;

    rl.on('line', (raw) => {
      if (raw.startsWith('commit ')) {
        commit = raw.slice(7).trim();
        author = undefined;
        date = undefined;
        return;
      }
      if (raw.startsWith('Author:')) {
        author = raw.slice(7).trim();
        return;
      }
      if (raw.startsWith('Date:')) {
        date = raw.slice(5).trim();
        return;
      }
      if (raw.startsWith('+++ b/')) {
        file = raw.slice(6);
        return;
      }
      if (raw.startsWith('@@')) {
        // @@ -a,b +c,d @@  -> next added line is at c
        const m = /\+(\d+)/.exec(raw);

        newLineNo = m && m[1] ? parseInt(m[1], 10) : 0;
        return;
      }
      if (raw.startsWith('+') && !raw.startsWith('+++')) {
        if (file) {
          onLine({ file, line: newLineNo, text: raw.slice(1), commit, author, date });
        }
        newLineNo += 1;
        return;
      }
      if (raw.startsWith(' ')) {
        newLineNo += 1;
      }
      // lines starting with '-' are removals: they do not advance the new-file counter
    });

    rl.on('close', resolve);
    child.on('error', reject);
  });
}
