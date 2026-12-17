import { readFileSync } from 'node:fs';
import { join } from 'node:path';

/** Values that are obviously documentation placeholders, not real leaked secrets. */
const PLACEHOLDER = /EXAMPLE|XXXX+|PLACEHOLDER|CHANGEME|YOUR_?(KEY|SECRET|TOKEN)/i;

export function isPlaceholder(value: string): boolean {
  return PLACEHOLDER.test(value);
}

/** Read `.blastkeyignore` (gitignore-style path globs, `#` comments) from the repo root. */
export function loadIgnore(repoPath: string): string[] {
  try {
    return readFileSync(join(repoPath, '.blastkeyignore'), 'utf8')
      .split(/\r?\n/)
      .map((l) => l.trim())
      .filter((l) => l && !l.startsWith('#'));
  } catch {
    return [];
  }
}

function patternToRegex(pattern: string): RegExp {
  // directory pattern: "test/" or "dir/sub/" ignores everything beneath it
  if (pattern.endsWith('/')) {
    return new RegExp('^' + escapeGlob(pattern) + '.*');
  }

  // no slash: match the basename anywhere in the tree
  if (!pattern.includes('/')) {
    return new RegExp('(^|/)' + escapeGlob(pattern) + '$');
  }

  // path glob rooted at the repo
  return new RegExp('^' + escapeGlob(pattern) + '$');
}

function escapeGlob(pattern: string): string {
  let out = '';

  for (let i = 0; i < pattern.length; i += 1) {
    const c = pattern[i]!;

    if (c === '*') {
      if (pattern[i + 1] === '*') {
        out += '.*';
        i += 1;
      } else {
        out += '[^/]*';
      }
    } else if (c === '?') {
      out += '[^/]';
    } else if ('.+^${}()|[]\\'.includes(c)) {
      out += '\\' + c;
    } else {
      out += c;
    }
  }

  return out;
}

export function makeMatcher(patterns: string[]): (file: string) => boolean {
  const regexes = patterns.map(patternToRegex);

  return (file: string) => regexes.some((re) => re.test(file));
}
