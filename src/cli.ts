import { realpathSync, rmSync } from 'node:fs';
import { resolve } from 'node:path';
import { fileURLToPath } from 'node:url';
import pc from 'picocolors';
import { scanRepo, filterBySeverity } from './scan.js';
import { renderText, renderJson } from './report.js';
import { cloneRepo, isGitRepo } from './git.js';
import { verifyAwsKey } from './verify.js';
import type { Finding, RepoTarget, ScanOptions, Severity } from './types.js';

const SEVERITIES: Severity[] = ['low', 'medium', 'high', 'critical'];

const HELP = `
${pc.bold('blastkey')} — find leaked cloud credentials in your own repos and rank them by blast radius

${pc.bold('USAGE')}
  blastkey [options] [repo...]

  repo   a local path or a git URL you own. Defaults to the current directory.

${pc.bold('OPTIONS')}
  -H, --history            also scan the full git history (finds deleted secrets)
      --depth <n>          limit history to the last n commits
      --public             treat the repos as public (raises severity of live-exposed keys)
      --private            treat the repos as private
      --min-severity <s>   only report low|medium|high|critical and above (default: low)
      --verify             test found AWS keys against YOUR account, read-only (needs AWS SDK)
      --no-entropy         keep low-entropy matches instead of filtering them out
      --json               output JSON
      --exit-zero          always exit 0, even when secrets are found
  -h, --help               show this help
  -v, --version            show version

${pc.bold('EXAMPLES')}
  blastkey .                               scan the current repo
  blastkey --history --public ./my-repo    scan history, flag it as public
  blastkey --verify .                      also check which keys are still live

${pc.dim('Point blastkey only at repositories you own or are authorised to audit.')}
`;

interface Parsed {
  targets: string[];
  history: boolean;
  depth?: number;
  visibility: 'public' | 'private' | 'unknown';
  minSeverity: Severity;
  verify: boolean;
  noEntropy: boolean;
  json: boolean;
  exitZero: boolean;
  help: boolean;
  version: boolean;
}

export function parseArgs(argv: string[]): Parsed {
  const p: Parsed = {
    targets: [],
    history: false,
    visibility: 'unknown',
    minSeverity: 'low',
    verify: false,
    noEntropy: false,
    json: false,
    exitZero: false,
    help: false,
    version: false,
  };

  for (let i = 0; i < argv.length; i += 1) {
    const arg = argv[i]!;

    switch (arg) {
      case '-H':
      case '--history':
        p.history = true;
        break;
      case '--depth':
        p.depth = parseInt(argv[(i += 1)] ?? '', 10) || undefined;
        break;
      case '--public':
        p.visibility = 'public';
        break;
      case '--private':
        p.visibility = 'private';
        break;
      case '--min-severity': {
        const v = argv[(i += 1)] as Severity;

        if (!SEVERITIES.includes(v)) {
          throw new Error(`--min-severity must be one of ${SEVERITIES.join(', ')}`);
        }
        p.minSeverity = v;
        break;
      }
      case '--verify':
        p.verify = true;
        break;
      case '--no-entropy':
        p.noEntropy = true;
        break;
      case '--json':
        p.json = true;
        break;
      case '--exit-zero':
        p.exitZero = true;
        break;
      case '-h':
      case '--help':
        p.help = true;
        break;
      case '-v':
      case '--version':
        p.version = true;
        break;
      default:
        if (arg.startsWith('-')) {
          throw new Error(`unknown option: ${arg}`);
        }
        p.targets.push(arg);
    }
  }

  return p;
}

function isRemote(input: string): boolean {
  return /^(https?:\/\/|git@|ssh:\/\/|git:\/\/)/.test(input);
}

function resolveTargets(
  inputs: string[],
  visibility: Parsed['visibility'],
  full: boolean,
): RepoTarget[] {
  const targets = inputs.length > 0 ? inputs : ['.'];

  return targets.map((input) => {
    if (isRemote(input)) {
      // a shallow clone has no history to scan, so clone in full when --history is requested
      const path = cloneRepo(input, full);

      return { input, path, visibility, ephemeral: true };
    }

    const path = resolve(input);

    if (!isGitRepo(path)) {
      throw new Error(`${input} is not a git repository`);
    }

    return { input, path, visibility, ephemeral: false };
  });
}

/** Pair each AWS secret with an access key id from the same scan and test it against the account. */
async function verifyFindings(findings: Finding[]): Promise<void> {
  const accessKeyId = findings.find((f) => f.ruleId === 'aws-access-key-id' && f.raw)?.raw;

  if (!accessKeyId) {
    return;
  }

  for (const finding of findings) {
    if (finding.ruleId === 'aws-secret-access-key' && finding.raw) {
      try {
        finding.verification = await verifyAwsKey(accessKeyId, finding.raw);
      } catch (err: any) {
        finding.verification = { provider: 'aws', live: false, error: err?.message ?? 'verify failed' };
      }
    }
  }
}

export async function run(argv: string[]): Promise<number> {
  let parsed: Parsed;

  try {
    parsed = parseArgs(argv);
  } catch (err: any) {
    process.stderr.write(pc.red(err.message) + '\n');
    return 2;
  }

  if (parsed.help) {
    process.stdout.write(HELP + '\n');
    return 0;
  }

  if (parsed.version) {
    process.stdout.write('blastkey 0.1.1\n');
    return 0;
  }

  const options: ScanOptions = {
    history: parsed.history,
    historyDepth: parsed.depth,
    noEntropy: parsed.noEntropy,
    minSeverity: parsed.minSeverity,
    collectValues: parsed.verify,
  };

  let targets: RepoTarget[];

  try {
    targets = resolveTargets(parsed.targets, parsed.visibility, parsed.history);
  } catch (err: any) {
    process.stderr.write(pc.red(err.message) + '\n');
    return 2;
  }

  const all: Finding[] = [];

  try {
    for (const target of targets) {
      const findings = await scanRepo(target, options);

      if (parsed.verify) {
        await verifyFindings(findings);
      }

      all.push(...findings);
    }
  } finally {
    for (const target of targets) {
      if (target.ephemeral) {
        try {
          rmSync(target.path, { recursive: true, force: true });
        } catch {
          /* ignore */
        }
      }
    }
  }

  const reported = filterBySeverity(all, parsed.minSeverity);

  // never let raw secrets escape into output
  for (const f of reported) {
    delete f.raw;
  }

  process.stdout.write((parsed.json ? renderJson(reported) : renderText(reported, targets.length)) + '\n');

  return reported.length > 0 && !parsed.exitZero ? 1 : 0;
}

/** True when this file is the program being run, following symlinks (npm global bins are symlinks). */
function invokedDirectly(): boolean {
  if (!process.argv[1]) {
    return false;
  }

  try {
    return realpathSync(process.argv[1]) === fileURLToPath(import.meta.url);
  } catch {
    return false;
  }
}

if (invokedDirectly()) {
  run(process.argv.slice(2)).then((code) => {
    process.exitCode = code;
  });
}
