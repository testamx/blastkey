<h1 align="center">🧨 blastkey</h1>

<p align="center">
  <b>Find leaked cloud credentials in your own repos — and know which ones can actually hurt you.</b>
</p>

<p align="center">
  <a href="https://www.npmjs.com/package/blastkey"><img src="https://img.shields.io/npm/v/blastkey.svg" alt="npm"></a>
  <img src="https://img.shields.io/badge/license-MIT-blue.svg" alt="MIT">
</p>

Most secret scanners tell you *that* a key leaked. blastkey tells you **how bad it is**: a read-only
key to a test bucket and an `AdministratorAccess` key are not the same incident, even though every
scanner flags both the same way.

blastkey finds secrets in the repositories **you** point it at — current files and full git history —
ranks each one by blast radius, and (opt-in) tests your AWS keys against your own account to tell you
which are still live and what they can do. It's the open-source take on the paid "analyze" features of
the commercial scanners.

```
$ blastkey --public --verify .

 CRITICAL   AWS secret access key  wJal…EKEY (40 chars)
      config.py:2
      LIVE — arn:aws:iam::1234:user/deploy · administrator access

 HIGH  Azure Storage account key  7Dxu…9w== (88 chars)
      app.js:2

 MEDIUM  AWS access key ID  AKIA…MPLE (20 chars)
      src/old.py:1  (history: a1b2c3d4e5f6 on 2024-03-02 by alice)

summary:  1 critical   1 high  1 medium
```

## Why another scanner

| | gitleaks / betterleaks | TruffleHog OSS | **blastkey** |
|---|---|---|---|
| Finds secrets in files + history | ✅ | ✅ | ✅ |
| Says if the key is still **live** | ❌ | ✅ | ✅ (AWS) |
| Ranks by **blast radius** (what the key can do) | ❌ | Enterprise only | ✅ **free** |
| Severity aware of public exposure + key pairing | ❌ | ❌ | ✅ |

The "what can this key actually reach" analysis is exactly what the commercial tools put behind their
paid tiers. blastkey does it in the open, read-only, against your own account.

## Install

```bash
npm install -g blastkey
# or run once, no install:
npx blastkey .
```

## Usage

```bash
blastkey [options] [repo...]
```

`repo` is a local path or a git URL **you own**. Defaults to the current directory.

```bash
blastkey .                          # scan the current repo (working tree)
blastkey --history .                # include the full git history (finds deleted secrets)
blastkey --public --history .       # flag it as public: live-exposed keys jump the queue
blastkey --verify .                 # also test AWS keys against your account (read-only)
blastkey --min-severity high .      # only report high and critical
blastkey --json . > report.json     # machine-readable output
```

| Option | Meaning |
|---|---|
| `-H, --history` | also scan the full git history |
| `--depth <n>` | limit history to the last n commits |
| `--public` / `--private` | tell blastkey the repo's visibility (changes severity) |
| `--min-severity <s>` | `low` \| `medium` \| `high` \| `critical` (default `low`) |
| `--verify` | test found AWS keys against your own account, read-only |
| `--no-entropy` | keep low-entropy matches instead of filtering them |
| `--json` | JSON output |
| `--exit-zero` | always exit 0 (otherwise exit 1 when secrets are found) |

blastkey exits `1` when it finds anything at or above `--min-severity`, so it drops straight into CI
and pre-commit hooks.

## How severity is decided

Severity is the *inherent power* of the credential, adjusted for context:

- **critical** — a usable AWS key **pair** (id + secret together = account takeover), a GCP service
  account key, or a `--verify` key confirmed **live with admin/destructive access**.
- **high** — a single powerful secret (Azure storage key, private key, GitHub token), or anything
  sitting in the current code of a **public** repo.
- **medium** — an AWS access key id on its own, a Google API key, a SAS token.
- **low** — a generic high-entropy `secret = "…"` assignment.

## `--verify`: what it does and does not do

With `--verify`, blastkey calls AWS **read-only** to turn "there's a key here" into "this key is live
and can delete your production":

- `sts:GetCallerIdentity` — is the key valid, and whose is it?
- `iam:ListAttachedUserPolicies` and `iam:SimulatePrincipalPolicy` — what is it allowed to do?

It **never** calls an API that creates, changes or deletes anything. `SimulatePrincipalPolicy` evaluates
permissions without executing them. Verification needs `@aws-sdk/client-sts` and `@aws-sdk/client-iam`,
which install with blastkey.

> blastkey is a **defensive** tool. Point it only at repositories you own or are authorised to audit.
> Testing a credential you don't own against a cloud account is unauthorised access — that's not what
> this is for.

## Ignoring false positives

Mark a single line with a comment:

```js
const demoKey = "AKIA................"; // blastkey:allow
```

Or ignore whole paths with a `.blastkeyignore` file (gitignore-style globs) in the repo root:

```
test/
**/*.example.env
docs/
```

## After a leak: rotate, then purge history

Removing a secret from a file is not enough — every clone still carries the commit that introduced it.

1. **Rotate** the key at the provider immediately (an exposed key is compromised, even briefly).
2. **Purge it from history** with [`git filter-repo`](https://github.com/newren/git-filter-repo) or
   [BFG](https://rtyley.github.io/bfg-repo-cleaner/), then force-push.
3. Re-run `blastkey --history .` to confirm it's gone.

## Programmatic use

```ts
import { scanRepo } from 'blastkey';

const findings = await scanRepo(
  { input: '.', path: '.', visibility: 'public', ephemeral: false },
  { history: true, noEntropy: false, minSeverity: 'medium' },
);
```

## License

MIT. blastkey is not affiliated with AWS, Microsoft Azure, Google Cloud, or any scanner mentioned above.
