export type Provider = 'aws' | 'azure' | 'gcp' | 'generic';

export type Severity = 'critical' | 'high' | 'medium' | 'low';

/** A rule that recognises one kind of secret. */
export interface Rule {
  id: string;
  title: string;
  provider: Provider;
  /** Regex matched against each line. The secret itself should be in a capture group when possible. */
  regex: RegExp;
  /** Which capture group holds the secret value (0 = whole match). */
  group?: number;
  /** Minimum Shannon entropy of the captured value; below this the match is dropped as noise. */
  minEntropy?: number;
  /** Base severity before location and context adjustments. */
  baseSeverity: Severity;
  /** AWS secret keys are only alarming next to an access key id; this marks rules that pair up. */
  pairsWith?: string;
}

export type FindingLocation =
  | { kind: 'working-tree'; file: string; line: number }
  | { kind: 'history'; file: string; line: number; commit: string; date?: string; author?: string };

export interface Finding {
  ruleId: string;
  title: string;
  provider: Provider;
  severity: Severity;
  /** The matched secret, redacted for display. */
  redacted: string;
  /** A stable fingerprint so the same secret in many places can be grouped and ignored. */
  fingerprint: string;
  location: FindingLocation;
  /** Filled in by the opt-in --verify step. */
  verification?: Verification;
  /**
   * The raw secret value. Only populated when scanning with collectValues (i.e. --verify), held in
   * memory to test the key against the owner's own account, and never serialised or printed.
   */
  raw?: string;
}

export interface Verification {
  provider: Provider;
  live: boolean;
  /** e.g. the IAM user/role ARN behind an AWS key. */
  identity?: string;
  /** Human summary of what the credential can do. */
  capability?: string;
  /** Whether the credential has administrator-level access. */
  admin?: boolean;
  error?: string;
}

export interface RepoTarget {
  /** What the user passed on the command line. */
  input: string;
  /** Local path to scan (a clone is made for remote URLs). */
  path: string;
  /** Whether the repo is public, when known. Public leaks are more urgent. */
  visibility?: 'public' | 'private' | 'unknown';
  /** True when blastkey cloned it into a temp dir and should clean it up. */
  ephemeral: boolean;
}

export interface ScanOptions {
  history: boolean;
  historyDepth?: number;
  noEntropy: boolean;
  minSeverity: Severity;
  /** Keep raw secret values in memory so --verify can test them. Never written to output. */
  collectValues?: boolean;
}
