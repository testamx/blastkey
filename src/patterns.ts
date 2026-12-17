import type { Rule } from './types.js';

/**
 * Detection rules. The focus is AWS and Azure, with a few of the most dangerous general secrets.
 * Where possible the secret value is in capture group 1 so it can be fingerprinted and entropy-checked.
 */
export const RULES: Rule[] = [
  // ---- AWS -------------------------------------------------------------------
  {
    id: 'aws-access-key-id',
    title: 'AWS access key ID',
    provider: 'aws',
    regex: /\b((?:AKIA|ASIA|AGPA|AIDA|AROA|AIPA|ANPA|ANVA|ABIA|ACCA|APKA|ASCA)[A-Z0-9]{16})\b/,
    group: 1,
    baseSeverity: 'medium',
    pairsWith: 'aws-secret-access-key',
  },
  {
    id: 'aws-secret-access-key',
    title: 'AWS secret access key',
    provider: 'aws',
    // a 40-char base64 value explicitly assigned to an aws secret key field
    regex:
      /aws_?(?:secret)?_?access_?key(?:_?id)?["'\s]*[:=]\s*["']?([A-Za-z0-9/+]{40})["']?/i,
    group: 1,
    minEntropy: 4.2,
    baseSeverity: 'high',
    pairsWith: 'aws-access-key-id',
  },

  // ---- Azure -----------------------------------------------------------------
  {
    id: 'azure-storage-account-key',
    title: 'Azure Storage account key',
    provider: 'azure',
    regex: /AccountKey\s*=\s*([A-Za-z0-9+/]{86}==)/,
    group: 1,
    baseSeverity: 'high',
  },
  {
    id: 'azure-storage-connection-string',
    title: 'Azure Storage connection string',
    provider: 'azure',
    regex: /DefaultEndpointsProtocol=https;AccountName=[^;]+;AccountKey=[A-Za-z0-9+/]{86}==/,
    baseSeverity: 'high',
  },
  {
    id: 'azure-sas-token',
    title: 'Azure Shared Access Signature (SAS) token',
    provider: 'azure',
    regex: /[?&]sig=([A-Za-z0-9%]{43,}%3[Dd])(?:&|$)/,
    group: 1,
    baseSeverity: 'medium',
  },
  {
    id: 'azure-ad-client-secret',
    title: 'Azure AD / Entra client secret',
    provider: 'azure',
    // portal-generated client secrets contain a "~" in the body; require a secret-ish field name
    regex: /client_?secret["'\s]*[:=]\s*["']?([A-Za-z0-9._~-]{3}\dQ~[A-Za-z0-9._~-]{31,34})["']?/i,
    group: 1,
    baseSeverity: 'high',
  },

  // ---- GCP -------------------------------------------------------------------
  {
    id: 'gcp-service-account-key',
    title: 'GCP service account private key',
    provider: 'gcp',
    regex: /"private_key"\s*:\s*"-----BEGIN PRIVATE KEY-----/, // blastkey:allow
    baseSeverity: 'critical',
  },
  {
    id: 'gcp-api-key',
    title: 'Google API key',
    provider: 'gcp',
    regex: /\b(AIza[0-9A-Za-z_-]{35})\b/,
    group: 1,
    baseSeverity: 'medium',
  },

  // ---- General, high impact --------------------------------------------------
  {
    id: 'private-key-block',
    title: 'Private key',
    provider: 'generic',
    regex: /-----BEGIN (?:RSA |EC |DSA |OPENSSH |PGP )?PRIVATE KEY-----/, // blastkey:allow
    baseSeverity: 'high',
  },
  {
    id: 'github-token',
    title: 'GitHub token',
    provider: 'generic',
    regex: /\b((?:ghp|gho|ghu|ghs|ghr)_[A-Za-z0-9]{36}|github_pat_[A-Za-z0-9_]{70,})\b/,
    group: 1,
    baseSeverity: 'high',
  },
  {
    id: 'slack-token',
    title: 'Slack token',
    provider: 'generic',
    regex: /\b(xox[baprs]-[A-Za-z0-9-]{10,})\b/,
    group: 1,
    baseSeverity: 'high',
  },
  {
    id: 'generic-secret-assignment',
    title: 'Hard-coded secret',
    provider: 'generic',
    regex:
      /(?:secret|token|passwd|password|api[_-]?key|apikey|auth[_-]?token)["'\s]*[:=]\s*["']([A-Za-z0-9/+=_.-]{16,})["']/i,
    group: 1,
    minEntropy: 3.5,
    baseSeverity: 'low',
  },
];
