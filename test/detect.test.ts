import { describe, it, expect } from 'vitest';
import { scanLine, redact, fingerprint } from '../src/detect.js';
import { shannonEntropy } from '../src/entropy.js';

const scan = (line: string) => scanLine(line, { noEntropy: false }).map((m) => m.rule.id);

describe('shannonEntropy', () => {
  it('scores random strings higher than words', () => {
    expect(shannonEntropy('wJalrXUtnFEMI/K7MDENG/bPxRfiCYEXAMPLEKEY')).toBeGreaterThan(4);
    expect(shannonEntropy('aaaaaaaa')).toBe(0);
    expect(shannonEntropy('password')).toBeLessThan(3);
  });
});

describe('scanLine', () => {
  it('detects an AWS access key id', () => {
    expect(scan('AWS_ACCESS_KEY_ID = "AKIAIOSFODNN7EXAMPLE"')).toContain('aws-access-key-id');
  });

  it('detects an AWS secret key only in an assignment', () => {
    expect(scan('aws_secret_access_key = "wJalrXUtnFEMI/K7MDENG/bPxRfiCYEXAMPLEKEY"')).toContain(
      'aws-secret-access-key',
    );
    // a bare 40-char string with no context is not flagged as an AWS secret
    expect(scan('const hash = "wJalrXUtnFEMI/K7MDENG/bPxRfiCYEXAMPLEKEY"')).not.toContain(
      'aws-secret-access-key',
    );
  });

  it('detects an Azure storage account key and connection string', () => {
    const key = 'A'.repeat(86) + '==';
    const conn = `DefaultEndpointsProtocol=https;AccountName=acct;AccountKey=${key}`;

    expect(scan(`AccountKey=${key}`)).toContain('azure-storage-account-key');
    expect(scan(conn)).toContain('azure-storage-connection-string');
  });

  it('detects a GitHub token and a private key header', () => {
    expect(scan('token: ghp_' + 'a'.repeat(36))).toContain('github-token');
    expect(scan('-----BEGIN RSA PRIVATE KEY-----')).toContain('private-key-block');
  });

  it('filters low-entropy generic matches', () => {
    // repetitive value is below the generic entropy floor, so it is dropped
    expect(scan('api_key = "aaaaaaaaaaaaaaaaaaaa"')).not.toContain('generic-secret-assignment');
    expect(scan('api_key = "s3cr3t_Xk92mAq7Zz10Pdv"')).toContain('generic-secret-assignment');
  });

  it('does not flag ordinary code', () => {
    expect(scan('const total = price * quantity;')).toHaveLength(0);
  });

  it('honours an inline blastkey:allow marker', () => {
    expect(scan('AWS_ACCESS_KEY_ID = "AKIAIOSFODNN7EXAMPLE" // blastkey:allow')).toHaveLength(0);
  });
});

describe('redact and fingerprint', () => {
  it('shows only the ends of a secret', () => {
    expect(redact('AKIAIOSFODNN7EXAMPLE')).toBe('AKIA…MPLE (20 chars)');
  });

  it('is stable for the same value and rule', () => {
    expect(fingerprint('r', 'abc')).toBe(fingerprint('r', 'abc'));
    expect(fingerprint('r', 'abc')).not.toBe(fingerprint('r', 'abd'));
  });
});
