import { describe, it, expect } from 'vitest';
import { classifyCapability } from '../src/verify.js';

describe('classifyCapability', () => {
  it('flags AdministratorAccess as admin', () => {
    const r = classifyCapability({ attachedPolicies: ['AmazonS3ReadOnly', 'AdministratorAccess'] });

    expect(r.admin).toBe(true);
    expect(r.capability).toMatch(/administrator/i);
  });

  it('flags destructive simulated actions as admin', () => {
    const r = classifyCapability({ simulate: { 's3:DeleteBucket': true, 'ec2:TerminateInstances': false } });

    expect(r.admin).toBe(true);
    expect(r.capability).toMatch(/DeleteBucket/);
  });

  it('reports non-admin permissions without calling them admin', () => {
    const r = classifyCapability({ attachedPolicies: ['AmazonS3ReadOnlyAccess'] });

    expect(r.admin).toBe(false);
    expect(r.capability).toMatch(/AmazonS3ReadOnlyAccess/);
  });

  it('says so when the key cannot read its own permissions', () => {
    const r = classifyCapability({});

    expect(r.admin).toBe(false);
    expect(r.capability).toMatch(/could not be read/i);
  });
});
