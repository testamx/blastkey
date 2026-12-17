import { describe, it, expect } from 'vitest';
import { isPlaceholder, makeMatcher } from '../src/ignore.js';

describe('isPlaceholder', () => {
  it('drops documentation example keys', () => {
    expect(isPlaceholder('AKIAIOSFODNN7EXAMPLE')).toBe(true);
    expect(isPlaceholder('wJalrXUtnFEMI/K7MDENG/bPxRfiCYEXAMPLEKEY')).toBe(true);
    expect(isPlaceholder('YOUR_SECRET_HERE')).toBe(true);
  });

  it('keeps values that look real', () => {
    expect(isPlaceholder('wJbQ2XUtnFpMI8K7McENG4bPxRfiVYz1a2b3c4d5')).toBe(false);
  });
});

describe('makeMatcher', () => {
  it('matches a directory prefix', () => {
    const m = makeMatcher(['test/']);

    expect(m('test/fixtures/keys.txt')).toBe(true);
    expect(m('src/scan.ts')).toBe(false);
  });

  it('matches a basename anywhere', () => {
    const m = makeMatcher(['secrets.json']);

    expect(m('config/secrets.json')).toBe(true);
    expect(m('secrets.json')).toBe(true);
    expect(m('config/other.json')).toBe(false);
  });

  it('matches a glob', () => {
    const m = makeMatcher(['**/*.test.ts', 'fixtures/*.pem']);

    expect(m('src/deep/foo.test.ts')).toBe(true);
    expect(m('fixtures/key.pem')).toBe(true);
    expect(m('fixtures/deep/key.pem')).toBe(false);
  });
});
