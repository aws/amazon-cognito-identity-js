import { readFileSync } from 'fs';
import { CognitoAuth } from '../src/auth';
import { MRR_OPERATIONS } from '../src/types';

const INTERNAL_OPERATIONS = new Set(['refreshTokens']);

describe('MRR_OPERATIONS', () => {
  test('every name except internal ones is a CognitoAuth method', () => {
    for (const name of MRR_OPERATIONS) {
      if (INTERNAL_OPERATIONS.has(name)) continue;
      expect(typeof (CognitoAuth.prototype as unknown as Record<string, unknown>)[name]).toBe('function');
    }
  });

  test('no Cognito call in auth.ts bypasses MRR routing', () => {
    const source = readFileSync('src/auth.ts', 'utf8');
    expect(source).not.toMatch(/\(this\.endpoint,/);
  });

  test('every operation name used in auth.ts is in MRR_OPERATIONS', () => {
    const source = readFileSync('src/auth.ts', 'utf8');
    const used = new Set<string>();
    for (const m of source.matchAll(/(?:viaRegion|send<.*?>|withEndpoint|runSignIn|failoverStatus|failoverRegion)\(\s*'([A-Za-z]+)'/g)) {
      used.add(m[1]);
    }
    expect(used.size).toBe(MRR_OPERATIONS.length);
    for (const name of used) {
      expect(MRR_OPERATIONS).toContain(name);
    }
  });
});
