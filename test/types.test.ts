import {
  CognitoAuthError,
  NotAuthorizedException,
  UserNotFoundException,
  CodeMismatchException,
  TooManyRequestsException,
  UserUnAuthenticatedException,
  assertAuthTokens,
  decodeJWT,
} from '../src/types';
import { readFileSync, readdirSync, statSync } from 'node:fs';
import { join } from 'node:path';
import { base64ToBytes, bytesToBase64, bytesToHex, concatBytes, hexToBytes, utf8Decode, utf8Encode } from '../src/bytes';

function b64url(obj: unknown): string {
  return Buffer.from(JSON.stringify(obj)).toString('base64url');
}

function makeJwt(claims: Record<string, unknown>): string {
  return `${b64url({ alg: 'none' })}.${b64url(claims)}.sig`;
}

describe('error classes', () => {
  test('CognitoAuthError sets message and name', () => {
    const e = new CognitoAuthError('boom', 'SomeError');
    expect(e).toBeInstanceOf(Error);
    expect(e.message).toBe('boom');
    expect(e.name).toBe('SomeError');
  });

  test('subclass extends CognitoAuthError with correct name and default message', () => {
    const e = new NotAuthorizedException();
    expect(e).toBeInstanceOf(CognitoAuthError);
    expect(e).toBeInstanceOf(Error);
    expect(e.name).toBe('NotAuthorizedException');
    expect(e.message).toBe('Not authorized');
  });

  test('subclass accepts a custom message', () => {
    const e = new UserNotFoundException('nope');
    expect(e.message).toBe('nope');
    expect(e.name).toBe('UserNotFoundException');
  });

  test('src throws no plain Error, so every SDK error is a CognitoAuthError', () => {
    const files = (dir: string): string[] => readdirSync(dir).flatMap((entry) => {
      const path = join(dir, entry);
      return statSync(path).isDirectory() ? files(path) : path.endsWith('.ts') ? [path] : [];
    });
    const offenders = files('src').flatMap((file) => readFileSync(file, 'utf8').split('\n')
      .map((line, index) => ({ line, at: `${file}:${index + 1}` }))
      .filter(({ line }) => /new Error\(/.test(line) && !/instanceof Error \? err : new Error\(String\(err\)\)/.test(line))
      .map(({ at }) => at));
    expect(offenders).toEqual([]);
  });

  test.each([
    ['a token without three parts', 'abc'],
    ['a payload that is not JSON', 'a.bm90LWpzb24.c'],
  ])('decodeJWT rejects %s with a CognitoAuthError named InvalidTokenException', (_label, token) => {
    expect(() => decodeJWT(token)).toThrow(expect.objectContaining({ name: 'InvalidTokenException' }) as unknown as Error);
    expect(() => decodeJWT(token)).toThrow(CognitoAuthError);
  });

  test('instanceof holds across subclasses', () => {
    const e = new CodeMismatchException();
    expect(e instanceof CodeMismatchException).toBe(true);
    expect(e instanceof CognitoAuthError).toBe(true);
    const t = new TooManyRequestsException();
    expect(t instanceof TooManyRequestsException).toBe(true);
    expect(t instanceof CognitoAuthError).toBe(true);
  });
});

describe('assertAuthTokens', () => {
  test('throws UserUnAuthenticatedException when tokens are missing', () => {
    expect(() => assertAuthTokens(undefined)).toThrow(UserUnAuthenticatedException);
  });

  test('throws when accessToken is absent', () => {
    expect(() => assertAuthTokens({ accessToken: '' } as never)).toThrow(UserUnAuthenticatedException);
  });

  test('passes through when a valid access token is present', () => {
    expect(() => assertAuthTokens({ accessToken: { payload: {}, toString: () => 'at' } })).not.toThrow();
  });

  test('UserUnAuthenticatedException carries the Amplify-style name and message', () => {
    const e = new UserUnAuthenticatedException();
    expect(e).toBeInstanceOf(CognitoAuthError);
    expect(e.name).toBe('UserUnAuthenticatedException');
    expect(e.message).toContain('needs to be authenticated');
  });
});

describe('decodeJWT', () => {
  test('returns the payload and the original string', () => {
    const token = makeJwt({ sub: 'x', name: 'José' });
    const jwt = decodeJWT(token);
    expect(jwt.payload).toEqual({ sub: 'x', name: 'José' });
    expect(jwt.toString()).toBe(token);
    expect(`${jwt.toString()}`).toBe(token);
  });

  test.each(['a.b', 'a.!!!.c', `${b64url({})}.${Buffer.from([0xff, 0xfe]).toString('base64url')}.s`, `${b64url({})}.${b64url([1])}.s`])('rejects %p', (token) => {
    expect(() => decodeJWT(token)).toThrow();
  });

  describe('without TextDecoder, as on React Native', () => {
    const original = globalThis.TextDecoder;
    beforeEach(() => { delete (globalThis as { TextDecoder?: unknown }).TextDecoder; });
    afterEach(() => { globalThis.TextDecoder = original; });

    test('decodes non-ASCII claims', () => {
      expect(decodeJWT(makeJwt({ sub: 'x', name: 'José 日本 😀' })).payload).toEqual({ sub: 'x', name: 'José 日本 😀' });
    });

    test('rejects a payload that is not valid UTF-8', () => {
      expect(() => decodeJWT(`${b64url({})}.${Buffer.from([0x7b, 0xff, 0x7d]).toString('base64url')}.s`)).toThrow('Invalid token payload');
    });
  });
});

describe('byte and text helpers', () => {
  const sample = (length: number): Uint8Array => Uint8Array.from({ length }, (_, i) => (i * 151 + 7) & 0xff);
  const text = 'ascii é 日本 😀 \u0000 end';

  test('hex and base64 match Buffer for every length up to 64, and back', () => {
    for (const length of [...Array(65).keys(), 257]) {
      const bytes = sample(length);
      const reference = Buffer.from(bytes);
      expect(bytesToHex(bytes)).toBe(reference.toString('hex'));
      expect(bytesToBase64(bytes)).toBe(reference.toString('base64'));
      expect(Array.from(hexToBytes(reference.toString('hex')))).toEqual(Array.from(bytes));
      expect(Array.from(base64ToBytes(reference.toString('base64')))).toEqual(Array.from(bytes));
      expect(Array.from(base64ToBytes(reference.toString('base64').replace(/=+$/, '')))).toEqual(Array.from(bytes));
    }
  });

  test('concatBytes joins the parts in order', () => {
    expect(Array.from(concatBytes(Uint8Array.of(1, 2), new Uint8Array(0), Uint8Array.of(3)))).toEqual([1, 2, 3]);
  });

  test.each([
    ['odd-length hex', () => hexToBytes('abc')],
    ['non-hex characters', () => hexToBytes('zz')],
    ['base64 with an invalid character', () => base64ToBytes('ab$d')],
    ['base64 of an impossible length', () => base64ToBytes('abcde')],
    ['base64 with padding in the middle', () => base64ToBytes('ab=c')],
  ])('%s is rejected', (_label, decode) => {
    expect(decode).toThrow(/^Invalid (hex|base64) string$/);
  });

  describe.each([
    ['with', false],
    ['without', true],
  ])('%s TextEncoder and TextDecoder', (_label, removeApis) => {
    const { TextEncoder: encoder, TextDecoder: decoder } = globalThis;
    beforeEach(() => {
      if (!removeApis) return;
      delete (globalThis as { TextEncoder?: unknown }).TextEncoder;
      delete (globalThis as { TextDecoder?: unknown }).TextDecoder;
    });
    afterEach(() => {
      globalThis.TextEncoder = encoder;
      globalThis.TextDecoder = decoder;
    });

    test('utf8Encode matches Buffer, including a lone surrogate', () => {
      for (const value of [text, 'lone \ud800 surrogate', '']) {
        expect(Array.from(utf8Encode(value))).toEqual(Array.from(Buffer.from(value, 'utf8')));
      }
    });

    test('utf8Decode reverses utf8Encode', () => {
      expect(utf8Decode(Uint8Array.from(Buffer.from(text, 'utf8')))).toBe(text);
    });

    test.each([
      ['a byte that never starts a character', [0xff]],
      ['a stray continuation byte', [0x80]],
      ['an overlong two-byte form', [0xc0, 0x80]],
      ['an overlong three-byte form', [0xe0, 0x80, 0x80]],
      ['an encoded surrogate', [0xed, 0xa0, 0x80]],
      ['a code point above U+10FFFF', [0xf4, 0x90, 0x80, 0x80]],
      ['a truncated sequence', [0xe2, 0x82]],
    ])('utf8Decode rejects %s', (_label, bytes) => {
      expect(() => utf8Decode(Uint8Array.from(bytes))).toThrow();
    });
  });
});
