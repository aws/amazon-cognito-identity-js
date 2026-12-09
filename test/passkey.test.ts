import { jest } from '@jest/globals';
import { convertArrayBufferToBase64Url, convertBase64UrlToArrayBuffer } from '../src/passkey/convert';
import { deserializeJsonToPkcGetOptions, serializePkcWithAssertionToJson } from '../src/passkey/serde';
import { getPasskey, getIsPasskeySupported, registerPasskey } from '../src/passkey/index';
import { PasskeyError } from '../src/types';

function ab(bytes: number[]): ArrayBuffer {
  return new Uint8Array(bytes).buffer;
}

function bytesOf(buffer: ArrayBuffer): number[] {
  return Array.from(new Uint8Array(buffer));
}

describe('passkey convert', () => {
  test('encodes an ArrayBuffer to base64url', () => {
    expect(convertArrayBufferToBase64Url(ab([1, 2, 3]))).toBe('AQID');
  });

  test('decodes base64url to the original bytes', () => {
    expect(bytesOf(convertBase64UrlToArrayBuffer('AQID'))).toEqual([1, 2, 3]);
    expect(bytesOf(convertBase64UrlToArrayBuffer('BAUG'))).toEqual([4, 5, 6]);
  });

  test('matches Node base64url for every length and byte value', () => {
    for (let len = 0; len <= 40; len++) {
      const bytes = Array.from({ length: len }, (_, i) => (i * 97 + len * 31 + 251) % 256);
      const expected = Buffer.from(bytes).toString('base64url');
      expect(convertArrayBufferToBase64Url(ab(bytes))).toBe(expected);
      expect(bytesOf(convertBase64UrlToArrayBuffer(expected))).toEqual(bytes);
    }
  });

  test('round-trips url-safe bytes without + / or = padding', () => {
    const encoded = convertArrayBufferToBase64Url(ab([251, 239, 255, 0, 16]));
    expect(encoded).toMatch(/^[A-Za-z0-9_-]*$/);
    expect(bytesOf(convertBase64UrlToArrayBuffer(encoded))).toEqual([251, 239, 255, 0, 16]);
  });
});

describe('passkey serde', () => {
  test('deserializeJsonToPkcGetOptions converts challenge and credential ids to buffers', () => {
    const opts = deserializeJsonToPkcGetOptions({
      challenge: 'AQID',
      timeout: 60000,
      rpId: 'example.com',
      userVerification: 'preferred',
      allowCredentials: [{ id: 'BAUG', type: 'public-key', transports: ['internal'] }],
    });

    expect(opts.challenge).toBeInstanceOf(ArrayBuffer);
    expect(bytesOf(opts.challenge as ArrayBuffer)).toEqual([1, 2, 3]);
    expect(opts.timeout).toBe(60000);
    expect(opts.rpId).toBe('example.com');
    expect(opts.userVerification).toBe('preferred');
    expect(opts.allowCredentials).toHaveLength(1);
    expect(bytesOf(opts.allowCredentials![0].id as ArrayBuffer)).toEqual([4, 5, 6]);
    expect(opts.allowCredentials![0].type).toBe('public-key');
  });

  const fakeCredential = {
    id: 'cred-id',
    type: 'public-key',
    rawId: ab([10, 11, 12]),
    authenticatorAttachment: 'platform',
    getClientExtensionResults: () => ({}),
    response: {
      clientDataJSON: ab([1, 2, 3]),
      authenticatorData: ab([4, 5, 6]),
      signature: ab([7, 8, 9]),
      userHandle: ab([13, 14]),
    },
  };

  test('serializePkcWithAssertionToJson base64url-encodes all binary fields', () => {
    const json = serializePkcWithAssertionToJson(fakeCredential as any);
    expect(json.id).toBe('cred-id');
    expect(json.type).toBe('public-key');
    expect(json.rawId).toBe(convertArrayBufferToBase64Url(ab([10, 11, 12])));
    expect(json.authenticatorAttachment).toBe('platform');
    expect(json.response.clientDataJSON).toBe('AQID');
    expect(json.response.authenticatorData).toBe(convertArrayBufferToBase64Url(ab([4, 5, 6])));
    expect(json.response.signature).toBe(convertArrayBufferToBase64Url(ab([7, 8, 9])));
    expect(json.response.userHandle).toBe(convertArrayBufferToBase64Url(ab([13, 14])));
  });

  test('serializePkcWithAssertionToJson omits optional fields when absent', () => {
    const json = serializePkcWithAssertionToJson({
      id: 'c',
      type: 'public-key',
      rawId: ab([1]),
      authenticatorAttachment: null,
      getClientExtensionResults: () => ({}),
      response: { clientDataJSON: ab([1]), authenticatorData: ab([2]), signature: ab([3]) },
    } as any);
    expect(json.response.userHandle).toBeUndefined();
    expect(json.authenticatorAttachment).toBeUndefined();
  });
});

describe('getPasskey', () => {
  afterEach(() => {
    delete (global as any).window;
    delete (global as any).navigator;
    jest.restoreAllMocks();
  });

  test('throws when passkeys are not supported', async () => {
    delete (global as any).window;
    delete (global as any).navigator;
    expect(getIsPasskeySupported()).toBe(false);
    await expect(getPasskey({ challenge: 'AQID' })).rejects.toMatchObject({ name: 'PasskeyNotSupported' });
  });

  test('runs the ceremony and returns the serialized assertion', async () => {
    const credential = {
      id: 'cred-id',
      type: 'public-key',
      rawId: ab([10, 11, 12]),
      authenticatorAttachment: 'platform',
      getClientExtensionResults: () => ({}),
      response: {
        clientDataJSON: ab([1, 2, 3]),
        authenticatorData: ab([4, 5, 6]),
        signature: ab([7, 8, 9]),
        userHandle: null,
      },
    };
    const getMock = jest.fn<(options: CredentialRequestOptions) => Promise<unknown>>(async () => credential);
    (global as any).window = { isSecureContext: true, PublicKeyCredential: function () {} };
    (global as any).navigator = { credentials: { get: getMock } };

    const out = await getPasskey({ challenge: 'AQID', allowCredentials: [{ id: 'BAUG', type: 'public-key' }] });

    expect(out.id).toBe('cred-id');
    expect(out.response.signature).toBe(convertArrayBufferToBase64Url(ab([7, 8, 9])));
    // navigator.credentials.get received a deserialized (ArrayBuffer) challenge
    const arg = getMock.mock.calls[0][0] as any;
    expect(arg.publicKey.challenge).toBeInstanceOf(ArrayBuffer);
    expect(bytesOf(arg.publicKey.challenge)).toEqual([1, 2, 3]);
  });
});

describe('passkey support and errors', () => {
  afterEach(() => {
    delete (global as any).window;
    delete (global as any).navigator;
  });

  const creationOptions = {
    challenge: 'AQID',
    rp: { id: 'example.com', name: 'Example' },
    user: { id: 'BAUG', name: 'bob', displayName: 'Bob' },
    pubKeyCredParams: [{ type: 'public-key', alg: -7 }],
  };

  function domError(name: string): Error {
    const err = new Error(name);
    err.name = name;
    return err;
  }

  test('is not supported outside a secure context', async () => {
    (global as any).window = { isSecureContext: false, PublicKeyCredential: function () {} };
    (global as any).navigator = { credentials: { get: async () => null } };
    await expect(getPasskey({ challenge: 'AQID' })).rejects.toMatchObject({ name: 'PasskeyNotSupported' });
  });

  test('is not supported when PublicKeyCredential is not a function', async () => {
    (global as any).window = { isSecureContext: true, PublicKeyCredential: {} };
    (global as any).navigator = { credentials: { get: async () => null } };
    await expect(getPasskey({ challenge: 'AQID' })).rejects.toMatchObject({ name: 'PasskeyNotSupported' });
  });

  test('a canceled sign-in ceremony throws PasskeyAuthenticationCanceled with the browser error attached', async () => {
    const cause = domError('NotAllowedError');
    (global as any).window = { isSecureContext: true, PublicKeyCredential: function () {} };
    (global as any).navigator = { credentials: { get: async () => { throw cause; } } };
    const err = await getPasskey({ challenge: 'AQID' }).catch((e: unknown) => e);
    expect(err).toBeInstanceOf(PasskeyError);
    expect(err).toMatchObject({ name: 'PasskeyAuthenticationCanceled', underlyingError: cause });
  });

  test('an empty authenticator response throws PasskeyRetrievalFailed', async () => {
    (global as any).window = { isSecureContext: true, PublicKeyCredential: function () {} };
    (global as any).navigator = { credentials: { get: async () => null } };
    await expect(getPasskey({ challenge: 'AQID' })).rejects.toMatchObject({ name: 'PasskeyRetrievalFailed' });
  });

  test.each([
    ['InvalidStateError', 'PasskeyAlreadyExists'],
    ['NotAllowedError', 'PasskeyRegistrationCanceled'],
    ['AbortError', 'PasskeyOperationAborted'],
    ['SecurityError', 'RelyingPartyMismatch'],
    ['SomethingElse', 'Unknown'],
  ])('registration %s maps to %s', async (browserError, code) => {
    (global as any).window = { isSecureContext: true, PublicKeyCredential: function () {} };
    (global as any).navigator = { credentials: { create: async () => { throw domError(browserError); } } };
    await expect(registerPasskey(creationOptions)).rejects.toMatchObject({ name: code });
  });
});
