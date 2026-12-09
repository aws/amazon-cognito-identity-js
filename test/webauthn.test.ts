import { jest } from '@jest/globals';
import {
  listWebAuthnCredentials,
  deleteWebAuthnCredential,
  associateWebAuthnCredential,
} from '../src/methods/webauthn';
import { convertArrayBufferToBase64Url } from '../src/passkey/convert';
import { UserUnAuthenticatedException } from '../src/types';

function ab(bytes: number[]): ArrayBuffer {
  return new Uint8Array(bytes).buffer;
}

function fakeResponse(status: number, body: unknown): Response {
  return { ok: status === 200, status, headers: new Headers(), json: async () => body } as Response;
}

function mockFetch(handlers: Record<string, (body: Record<string, unknown>) => unknown>) {
  const fn = jest.fn(async (_url: string, init: RequestInit) => {
    const target = (init.headers as Record<string, string>)['X-Amz-Target'].split('.')[1];
    const body = JSON.parse(init.body as string) as Record<string, unknown>;
    const handler = handlers[target];
    if (!handler) throw new Error(`unexpected operation: ${target}`);
    return fakeResponse(200, handler(body));
  });
  (global as unknown as { fetch: unknown }).fetch = fn;
  return fn;
}

describe('webauthn methods', () => {
  afterEach(() => {
    delete (global as any).window;
    delete (global as any).navigator;
    jest.restoreAllMocks();
  });

  test('listWebAuthnCredentials returns a single page and surfaces nextToken', async () => {
    const fn = mockFetch({
      ListWebAuthnCredentials: () => ({
        Credentials: [{
          CredentialId: 'c1',
          FriendlyCredentialName: 'Pixel',
          RelyingPartyId: 'example.com',
          AuthenticatorAttachment: 'platform',
          CreatedAt: 1700000000,
        }],
        NextToken: 'tok',
      }),
    });

    const out = await listWebAuthnCredentials('https://e', 'at', { pageSize: 10, nextToken: 'prev' });

    // exactly one call, no auto-pagination
    expect(fn).toHaveBeenCalledTimes(1);
    const body = JSON.parse((fn.mock.calls[0][1] as RequestInit).body as string);
    expect(body.MaxResults).toBe(10);
    expect(body.NextToken).toBe('prev');

    expect(out.nextToken).toBe('tok');
    expect(out.credentials).toHaveLength(1);
    expect(out.credentials[0]).toEqual({
      credentialId: 'c1',
      friendlyCredentialName: 'Pixel',
      relyingPartyId: 'example.com',
      authenticatorAttachment: 'platform',
      authenticatorTransports: undefined,
      createdAt: new Date(1700000000 * 1000),
    });
  });

  test('listWebAuthnCredentials omits paging params when none are given and returns no nextToken on the last page', async () => {
    const fn = mockFetch({
      ListWebAuthnCredentials: () => ({ Credentials: [{ CredentialId: 'c2' }] }),
    });

    const out = await listWebAuthnCredentials('https://e', 'at');

    const body = JSON.parse((fn.mock.calls[0][1] as RequestInit).body as string);
    expect(body.MaxResults).toBeUndefined();
    expect(body.NextToken).toBeUndefined();
    expect(out.nextToken).toBeUndefined();
    expect(out.credentials[0].credentialId).toBe('c2');
    expect(out.credentials[0].createdAt).toBeUndefined();
  });

  test('deleteWebAuthnCredential sends CredentialId', async () => {
    const fn = mockFetch({ DeleteWebAuthnCredential: () => ({}) });
    await deleteWebAuthnCredential('https://e', 'at', { credentialId: 'c1' });
    const init = fn.mock.calls[0][1] as RequestInit;
    expect((init.headers as Record<string, string>)['X-Amz-Target']).toBe('AWSCognitoIdentityProviderService.DeleteWebAuthnCredential');
    expect(JSON.parse(init.body as string).CredentialId).toBe('c1');
  });

  test('associateWebAuthnCredential runs the registration ceremony and sends the credential object', async () => {
    const creationOptions = {
      challenge: 'AQID',
      rp: { id: 'example.com', name: 'Example' },
      user: { id: 'BAUG', name: 'bob', displayName: 'Bob' },
      pubKeyCredParams: [{ type: 'public-key', alg: -7 }],
    };
    const fn = mockFetch({
      StartWebAuthnRegistration: () => ({ CredentialCreationOptions: creationOptions }),
      CompleteWebAuthnRegistration: () => ({}),
    });
    const createMock = jest.fn<(options: CredentialCreationOptions) => Promise<unknown>>(async () => ({
      id: 'new-cred',
      type: 'public-key',
      rawId: ab([1, 2, 3]),
      authenticatorAttachment: 'platform',
      getClientExtensionResults: () => ({}),
      response: { clientDataJSON: ab([1, 2, 3]), attestationObject: ab([4, 5, 6]) },
    }));
    (global as any).window = { isSecureContext: true, PublicKeyCredential: function () {} };
    (global as any).navigator = { credentials: { create: createMock } };

    await associateWebAuthnCredential('https://e', 'at');

    // create() received deserialized options (ArrayBuffer challenge)
    const createArg = createMock.mock.calls[0][0] as any;
    expect(createArg.publicKey.challenge).toBeInstanceOf(ArrayBuffer);

    // CompleteWebAuthnRegistration received Credential as an OBJECT (not a stringified map)
    const completeCall = fn.mock.calls.find(
      (c) => ((c[1] as RequestInit).headers as Record<string, string>)['X-Amz-Target'].endsWith('CompleteWebAuthnRegistration'),
    )!;
    const completeBody = JSON.parse((completeCall[1] as RequestInit).body as string);
    expect(typeof completeBody.Credential).toBe('object');
    expect(completeBody.Credential.id).toBe('new-cred');
    expect(completeBody.Credential.response.attestationObject).toBe(convertArrayBufferToBase64Url(ab([4, 5, 6])));
  });

  test('associateWebAuthnCredential throws when StartWebAuthnRegistration omits options', async () => {
    mockFetch({ StartWebAuthnRegistration: () => ({}) });
    await expect(associateWebAuthnCredential('https://e', 'at')).rejects.toMatchObject({ name: 'InvalidPasskeyRegistrationOptions' });
  });

  test('throws the typed error when not signed in', async () => {
    await expect(listWebAuthnCredentials('https://e', '')).rejects.toBeInstanceOf(UserUnAuthenticatedException);
    await expect(deleteWebAuthnCredential('https://e', '', { credentialId: 'c' })).rejects.toBeInstanceOf(UserUnAuthenticatedException);
    await expect(associateWebAuthnCredential('https://e', '')).rejects.toBeInstanceOf(UserUnAuthenticatedException);
  });
});
