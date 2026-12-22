import { jest } from '@jest/globals';
import { CookieStorageAdapter, computeSecretHash, createCognitoServerAuth } from '../src/server/index';
import { resetTokenVerifiers } from '../src/server/verifiedStorage';
import { createSigningKey, unsignedJwt } from './support/signedJwt';
import type { SigningKey } from './support/signedJwt';

const jwksResponse = (key: SigningKey): Response => ({
  ok: true,
  status: 200,
  headers: new Headers(),
  arrayBuffer: async () => new TextEncoder().encode(JSON.stringify(key.jwks)).buffer,
} as unknown as Response);
import { CognitoAuth, resetSignInStateStore } from '../src/auth';
import { createHmac } from 'crypto';
import { AutoSignInException, UserUnAuthenticatedException } from '../src/types';

describe('CookieStorageAdapter', () => {
  test('round-trips a value under the client-prefixed key', async () => {
    const a = new CookieStorageAdapter('client1');
    await a.setItem('idToken', 'abc');
    expect(await a.getItem('idToken')).toBe('abc');
    expect(await a.getItem('missing')).toBeNull();
  });

  test('getSetCookieHeaders emits only changed cookies with secure attributes', async () => {
    const a = new CookieStorageAdapter('client1');
    await a.setItem('idToken', 'abc');
    const headers = a.getSetCookieHeaders();
    expect(headers).toHaveLength(1);
    const h = headers[0];
    expect(h).toContain('CognitoAuth.client1.idToken=abc');
    expect(h).toContain('HttpOnly');
    expect(h).toContain('Secure');
    expect(h).toContain('SameSite=Lax');
    expect(h).toContain('Path=/');
  });

  test('cookies only loaded from the request are not re-emitted', async () => {
    const a = new CookieStorageAdapter('client1');
    a.loadFromRequest('CognitoAuth.client1.idToken=xyz; other=1');
    expect(await a.getItem('idToken')).toBe('xyz');
    expect(a.getSetCookieHeaders()).toHaveLength(0);
  });

  test('removeItem emits an expiring header', async () => {
    const a = new CookieStorageAdapter('client1');
    a.loadFromRequest('CognitoAuth.client1.idToken=xyz');
    await a.removeItem('idToken');
    const headers = a.getSetCookieHeaders();
    expect(headers).toHaveLength(1);
    expect(headers[0]).toContain('CognitoAuth.client1.idToken=');
    expect(headers[0]).toContain('Max-Age=0');
  });

  test('loadFromRequest matches the full prefix delimiter, not other clients', async () => {
    const a = new CookieStorageAdapter('client1');
    a.loadFromRequest('CognitoAuth.client12.idToken=leak; CognitoAuth.client1.idToken=mine');
    expect(await a.getItem('idToken')).toBe('mine');
  });

  test('values are percent-encoded on write and decoded on read (survives special chars)', async () => {
    const writer = new CookieStorageAdapter('client1');
    await writer.setItem('k', 'a b;c');
    const cookiePair = writer.getSetCookieHeaders()[0].split(';')[0]; // name=encodedvalue
    expect(cookiePair).toContain('%20');
    expect(cookiePair).toContain('%3B');

    const reader = new CookieStorageAdapter('client1');
    reader.loadFromRequest(cookiePair);
    expect(await reader.getItem('k')).toBe('a b;c');
  });

  test('malformed percent-encoding in a cookie is ignored, not thrown', async () => {
    const a = new CookieStorageAdapter('client1');
    expect(() => a.loadFromRequest('CognitoAuth.client1.bad=%zz')).not.toThrow();
    expect(await a.getItem('bad')).toBeNull();
  });
});

describe('computeSecretHash', () => {
  test('an empty secret throws a CognitoAuthError named ConfigurationException', () => {
    expect(() => computeSecretHash('', 'bob', 'client1')).toThrow(expect.objectContaining({ name: 'ConfigurationException' }) as unknown as Error);
  });

  test('is HMAC-SHA256 of username+clientId keyed by the secret, base64', () => {
    const expected = createHmac('sha256', 'the-secret').update('bob' + 'client1').digest('base64');
    expect(computeSecretHash('the-secret', 'bob', 'client1')).toBe(expected);
  });

  test('order is username then clientId (not reversed)', () => {
    const reversed = createHmac('sha256', 'the-secret').update('client1' + 'bob').digest('base64');
    expect(computeSecretHash('the-secret', 'bob', 'client1')).not.toBe(reversed);
  });
});

describe('server: per-request sign-in state', () => {
  const CONFIG = { userPoolId: 'us-east-1_pool', clientId: 'client1', region: 'us-east-1' };
  const sent: { target: string; body: Record<string, unknown> }[] = [];

  beforeEach(() => {
    sent.length = 0;
    (global as unknown as { fetch: unknown }).fetch = jest.fn(async (_url: string, init: RequestInit) => {
      const target = (init.headers as Record<string, string>)['X-Amz-Target'].split('.')[1];
      const body = JSON.parse(init.body as string) as Record<string, unknown>;
      sent.push({ target, body });
      const json = target === 'InitiateAuth'
        ? { ChallengeName: 'SOFTWARE_TOKEN_MFA', Session: 'session-a', ChallengeParameters: { USERNAME: 'alice' } }
        : { ChallengeName: 'SOFTWARE_TOKEN_MFA', Session: 'session-a2', ChallengeParameters: { USERNAME: 'alice' } };
      return { ok: true, status: 200, headers: new Headers(), json: async () => json } as Response;
    });
  });
  afterEach(() => { resetTokenVerifiers(); resetSignInStateStore(); jest.restoreAllMocks(); });

  test('a request without the user\'s cookies cannot continue their sign-in', async () => {
    const base = createCognitoServerAuth(CONFIG);
    const alice = new CookieStorageAdapter('client1');
    await base.forRequest(alice).signIn({ username: 'alice', password: 'p', options: { authFlowType: 'USER_PASSWORD_AUTH' } });

    await expect(base.forRequest(new CookieStorageAdapter('client1')).confirmSignIn({ challengeResponse: '123456' }))
      .rejects.toThrow('No pending sign-in challenge');
    expect(sent.map((c) => c.target)).toEqual(['InitiateAuth']);
  });

  test('the same browser continues its sign-in in the next request from its cookie', async () => {
    const base = createCognitoServerAuth(CONFIG);
    const first = new CookieStorageAdapter('client1');
    await base.forRequest(first).signIn({ username: 'alice', password: 'p', options: { authFlowType: 'USER_PASSWORD_AUTH' } });
    const cookie = first.getSetCookieHeaders().map((h) => h.split(';')[0]).join('; ');
    expect(cookie).toContain('CognitoAuth.client1.signInState=');

    const next = new CookieStorageAdapter('client1');
    next.loadFromRequest(cookie);
    await base.forRequest(next).confirmSignIn({ challengeResponse: '123456' });

    const respond = sent.find((c) => c.target === 'RespondToAuthChallenge');
    expect(respond?.body['Session']).toBe('session-a');
    expect((respond?.body['ChallengeResponses'] as Record<string, string>)['USERNAME']).toBe('alice');
  });
});

test('the server entry sends each request through the fetch option', async () => {
  const globalFetch = jest.fn(async () => { throw new Error('global fetch should not be called'); });
  (global as unknown as { fetch: unknown }).fetch = globalFetch;
  const customFetch = jest.fn<(url: string, init: RequestInit) => Promise<Response>>(async () => ({
    ok: true, status: 200, headers: new Headers(), json: async () => ({ ChallengeName: 'SOFTWARE_TOKEN_MFA', Session: 's', ChallengeParameters: { USERNAME: 'alice' } }),
  }) as Response);
  const serverAuth = createCognitoServerAuth({ userPoolId: 'us-east-1_pool', clientId: 'client1', region: 'us-east-1', fetch: customFetch });

  const out = await serverAuth.forRequest(new CookieStorageAdapter('client1')).signIn({ username: 'alice', password: 'p', options: { authFlowType: 'USER_PASSWORD_AUTH' } });

  expect(out.nextStep.signInStep).toBe('CONFIRM_SIGN_IN_WITH_TOTP_CODE');
  expect((customFetch.mock.calls[0][1].headers as Record<string, string>)['X-Amz-Target']).toBe('AWSCognitoIdentityProviderService.InitiateAuth');
  expect(globalFetch).not.toHaveBeenCalled();
  resetSignInStateStore();
});

describe('server: auto sign-in across requests', () => {
  const CONFIG = { userPoolId: 'us-east-1_pool', clientId: 'client1', region: 'us-east-1' };
  const sent: { url: string; target: string; body: Record<string, unknown> }[] = [];
  const jwt = (claims: Record<string, unknown>) =>
    `${Buffer.from('{"alg":"none"}').toString('base64url')}.${Buffer.from(JSON.stringify(claims)).toString('base64url')}.sig`;

  beforeEach(() => {
    sent.length = 0;
    const now = Math.floor(Date.now() / 1000);
    (global as unknown as { fetch: unknown }).fetch = jest.fn(async (url: string, init: RequestInit) => {
      const target = (init.headers as Record<string, string>)['X-Amz-Target'].split('.')[1];
      const body = JSON.parse(init.body as string) as Record<string, unknown>;
      sent.push({ url, target, body });
      const json = target === 'SignUp' ? { UserConfirmed: false, UserSub: 'sub-1', Session: 'signup-session' }
        : target === 'ConfirmSignUp' ? { Session: 'confirm-session' }
          : { AuthenticationResult: { IdToken: jwt({ iat: now, exp: now + 3600 }), AccessToken: jwt({ sub: 'sub-1', username: 'alice', iat: now, exp: now + 3600 }), RefreshToken: 'r1' } };
      return { ok: true, status: 200, headers: new Headers(), json: async () => json } as Response;
    });
  });
  afterEach(() => { resetTokenVerifiers(); resetSignInStateStore(); jest.restoreAllMocks(); });

  function browser() {
    const jar = new Map<string, string>();
    return {
      jar,
      request(): CookieStorageAdapter {
        const storage = new CookieStorageAdapter('client1');
        storage.loadFromRequest([...jar].map(([name, value]) => `${name}=${value}`).join('; '));
        return storage;
      },
      respond(storage: CookieStorageAdapter): void {
        for (const header of storage.getSetCookieHeaders()) {
          const pair = header.split(';')[0];
          const name = pair.slice(0, pair.indexOf('='));
          if (header.includes('Max-Age=0')) jar.delete(name);
          else jar.set(name, pair.slice(name.length + 1));
        }
      },
    };
  }

  async function inRequest<T>(client: ReturnType<typeof browser>, run: (auth: CognitoAuth) => Promise<T>): Promise<T> {
    const storage = client.request();
    const result = await run(createCognitoServerAuth(CONFIG).forRequest(storage));
    client.respond(storage);
    return result;
  }

  const AUTO_COOKIE = 'CognitoAuth.client1.autoSignInState';
  const SIGN_UP_COOKIE = 'CognitoAuth.client1.signUpState';

  test('a USER_AUTH auto sign-in finishes in a later request with the Session from ConfirmSignUp', async () => {
    const client = browser();
    const signUp = await inRequest(client, (auth) => auth.signUp({ username: 'alice', options: { userAttributes: { email: 'a@example.com' }, autoSignIn: { authFlowType: 'USER_AUTH' } } }));
    const confirm = await inRequest(client, (auth) => auth.confirmSignUp({ username: 'alice', confirmationCode: '123456' }));
    const signIn = await inRequest(client, (auth) => auth.autoSignIn());

    expect(signUp.nextStep.signUpStep).toBe('CONFIRM_SIGN_UP');
    expect(confirm.nextStep.signUpStep).toBe('COMPLETE_AUTO_SIGN_IN');
    expect(signIn).toEqual({ isSignedIn: true, nextStep: { signInStep: 'DONE' } });
    expect(sent[2]).toMatchObject({ target: 'InitiateAuth', body: { AuthFlow: 'USER_AUTH', Session: 'confirm-session', AuthParameters: { USERNAME: 'alice' } } });
    expect([...client.jar.keys()]).not.toContain(AUTO_COOKIE);
  });

  test('confirmSignUp in a later request sends the Session that signUp returned', async () => {
    const client = browser();
    await inRequest(client, (auth) => auth.signUp({ username: 'alice', password: 'Secret-Passw0rd!' }));
    expect([...client.jar.keys()]).toContain(SIGN_UP_COOKIE);

    await inRequest(client, (auth) => auth.confirmSignUp({ username: 'alice', confirmationCode: '123456' }));

    expect(sent[1]).toMatchObject({ target: 'ConfirmSignUp', body: { Username: 'alice', Session: 'signup-session' } });
    expect([...client.jar.keys()]).not.toContain(SIGN_UP_COOKIE);
  });

  test('the saved auto sign-in never contains the password', async () => {
    const client = browser();
    await inRequest(client, (auth) => auth.signUp({ username: 'alice', password: 'Secret-Passw0rd!', options: { autoSignIn: { authFlowType: 'USER_AUTH' } } }));

    expect(decodeURIComponent(client.jar.get(AUTO_COOKIE) ?? '')).toMatch(/"username":"alice"/);
    expect([...client.jar.values()].map(decodeURIComponent).join(' ')).not.toContain('Secret-Passw0rd!');
  });

  test('a password auto sign-in is not saved, so a later request still ends at DONE', async () => {
    const client = browser();
    await inRequest(client, (auth) => auth.signUp({ username: 'alice', password: 'Secret-Passw0rd!', options: { autoSignIn: true } }));
    const confirm = await inRequest(client, (auth) => auth.confirmSignUp({ username: 'alice', confirmationCode: '123456' }));

    expect([...client.jar.keys()]).not.toContain(AUTO_COOKIE);
    expect(confirm.nextStep.signUpStep).toBe('DONE');
  });

  test.each<[string, (auth: CognitoAuth) => Promise<unknown>]>([
    ['signIn', (auth) => auth.signIn({ username: 'alice', password: 'p', options: { authFlowType: 'USER_PASSWORD_AUTH' } })],
    ['a password signUp', (auth) => auth.signUp({ username: 'bob', password: 'p', options: { autoSignIn: true } })],
  ])('%s in a later request cancels the saved auto sign-in', async (_label, run) => {
    const client = browser();
    await inRequest(client, (auth) => auth.signUp({ username: 'alice', options: { autoSignIn: { authFlowType: 'USER_AUTH' } } }));
    expect([...client.jar.keys()]).toContain(AUTO_COOKIE);

    await inRequest(client, run);
    await expect(inRequest(client, (auth) => auth.autoSignIn())).rejects.toBeInstanceOf(AutoSignInException);

    expect([...client.jar.keys()]).not.toContain(AUTO_COOKIE);
  });

  test('a region edited into the cookie cannot send the sign-in to another host', async () => {
    const client = browser();
    client.jar.set(AUTO_COOKIE, encodeURIComponent(JSON.stringify({
      username: 'alice', options: { authFlowType: 'USER_AUTH' }, session: 's', region: 'evil.example.com/x', ready: true, expiresAt: Date.now() + 60_000,
    })));

    await inRequest(client, (auth) => auth.autoSignIn());

    expect(sent.map((c) => c.url)).toEqual(['https://cognito-idp.us-east-1.amazonaws.com']);
  });
});

describe('server: sign-in state read back from a cookie', () => {
  const CONFIG = {
    userPoolId: 'us-east-1_pool',
    clientId: 'client1',
    region: 'us-east-1',
    mrrConfig: { operations: ['signIn' as const, 'confirmSignIn' as const], failoverRegion: () => 'us-west-2' },
  };
  const urls: string[] = [];

  beforeEach(() => {
    urls.length = 0;
    (global as unknown as { fetch: unknown }).fetch = jest.fn(async (url: string) => {
      urls.push(url);
      const json = { ChallengeName: 'SOFTWARE_TOKEN_MFA', Session: 'session-b', ChallengeParameters: { USERNAME: 'alice' } };
      return { ok: true, status: 200, headers: new Headers(), json: async () => json } as Response;
    });
  });
  afterEach(() => { resetTokenVerifiers(); resetSignInStateStore(); jest.restoreAllMocks(); });

  const withState = (state: Record<string, unknown>): CookieStorageAdapter => {
    const storage = new CookieStorageAdapter('client1');
    storage.loadFromRequest(`CognitoAuth.client1.signInState=${encodeURIComponent(JSON.stringify({ expiresAt: Date.now() + 60_000, ...state }))}`);
    return storage;
  };
  const pending = { kind: 'pending', username: 'alice', challengeName: 'SOFTWARE_TOKEN_MFA', session: 'session-a' };

  test.each<[string, Record<string, unknown>, string]>([
    ['an edited endpoint', { ...pending, endpoint: 'https://evil.example.com', region: 'us-east-1' }, 'https://cognito-idp.us-east-1.amazonaws.com'],
    ['an edited region', { ...pending, endpoint: 'https://evil.example.com', region: 'evil.example.com/x' }, 'https://cognito-idp.us-east-1.amazonaws.com'],
    ['a sign-in pinned to the replica', { ...pending, region: 'us-west-2' }, 'https://cognito-idp.us-west-2.amazonaws.com'],
  ])('confirmSignIn with %s calls only the real Cognito host for that region', async (_label, state, expected) => {
    await createCognitoServerAuth(CONFIG).forRequest(withState(state)).confirmSignIn({ challengeResponse: '123456' });

    expect(urls).toEqual([expected]);
  });

  test('a restart record with an edited region starts the next sign-in in the primary region', async () => {
    const storage = withState({ kind: 'restart', restartRegion: 'evil.example.com/x' });

    await createCognitoServerAuth(CONFIG).forRequest(storage).signIn({ username: 'alice', password: 'p', options: { authFlowType: 'USER_PASSWORD_AUTH' } });

    expect(urls).toEqual(['https://cognito-idp.us-east-1.amazonaws.com']);
  });

  test('the cookie keeps the region and no longer carries an endpoint URL', async () => {
    const storage = new CookieStorageAdapter('client1');
    await createCognitoServerAuth(CONFIG).forRequest(storage).signIn({ username: 'alice', password: 'p', options: { authFlowType: 'USER_PASSWORD_AUTH' } });

    const saved = JSON.parse((await storage.getItem('signInState')) ?? '{}') as Record<string, unknown>;
    expect(saved).toMatchObject({ kind: 'pending', region: 'us-east-1' });
    expect(Object.keys(saved)).not.toContain('endpoint');
  });
});

describe('server: pending sign-in writes', () => {
  const CONFIG = { userPoolId: 'us-east-1_pool', clientId: 'client1', region: 'us-east-1' };

  beforeEach(() => {
    (global as unknown as { fetch: unknown }).fetch = jest.fn(async () => ({
      ok: true,
      status: 200,
      headers: new Headers(),
      json: async () => ({ ChallengeName: 'SOFTWARE_TOKEN_MFA', Session: 'session-a', ChallengeParameters: { USERNAME: 'alice' } }),
    }) as Response);
  });
  afterEach(() => { resetTokenVerifiers(); resetSignInStateStore(); jest.restoreAllMocks(); });

  function slowStore(failOn?: string) {
    const data = new Map<string, string>();
    return {
      data,
      adapter: {
        getItem: async (k: string) => data.get(k) ?? null,
        setItem: async (k: string, v: string) => {
          await new Promise((r) => setTimeout(r, 20));
          if (k === failOn) throw new Error('store write failed');
          data.set(k, v);
        },
        removeItem: async (k: string) => {
          await new Promise((r) => setTimeout(r, 20));
          data.delete(k);
        },
      },
    };
  }

  test('autoSignIn removes an expired auto sign-in from a slow store before it throws', async () => {
    const { data, adapter } = slowStore();
    data.set('autoSignInState', JSON.stringify({ username: 'alice', options: { authFlowType: 'USER_AUTH' }, session: 's', ready: true, expiresAt: Date.now() - 1 }));

    await expect(new CognitoAuth(CONFIG).forRequest(adapter).autoSignIn()).rejects.toBeInstanceOf(AutoSignInException);

    expect([...data.keys()]).toEqual([]);
  });

  test('signIn returns only after the pending sign-in is saved by a slow store', async () => {
    const { data, adapter } = slowStore();
    await new CognitoAuth(CONFIG).forRequest(adapter).signIn({ username: 'alice', password: 'p', options: { authFlowType: 'USER_PASSWORD_AUTH' } });
    expect(data.get('signInState')).toContain('session-a');
  });

  test('signIn finishes removing a saved auto sign-in even when saving the sign-in state fails', async () => {
    const data = new Map([['autoSignInState', '{}']]);
    const adapter = {
      getItem: async (k: string) => data.get(k) ?? null,
      setItem: async (k: string, v: string) => {
        if (k === 'signInState') throw new Error('store write failed');
        data.set(k, v);
      },
      removeItem: async (k: string) => {
        if (k === 'autoSignInState') await new Promise((r) => setTimeout(r, 50));
        data.delete(k);
      },
    };

    await expect(new CognitoAuth(CONFIG).forRequest(adapter).signIn({ username: 'alice', password: 'p', options: { authFlowType: 'USER_PASSWORD_AUTH' } }))
      .rejects.toThrow('store write failed');

    expect([...data.keys()]).toEqual([]);
  });

  test('signIn fails when the pending sign-in cannot be saved', async () => {
    const { adapter } = slowStore('signInState');
    await expect(new CognitoAuth(CONFIG).forRequest(adapter).signIn({ username: 'alice', password: 'p', options: { authFlowType: 'USER_PASSWORD_AUTH' } }))
      .rejects.toThrow('store write failed');
  });
});

describe('server: confidential clients', () => {
  const CONFIG = { userPoolId: 'us-east-1_pool', clientId: 'client1', region: 'us-east-1', clientSecret: 'shh' };
  const hash = (username: string) => computeSecretHash('shh', username, 'client1');
  const sent: { target: string; body: Record<string, unknown> }[] = [];
  const jwt = (claims: Record<string, unknown>) =>
    `${Buffer.from('{"alg":"none"}').toString('base64url')}.${Buffer.from(JSON.stringify(claims)).toString('base64url')}.sig`;
  const ISS = 'https://cognito-idp.us-east-1.amazonaws.com/us-east-1_pool';
  let key: SigningKey;
  beforeAll(async () => { key = await createSigningKey(); });
  const signedId = (claims: Record<string, unknown>): Promise<string> =>
    key.sign({ iss: ISS, token_use: 'id', aud: 'client1', ...claims });
  const signedAccess = (claims: Record<string, unknown>): Promise<string> =>
    key.sign({ iss: ISS, token_use: 'access', client_id: 'client1', ...claims });

  beforeEach(() => {
    sent.length = 0;
    const now = Math.floor(Date.now() / 1000);
    (global as unknown as { fetch: unknown }).fetch = jest.fn(async (url: string, init: RequestInit) => {
      if (String(url).includes('/.well-known/jwks.json')) return jwksResponse(key);
      const target = (init.headers as Record<string, string>)['X-Amz-Target'].split('.')[1];
      const body = JSON.parse(init.body as string) as Record<string, unknown>;
      sent.push({ target, body });
      const json = target === 'InitiateAuth' || target === 'GetTokensFromRefreshToken'
        ? { AuthenticationResult: { IdToken: jwt({ iat: now, exp: now + 3600 }), AccessToken: jwt({ sub: 'sub-1', username: 'alice', iat: now, exp: now + 3600 }), RefreshToken: 'r1' } }
        : {};
      return { ok: true, status: 200, headers: new Headers(), json: async () => json } as Response;
    });
  });
  afterEach(() => { resetTokenVerifiers(); resetSignInStateStore(); jest.restoreAllMocks(); });

  test('a plain CognitoAuth with clientSecret points to the server entry', () => {
    expect(() => new CognitoAuth(CONFIG)).toThrow('createCognitoServerAuth');
  });

  test('the shared server instance refuses calls until forRequest gives it per-request storage', async () => {
    const auth = createCognitoServerAuth(CONFIG);
    await expect(auth.signIn({ username: 'alice', password: 'p', options: { authFlowType: 'USER_PASSWORD_AUTH' } }))
      .rejects.toMatchObject({ name: 'ConfigurationException', recoverySuggestion: expect.stringContaining('serverAuth.forRequest(storage)') });
    await expect(auth.signUp({ username: 'alice', password: 'p', options: { autoSignIn: true } })).rejects.toThrow('forRequest');
    await expect(auth.fetchAuthSession()).rejects.toThrow('forRequest');
    await expect(auth.getCurrentUser()).rejects.toThrow('forRequest');
    await expect(auth.signOut()).rejects.toThrow('forRequest');
    expect(sent).toHaveLength(0);
  });

  test('sign-in sends SECRET_HASH for the username', async () => {
    const auth = createCognitoServerAuth(CONFIG).forRequest(new CookieStorageAdapter('client1'));
    await auth.signIn({ username: 'alice', password: 'p', options: { authFlowType: 'USER_PASSWORD_AUTH' } });
    expect((sent[0].body['AuthParameters'] as Record<string, string>)['SECRET_HASH']).toBe(hash('alice'));
  });

  test('refresh calls GetTokensFromRefreshToken with the client secret', async () => {
    const now = Math.floor(Date.now() / 1000);
    const storage = new CookieStorageAdapter('client1');
    await storage.setItem('idToken', await signedId({ iat: now, exp: now + 10 }));
    await storage.setItem('accessToken', await signedAccess({ sub: 'sub-1', username: 'alice', iat: now, exp: now + 10 }));
    await storage.setItem('refreshToken', 'r0');
    await createCognitoServerAuth(CONFIG).forRequest(storage).fetchAuthSession();
    expect(sent).toEqual([{ target: 'GetTokensFromRefreshToken', body: { ClientId: 'client1', RefreshToken: 'r0', ClientSecret: 'shh' } }]);
  });

  test('a wrong client secret fails the refresh but keeps the session cookies', async () => {
    const now = Math.floor(Date.now() / 1000);
    const writer = new CookieStorageAdapter('client1');
    await writer.setItem('idToken', await signedId({ iat: now, exp: now + 3600 }));
    await writer.setItem('accessToken', await signedAccess({ sub: 'sub-1', username: 'alice', iat: now, exp: now + 3600 }));
    await writer.setItem('refreshToken', 'r0');
    const storage = new CookieStorageAdapter('client1');
    storage.loadFromRequest(writer.getSetCookieHeaders().map((header) => header.split(';')[0]).join('; '));
    (global as unknown as { fetch: unknown }).fetch = jest.fn(async (url: string) => {
      if (String(url).includes('/.well-known/jwks.json')) return jwksResponse(key);
      const json = { __type: 'NotAuthorizedException', message: 'Unable to verify secret hash for client client1' };
      return { ok: false, status: 400, headers: new Headers(), json: async () => json } as Response;
    });

    const auth = createCognitoServerAuth({ ...CONFIG, clientSecret: 'wrong' }).forRequest(storage);

    await expect(auth.fetchAuthSession({ forceRefresh: true })).rejects.toThrow('Unable to verify secret hash');
    expect(await storage.getItem('refreshToken')).toBe('r0');
    expect(storage.getSetCookieHeaders()).toEqual([]);
  });

  test('sign-up, confirm, resend, and password reset send SecretHash', async () => {
    const auth = createCognitoServerAuth(CONFIG).forRequest(new CookieStorageAdapter('client1'));
    await auth.signUp({ username: 'alice', password: 'p' }).catch(() => undefined);
    await auth.confirmSignUp({ username: 'alice', confirmationCode: '1' }).catch(() => undefined);
    await auth.resendSignUpCode({ username: 'alice' }).catch(() => undefined);
    await auth.resetPassword({ username: 'alice' }).catch(() => undefined);
    await auth.confirmResetPassword({ username: 'alice', confirmationCode: '1', newPassword: 'n' }).catch(() => undefined);
    const byTarget = Object.fromEntries(sent.map((c) => [c.target, c.body['SecretHash']]));
    expect(byTarget).toEqual({
      SignUp: hash('alice'),
      ConfirmSignUp: hash('alice'),
      ResendConfirmationCode: hash('alice'),
      ForgotPassword: hash('alice'),
      ConfirmForgotPassword: hash('alice'),
    });
  });

  test('sign-out revokes the refresh token with the client secret', async () => {
    const now = Math.floor(Date.now() / 1000);
    const storage = new CookieStorageAdapter('client1');
    await storage.setItem('idToken', await signedId({ iat: now, exp: now + 3600 }));
    await storage.setItem('accessToken', await signedAccess({ sub: 'sub-1', username: 'alice', origin_jti: 'o1', iat: now, exp: now + 3600 }));
    await storage.setItem('refreshToken', 'r0');
    await createCognitoServerAuth(CONFIG).forRequest(storage).signOut();
    expect(sent).toEqual([{ target: 'RevokeToken', body: { Token: 'r0', ClientId: 'client1', ClientSecret: 'shh' } }]);
  });

  test('a clientSecret function is called each time a secret is needed', async () => {
    const provider = jest.fn(async () => 'shh');
    const base = createCognitoServerAuth({ ...CONFIG, clientSecret: provider });
    const now = Math.floor(Date.now() / 1000);

    await base.forRequest(new CookieStorageAdapter('client1')).signIn({ username: 'alice', password: 'p', options: { authFlowType: 'USER_PASSWORD_AUTH' } });
    await base.forRequest(new CookieStorageAdapter('client1')).resetPassword({ username: 'alice' });
    const expiring = new CookieStorageAdapter('client1');
    await expiring.setItem('idToken', await signedId({ iat: now, exp: now + 10 }));
    await expiring.setItem('accessToken', await signedAccess({ sub: 'sub-1', username: 'alice', iat: now, exp: now + 10 }));
    await expiring.setItem('refreshToken', 'r0');
    await base.forRequest(expiring).fetchAuthSession();
    const signedIn = new CookieStorageAdapter('client1');
    await signedIn.setItem('idToken', await signedId({ iat: now, exp: now + 3600 }));
    await signedIn.setItem('accessToken', await signedAccess({ sub: 'sub-1', username: 'alice', origin_jti: 'o1', iat: now, exp: now + 3600 }));
    await signedIn.setItem('refreshToken', 'r9');
    await base.forRequest(signedIn).signOut();

    expect((sent[0].body['AuthParameters'] as Record<string, string>)['SECRET_HASH']).toBe(hash('alice'));
    expect(sent[1].body['SecretHash']).toBe(hash('alice'));
    expect(sent[2]).toMatchObject({ target: 'GetTokensFromRefreshToken', body: { ClientSecret: 'shh' } });
    expect(sent[3]).toMatchObject({ target: 'RevokeToken', body: { Token: 'r9', ClientSecret: 'shh' } });
    expect(provider).toHaveBeenCalledTimes(4);
  });

  test('a synchronous clientSecret function works too', async () => {
    const auth = createCognitoServerAuth({ ...CONFIG, clientSecret: () => 'shh' }).forRequest(new CookieStorageAdapter('client1'));
    await auth.signIn({ username: 'alice', password: 'p', options: { authFlowType: 'USER_PASSWORD_AUTH' } });
    expect((sent[0].body['AuthParameters'] as Record<string, string>)['SECRET_HASH']).toBe(hash('alice'));
  });

  test('an error thrown by the clientSecret function reaches the caller unchanged and sends nothing', async () => {
    const failure = new Error('secrets manager is down');
    const auth = createCognitoServerAuth({ ...CONFIG, clientSecret: async () => { throw failure; } }).forRequest(new CookieStorageAdapter('client1'));
    await expect(auth.signIn({ username: 'alice', password: 'p', options: { authFlowType: 'USER_PASSWORD_AUTH' } })).rejects.toBe(failure);
    expect(sent).toHaveLength(0);
  });

  test.each([
    ['an empty string', ''],
    ['a number', 42],
    ['undefined', undefined],
  ])('a clientSecret function that returns %s is rejected with a clear error', async (_label, value) => {
    const auth = createCognitoServerAuth({ ...CONFIG, clientSecret: (() => value) as () => string }).forRequest(new CookieStorageAdapter('client1'));
    await expect(auth.signIn({ username: 'alice', password: 'p', options: { authFlowType: 'USER_PASSWORD_AUTH' } }))
      .rejects.toThrow('clientSecret function must return a non-empty string');
    expect(sent).toHaveLength(0);
  });

  test.each([
    [{ value: 'shh' }, 'clientSecret must be a string or a function that returns one', 'as a function such as'],
    ['', 'clientSecret must not be empty', 'leave clientSecret out'],
  ])('clientSecret %p is rejected up front', (clientSecret, message, suggestion) => {
    expect(() => createCognitoServerAuth({ ...CONFIG, clientSecret: clientSecret as string }))
      .toThrow(expect.objectContaining({ message, recoverySuggestion: expect.stringContaining(suggestion) }) as unknown as Error);
  });

  test('a public client sends no secret hash', async () => {
    const auth = createCognitoServerAuth({ userPoolId: 'us-east-1_pool', clientId: 'client1', region: 'us-east-1' });
    await auth.forRequest(new CookieStorageAdapter('client1')).signIn({ username: 'alice', password: 'p', options: { authFlowType: 'USER_PASSWORD_AUTH' } });
    expect(sent[0].body['AuthParameters']).not.toHaveProperty('SECRET_HASH');
  });
});

describe('CookieStorageAdapter chunking', () => {
  const nameOf = (header: string): string => header.split('=')[0];
  afterEach(() => { jest.restoreAllMocks(); });

  test('warns once when the session cookies pass 8 KB, not on every request', async () => {
    const warn = jest.spyOn(console, 'warn').mockImplementation(() => undefined);
    for (const clientId of ['client-a', 'client-a', 'client-b']) {
      const storage = new CookieStorageAdapter(clientId);
      await storage.setItem('idToken', 'i'.repeat(4500));
      await storage.setItem('accessToken', 'a'.repeat(4500));
      storage.getSetCookieHeaders();
    }

    expect(warn).toHaveBeenCalledTimes(1);
    expect(warn.mock.calls[0][0]).toMatch(/cookies total \d+ bytes.*HTTP 431.*session store/);
  });

  test('does not warn about a session that fits under 8 KB', async () => {
    const warn = jest.spyOn(console, 'warn').mockImplementation(() => undefined);
    const storage = new CookieStorageAdapter('client1');
    await storage.setItem('idToken', 'i'.repeat(3000));
    await storage.setItem('accessToken', 'a'.repeat(3000));

    storage.getSetCookieHeaders();

    expect(warn).not.toHaveBeenCalled();
  });

  test('a value that fits stays in one cookie', async () => {
    const storage = new CookieStorageAdapter('client1');
    await storage.setItem('accessToken', 'a'.repeat(100));

    const headers = storage.getSetCookieHeaders();
    expect(headers.map(nameOf)).toEqual(['CognitoAuth.client1.accessToken']);
    expect(await storage.getItem('accessToken')).toBe('a'.repeat(100));
  });

  test('an oversized value is split across numbered cookies that each stay under the limit', async () => {
    const storage = new CookieStorageAdapter('client1', { maxCookieSize: 200 });
    const value = 'b'.repeat(900);
    await storage.setItem('idToken', value);

    const headers = storage.getSetCookieHeaders();
    expect(headers.length).toBeGreaterThan(1);
    expect(headers.map(nameOf)).toEqual(headers.map((_, i) => `CognitoAuth.client1.idToken.${i}`));
    for (const header of headers) expect(header.split(';')[0].length).toBeLessThanOrEqual(200);
    expect(await storage.getItem('idToken')).toBe(value);
  });

  test('chunks survive a round trip through a request cookie header', async () => {
    const writer = new CookieStorageAdapter('client1', { maxCookieSize: 200 });
    const value = 'c'.repeat(900);
    await writer.setItem('idToken', value);
    const header = writer.getSetCookieHeaders().map((h) => h.split(';')[0]).join('; ');

    const reader = new CookieStorageAdapter('client1', { maxCookieSize: 200 });
    reader.loadFromRequest(header);
    expect(await reader.getItem('idToken')).toBe(value);
  });

  test('percent-encoded values are measured encoded, so each cookie still fits', async () => {
    const storage = new CookieStorageAdapter('client1', { maxCookieSize: 200 });
    const value = 'é'.repeat(300);
    await storage.setItem('idToken', value);

    const headers = storage.getSetCookieHeaders();
    for (const header of headers) expect(header.split(';')[0].length).toBeLessThanOrEqual(200);
    expect(await storage.getItem('idToken')).toBe(value);
  });

  test('a value with astral characters splits between whole code points', async () => {
    const storage = new CookieStorageAdapter('client1', { maxCookieSize: 200 });
    const value = '🙂'.repeat(200);
    await storage.setItem('idToken', value);

    const headers = storage.getSetCookieHeaders();
    expect(headers.length).toBeGreaterThan(1);
    for (const header of headers) expect(header.split(';')[0].length).toBeLessThanOrEqual(200);
    expect(await storage.getItem('idToken')).toBe(value);
  });

  test('shrinking from several chunks to one expires the leftover chunks', async () => {
    const storage = new CookieStorageAdapter('client1', { maxCookieSize: 200 });
    await storage.setItem('idToken', 'd'.repeat(900));
    const chunkNames = storage.getSetCookieHeaders().map(nameOf).sort();
    expect(chunkNames.length).toBeGreaterThan(1);

    await storage.setItem('idToken', 'short');
    const headers = storage.getSetCookieHeaders();

    expect(headers.filter((h) => h.includes('Max-Age=0')).map(nameOf).sort()).toEqual(chunkNames);
    expect(headers.filter((h) => !h.includes('Max-Age=0')).map(nameOf)).toEqual(['CognitoAuth.client1.idToken']);
    expect(await storage.getItem('idToken')).toBe('short');
  });

  test('growing from one cookie to several expires the single cookie', async () => {
    const storage = new CookieStorageAdapter('client1', { maxCookieSize: 200 });
    await storage.setItem('idToken', 'short');
    storage.getSetCookieHeaders();

    await storage.setItem('idToken', 'e'.repeat(900));
    const headers = storage.getSetCookieHeaders();

    expect(headers.filter((h) => h.includes('Max-Age=0')).map(nameOf)).toEqual(['CognitoAuth.client1.idToken']);
    expect(await storage.getItem('idToken')).toBe('e'.repeat(900));
  });

  test('removeItem expires every chunk', async () => {
    const storage = new CookieStorageAdapter('client1', { maxCookieSize: 200 });
    await storage.setItem('idToken', 'f'.repeat(900));
    const chunkNames = storage.getSetCookieHeaders().map(nameOf).sort();

    await storage.removeItem('idToken');
    const headers = storage.getSetCookieHeaders();

    expect(headers.every((h) => h.includes('Max-Age=0'))).toBe(true);
    expect(headers.map(nameOf).sort()).toEqual(chunkNames);
    expect(await storage.getItem('idToken')).toBeNull();
  });

  test('a chunked key does not disturb a neighbouring key', async () => {
    const storage = new CookieStorageAdapter('client1', { maxCookieSize: 200 });
    await storage.setItem('idToken', 'g'.repeat(900));
    await storage.setItem('refreshToken', 'r0');

    expect(await storage.getItem('idToken')).toBe('g'.repeat(900));
    expect(await storage.getItem('refreshToken')).toBe('r0');

    await storage.removeItem('idToken');
    expect(await storage.getItem('refreshToken')).toBe('r0');
  });
});

describe('computeSecretHash matches Node crypto', () => {
  // The pure-JS HMAC replaced createHmac so /server can run where Node APIs are
  // absent. A byte difference here would break every confidential-client call,
  // so each case is checked against Node's own implementation.
  const viaNode = (secret: string, username: string, clientId: string): string =>
    createHmac('sha256', secret).update(username + clientId).digest('base64');

  const cases: [string, string, string, string][] = [
    ['typical', 'sh3cr3t', 'alice', 'client1'],
    ['empty username', 'sh3cr3t', '', 'client1'],
    ['key shorter than the block size', 'k'.repeat(16), 'alice', 'client1'],
    ['key exactly the block size', 'k'.repeat(64), 'alice', 'client1'],
    ['key longer than the block size', 'k'.repeat(100), 'alice', 'client1'],
    ['non-ASCII username', 'sh3cr3t', 'josé', 'client1'],
    ['non-ASCII secret', 'sécrèt', 'alice', 'client1'],
    ['astral characters', 'sh3cr3t', '🙂alice', 'client1'],
    ['long username', 'sh3cr3t', 'a'.repeat(300), 'client1'],
  ];

  for (const [name, secret, username, clientId] of cases) {
    test(name, () => {
      expect(computeSecretHash(secret, username, clientId)).toBe(viaNode(secret, username, clientId));
    });
  }

  test('an empty secret is rejected rather than hashed without a key', () => {
    expect(() => computeSecretHash('', 'alice', 'client1')).toThrow('clientSecret is required');
  });
});

describe('server: public clients', () => {
  // The server entry has to serve public clients too, not just confidential
  // ones, so a cookie-backed server app with no secret gets the same
  // per-request guard and storage.
  const CONFIG = { userPoolId: 'us-east-1_pool', clientId: 'client1', region: 'us-east-1' };
  const sent: { target: string; body: Record<string, unknown> }[] = [];
  const jwt = (claims: Record<string, unknown>) =>
    `${Buffer.from('{"alg":"none"}').toString('base64url')}.${Buffer.from(JSON.stringify(claims)).toString('base64url')}.sig`;
  const ISS = 'https://cognito-idp.us-east-1.amazonaws.com/us-east-1_pool';
  let key: SigningKey;
  beforeAll(async () => { key = await createSigningKey(); });
  const signedId = (claims: Record<string, unknown>): Promise<string> =>
    key.sign({ iss: ISS, token_use: 'id', aud: 'client1', ...claims });
  const signedAccess = (claims: Record<string, unknown>): Promise<string> =>
    key.sign({ iss: ISS, token_use: 'access', client_id: 'client1', ...claims });

  beforeEach(() => {
    sent.length = 0;
    const now = Math.floor(Date.now() / 1000);
    (global as unknown as { fetch: unknown }).fetch = jest.fn(async (url: string, init: RequestInit) => {
      if (String(url).includes('/.well-known/jwks.json')) return jwksResponse(key);
      const target = (init.headers as Record<string, string>)['X-Amz-Target'].split('.')[1];
      const body = JSON.parse(init.body as string) as Record<string, unknown>;
      sent.push({ target, body });
      const json = target === 'InitiateAuth' || target === 'GetTokensFromRefreshToken'
        ? { AuthenticationResult: { IdToken: jwt({ iat: now, exp: now + 3600 }), AccessToken: jwt({ sub: 'sub-1', username: 'alice', iat: now, exp: now + 3600 }), RefreshToken: 'r1' } }
        : {};
      return { ok: true, status: 200, headers: new Headers(), json: async () => json } as Response;
    });
  });
  afterEach(() => { resetTokenVerifiers(); resetSignInStateStore(); jest.restoreAllMocks(); });

  test('the server entry accepts a config with no client secret', () => {
    expect(() => createCognitoServerAuth(CONFIG)).not.toThrow();
  });

  test('a plain CognitoAuth handed a request cookie jar points to the server entry', () => {
    expect(() => new CognitoAuth(CONFIG, new CookieStorageAdapter('client1')))
      .toThrow('CookieStorageAdapter needs the server entry');
    expect(() => new CognitoAuth(CONFIG).forRequest(new CookieStorageAdapter('client1')))
      .toThrow('CookieStorageAdapter needs the server entry');
  });

  test('a request cookie jar cannot be smuggled in as shared tokenStorage', () => {
    expect(() => new CognitoAuth({ ...CONFIG, tokenStorage: new CookieStorageAdapter('client1') }))
      .toThrow('cannot be a shared tokenStorage');
    expect(() => createCognitoServerAuth({ ...CONFIG, tokenStorage: new CookieStorageAdapter('client1') }))
      .toThrow('cannot be a shared tokenStorage');
  });

  test('the server entry accepts the same cookie jar', () => {
    expect(() => createCognitoServerAuth(CONFIG).forRequest(new CookieStorageAdapter('client1'))).not.toThrow();
  });

  test('a public client gets the same per-request guard as a confidential one', async () => {
    const auth = createCognitoServerAuth(CONFIG);
    await expect(auth.signIn({ username: 'alice', password: 'p', options: { authFlowType: 'USER_PASSWORD_AUTH' } })).rejects.toThrow('forRequest');
    await expect(auth.fetchAuthSession()).rejects.toThrow('forRequest');
    await expect(auth.signOut()).rejects.toThrow('forRequest');
    expect(sent).toHaveLength(0);
  });

  test('sign-in sends no SECRET_HASH and sets the token cookies', async () => {
    const storage = new CookieStorageAdapter('client1');
    const auth = createCognitoServerAuth(CONFIG).forRequest(storage);

    const out = await auth.signIn({ username: 'alice', password: 'p', options: { authFlowType: 'USER_PASSWORD_AUTH' } });

    expect(out.isSignedIn).toBe(true);
    expect((sent[0].body['AuthParameters'] as Record<string, string>)['SECRET_HASH']).toBeUndefined();
    const names = storage.getSetCookieHeaders().map((h) => h.split('=')[0]);
    expect(names).toContain('CognitoAuth.client1.accessToken');
    expect(names).toContain('CognitoAuth.client1.refreshToken');
  });

  test('refresh sends no client secret', async () => {
    const now = Math.floor(Date.now() / 1000);
    const storage = new CookieStorageAdapter('client1');
    await storage.setItem('idToken', await signedId({ iat: now, exp: now + 10 }));
    await storage.setItem('accessToken', await signedAccess({ sub: 'sub-1', username: 'alice', iat: now, exp: now + 10 }));
    await storage.setItem('refreshToken', 'r0');

    await createCognitoServerAuth(CONFIG).forRequest(storage).fetchAuthSession();

    expect(sent).toEqual([{ target: 'GetTokensFromRefreshToken', body: { ClientId: 'client1', RefreshToken: 'r0' } }]);
  });

  test('two requests on one shared public-client instance stay separate', async () => {
    const base = createCognitoServerAuth(CONFIG);
    const alice = new CookieStorageAdapter('client1');
    const bob = new CookieStorageAdapter('client1');

    await base.forRequest(alice).signIn({ username: 'alice', password: 'p', options: { authFlowType: 'USER_PASSWORD_AUTH' } });

    expect(await alice.getItem('refreshToken')).toBe('r1');
    expect(await bob.getItem('refreshToken')).toBeNull();
  });
});

describe('server: token verification', () => {
  const CONFIG = { userPoolId: 'us-east-1_pool', clientId: 'client1', region: 'us-east-1' };
  const ISS = 'https://cognito-idp.us-east-1.amazonaws.com/us-east-1_pool';
  let key: SigningKey;

  let refreshed: string;

  beforeAll(async () => { key = await createSigningKey(); });

  beforeEach(async () => {
    refreshed = await key.sign({ iss: ISS, token_use: 'access', client_id: 'client1', sub: 'sub-1', username: 'alice', ...life() });
    (global as unknown as { fetch: unknown }).fetch = jest.fn(async (url: string, init: RequestInit) => {
      if (String(url).includes('/.well-known/jwks.json')) return jwksResponse(key);
      const target = (init.headers as Record<string, string>)['X-Amz-Target'].split('.')[1];
      const json = target === 'GetTokensFromRefreshToken'
        ? {
          AuthenticationResult: {
            IdToken: await key.sign({ iss: ISS, token_use: 'id', aud: 'client1', ...life() }),
            AccessToken: refreshed,
            RefreshToken: 'r1',
          },
        }
        : {};
      return { ok: true, status: 200, headers: new Headers(), json: async () => json } as Response;
    });
  });
  afterEach(() => { resetTokenVerifiers(); resetSignInStateStore(); jest.restoreAllMocks(); });

  const life = (): { iat: number; exp: number } => {
    const now = Math.floor(Date.now() / 1000);
    return { iat: now - 10, exp: now + 3600 };
  };

  const sessionFrom = async (accessToken: string, idToken?: string) => {
    const storage = new CookieStorageAdapter('client1');
    await storage.setItem('accessToken', accessToken);
    await storage.setItem('idToken', idToken ?? await key.sign({ iss: ISS, token_use: 'id', aud: 'client1', ...life() }));
    return createCognitoServerAuth(CONFIG).forRequest(storage).fetchAuthSession();
  };

  test('the JWKS request carries an abort signal, so a stalled endpoint cannot hang verification', async () => {
    const token = await key.sign({ iss: ISS, token_use: 'access', client_id: 'client1', sub: 'sub-1', username: 'alice', ...life() });
    await sessionFrom(token);

    const calls = (global.fetch as unknown as jest.Mock).mock.calls as [string, RequestInit?][];
    const jwksCall = calls.find(([url]) => String(url).includes('/.well-known/jwks.json'));
    expect(jwksCall?.[1]?.signal).toBeInstanceOf(AbortSignal);
  });

  test('a correctly signed access token is returned unchanged', async () => {
    const token = await key.sign({ iss: ISS, token_use: 'access', client_id: 'client1', sub: 'sub-1', username: 'alice', ...life() });
    const { tokens } = await sessionFrom(token);
    expect(tokens?.accessToken.toString()).toBe(token);
  });

  test('a tampered payload reads as no session', async () => {
    const token = await key.sign({ iss: ISS, token_use: 'access', client_id: 'client1', sub: 'sub-1', username: 'alice', ...life() });
    const [header, , signature] = token.split('.');
    const forged = Buffer.from(JSON.stringify({ iss: ISS, token_use: 'access', client_id: 'client1', sub: 'sub-1', username: 'attacker', ...life() })).toString('base64url');
    const { tokens } = await sessionFrom(`${header}.${forged}.${signature}`);
    expect(tokens).toBeUndefined();
  });

  test('an unsigned token reads as no session', async () => {
    const { tokens } = await sessionFrom(unsignedJwt({ iss: ISS, token_use: 'access', client_id: 'client1', username: 'attacker', ...life() }));
    expect(tokens).toBeUndefined();
  });

  test('a token issued for another client reads as no session', async () => {
    const token = await key.sign({ iss: ISS, token_use: 'access', client_id: 'other-client', sub: 'sub-1', username: 'alice', ...life() });
    const { tokens } = await sessionFrom(token);
    expect(tokens).toBeUndefined();
  });

  test('a token from another user pool reads as no session', async () => {
    const token = await key.sign({ iss: 'https://cognito-idp.us-east-1.amazonaws.com/us-east-1_other', token_use: 'access', client_id: 'client1', sub: 'sub-1', username: 'alice', ...life() });
    const { tokens } = await sessionFrom(token);
    expect(tokens).toBeUndefined();
  });

  test('an id token presented as an access token reads as no session', async () => {
    const token = await key.sign({ iss: ISS, token_use: 'id', aud: 'client1', sub: 'sub-1', ...life() });
    const { tokens } = await sessionFrom(token);
    expect(tokens).toBeUndefined();
  });

  test('an expired but correctly signed token stays readable, so the session can refresh', async () => {
    const now = Math.floor(Date.now() / 1000);
    const expired = { iat: now - 7200, exp: now - 3600 };
    const storage = new CookieStorageAdapter('client1');
    await storage.setItem('accessToken', await key.sign({ iss: ISS, token_use: 'access', client_id: 'client1', sub: 'sub-1', username: 'alice', ...expired }));
    await storage.setItem('idToken', await key.sign({ iss: ISS, token_use: 'id', aud: 'client1', ...expired }));
    await storage.setItem('refreshToken', 'r0');

    const { tokens } = await createCognitoServerAuth(CONFIG).forRequest(storage).fetchAuthSession();

    expect(tokens?.accessToken.toString()).toBe(refreshed);
  });

  const expiredHeader = async (cookies: string): Promise<string> => {
    const now = Math.floor(Date.now() / 1000);
    const expired = { iat: now - 7200, exp: now - 3600 };
    const accessToken = await key.sign({ iss: ISS, token_use: 'access', client_id: 'client1', sub: 'victim', username: 'victim', ...expired });
    const idToken = await key.sign({ iss: ISS, token_use: 'id', aud: 'client1', sub: 'victim', 'cognito:username': 'victim', ...expired });
    return `CognitoAuth.client1.accessToken=${accessToken}; CognitoAuth.client1.idToken=${idToken}${cookies}`;
  };
  const cognitoCalls = (): string[] => ((global.fetch as unknown as jest.Mock).mock.calls as [string, RequestInit?][])
    .filter(([url]) => !String(url).includes('/.well-known/jwks.json'))
    .map(([, init]) => (init?.headers as Record<string, string>)['X-Amz-Target'].split('.')[1]);

  test.each([
    ['no drift cookies', ''],
    ['a forged clock drift a day behind', '; CognitoAuth.client1.clockDrift=-86400000; CognitoAuth.client1.clockDriftUnit=ms'],
    ['a forged clock drift with no unit', '; CognitoAuth.client1.clockDrift=-86400000'],
  ])('an expired signed token with %s and no refresh token is no session', async (_label, cookies) => {
    const storage = new CookieStorageAdapter('client1');
    storage.loadFromRequest(await expiredHeader(cookies));
    const auth = createCognitoServerAuth(CONFIG).forRequest(storage);

    await expect(auth.getCurrentUser()).rejects.toBeInstanceOf(UserUnAuthenticatedException);
    expect(cognitoCalls()).toEqual([]);
  });

  test('a forged clock drift does not stop an expired session from refreshing', async () => {
    const storage = new CookieStorageAdapter('client1');
    storage.loadFromRequest(await expiredHeader('; CognitoAuth.client1.refreshToken=r0; CognitoAuth.client1.clockDrift=-86400000; CognitoAuth.client1.clockDriftUnit=ms'));

    const { tokens } = await createCognitoServerAuth(CONFIG).forRequest(storage).fetchAuthSession();

    expect(tokens?.accessToken.toString()).toBe(refreshed);
    expect(cognitoCalls()).toEqual(['GetTokensFromRefreshToken']);
  });

  test('the refresh token is not treated as a JWT', async () => {
    const storage = new CookieStorageAdapter('client1');
    await storage.setItem('refreshToken', 'not-a-jwt');
    const verified = createCognitoServerAuth(CONFIG).forRequest(storage);
    await expect(verified.fetchAuthSession()).resolves.toEqual({ tokens: undefined });
    expect(await storage.getItem('refreshToken')).toBe('not-a-jwt');
  });
});

describe('server: token verification with a custom endpoint', () => {
  const POOL = 'us-east-1_pool';
  const BASE = 'https://auth.example.com/us-east-1';
  const ISS = `${BASE}/${POOL}`;
  let key: SigningKey;
  let jwksUrls: string[];

  beforeAll(async () => { key = await createSigningKey(); });

  beforeEach(() => {
    jwksUrls = [];
    (global as unknown as { fetch: unknown }).fetch = jest.fn(async (url: string) => {
      if (String(url).includes('/.well-known/jwks.json')) {
        jwksUrls.push(String(url));
        return jwksResponse(key);
      }
      throw new Error(`unexpected request to ${url}`);
    });
  });
  afterEach(() => { resetTokenVerifiers(); resetSignInStateStore(); jest.restoreAllMocks(); });

  const life = (): { iat: number; exp: number } => {
    const now = Math.floor(Date.now() / 1000);
    return { iat: now - 10, exp: now + 3600 };
  };
  const access = (claims: Record<string, unknown> = {}) =>
    key.sign({ iss: ISS, token_use: 'access', client_id: 'client1', sub: 'sub-1', username: 'alice', ...life(), ...claims });
  const id = (claims: Record<string, unknown> = {}) =>
    key.sign({ iss: ISS, token_use: 'id', aud: 'client1', sub: 'sub-1', 'cognito:username': 'alice', ...life(), ...claims });

  const session = async (endpoint: string | ((region: string) => string) | undefined, accessToken: string, idToken?: string) => {
    const storage = new CookieStorageAdapter('client1');
    await storage.setItem('accessToken', accessToken);
    await storage.setItem('idToken', idToken ?? await id());
    const config = { userPoolId: POOL, clientId: 'client1', ...(endpoint === undefined ? {} : { endpoint }) };
    return createCognitoServerAuth(config).forRequest(storage).fetchAuthSession();
  };

  test.each([
    ['an endpoint function', (region: string) => `https://auth.example.com/${region}`, ISS],
    ['an endpoint string', BASE, ISS],
    ['an endpoint string with a trailing slash', `${BASE}/`, ISS],
    ['the issuer- host of a Cognito-style endpoint', (region: string) => `https://cognito-idp-staging.${region}.amazonaws.com`,
      `https://issuer-cognito-idp-staging.us-east-1.amazonaws.com/${POOL}`],
    ['a plain HTTP endpoint on localhost', 'http://localhost:9229', `http://localhost:9229/${POOL}`],
  ])('tokens issued by %s are accepted, checked against that issuer\'s keys', async (_label, endpoint, issuer) => {
    const token = await access({ iss: issuer });
    const { tokens } = await session(endpoint, token, await id({ iss: issuer }));
    expect(tokens?.accessToken.toString()).toBe(token);
    expect(jwksUrls).toEqual([`${issuer}/.well-known/jwks.json`]);
  });

  test('a plain HTTP endpoint off loopback is rejected when the server auth is created', () => {
    expect(() => createCognitoServerAuth({ userPoolId: POOL, clientId: 'client1', endpoint: 'http://auth.example.com/us-east-1' }))
      .toThrow(/^endpoint must use https:\/\//);
  });

  test.each([
    ['a host outside amazonaws.com', 'https://cognito-idp-proxy.example.net', `https://issuer-cognito-idp-proxy.example.net/${POOL}`],
  ])('an issuer derived from %s is not trusted and its keys are never fetched', async (_label, endpoint, issuer) => {
    const { tokens } = await session(endpoint, await access({ iss: issuer }), await id({ iss: issuer }));
    expect(tokens).toBeUndefined();
    expect(jwksUrls.filter((url) => url.startsWith(issuer))).toEqual([]);
  });

  test.each([
    ['no endpoint', undefined],
    ['the default Cognito endpoint string', 'https://cognito-idp.us-east-1.amazonaws.com'],
  ])('with %s, tokens from another issuer read as no session', async (_label, endpoint) => {
    const { tokens } = await session(endpoint, await access());
    expect(tokens).toBeUndefined();
  });

  test('a tampered token from the endpoint issuer reads as no session', async () => {
    const token = await access();
    const [header, , signature] = token.split('.');
    const forged = Buffer.from(JSON.stringify({ iss: ISS, token_use: 'access', client_id: 'client1', sub: 'sub-1', username: 'mallory', ...life() })).toString('base64url');
    const { tokens } = await session(BASE, `${header}.${forged}.${signature}`);
    expect(tokens).toBeUndefined();
  });

  test.each([
    ['issued for another client', { client_id: 'other-client' }],
    ['an id token used as an access token', { token_use: 'id', aud: 'client1' }],
  ])('an endpoint-issued access token %s reads as no session', async (_label, claims) => {
    const { tokens } = await session(BASE, await access(claims));
    expect(tokens).toBeUndefined();
  });

  test('an endpoint-issued id token for another client is dropped and the access token is kept', async () => {
    const { tokens } = await session(BASE, await access(), await id({ aud: 'other-client' }));
    expect(tokens?.accessToken).toBeDefined();
    expect(tokens?.idToken).toBeUndefined();
  });

  test('a token claiming a different issuer is still checked against the default Cognito issuer', async () => {
    const { tokens } = await session(BASE, await access({ iss: 'https://evil.example.com/us-east-1_pool' }));
    expect(tokens).toBeUndefined();
    expect(jwksUrls.map((url) => new URL(url).hostname)).not.toContain('evil.example.com');
  });
});
