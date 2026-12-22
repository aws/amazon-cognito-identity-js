import { jest } from '@jest/globals';
import { CognitoAuth, resetSignInStateStore } from '../src/auth';
import type { CrossTabSyncAdapter, TokenEvent } from '../src/types';
import { CognitoAuthError, UserUnAuthenticatedException, AutoSignInException, SignInRestartRequiredException, NotAuthorizedException, UserAlreadyAuthenticatedException, InvalidUserPoolIdException, decodeJWT } from '../src/types';
import type { AuthEvent, CognitoAuthConfig, StorageAdapter } from '../src/types';
import { AuthenticationHelper } from '../src/srp/index';
import { createHash, createHmac, randomBytes } from 'crypto';

const CONFIG: CognitoAuthConfig = { userPoolId: 'us-east-1_test', clientId: 'client1', region: 'us-east-1' };

function memStore(initial: Record<string, string> = {}): StorageAdapter {
  const data = new Map(Object.entries(initial));
  return {
    getItem: async (k) => data.get(k) ?? null,
    setItem: async (k, v) => { data.set(k, v); },
    removeItem: async (k) => { data.delete(k); },
  };
}

function b64url(obj: unknown): string {
  return Buffer.from(JSON.stringify(obj)).toString('base64url');
}

function decodeJwt(token: string): Record<string, unknown> {
  return JSON.parse(Buffer.from(token.split('.')[1], 'base64url').toString()) as Record<string, unknown>;
}

function makeJwt(claims: Record<string, unknown>): string {
  return `${b64url({ alg: 'none' })}.${b64url(claims)}.sig`;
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

// A store for a signed-in user: valid, far-from-expiry access token.
function signedInStore(): StorageAdapter {
  const now = Math.floor(Date.now() / 1000);
  return memStore({
    idToken: makeJwt({ sub: 'user-1', 'cognito:username': 'bob', iat: now, exp: now + 3600 }),
    accessToken: makeJwt({ sub: 'user-1', username: 'bob', iat: now, exp: now + 3600 }),
    refreshToken: 'refresh-1',
    clockDrift: '0',
  });
}


const KEY_PREFIX = 'CognitoIdentityServiceProvider.client1';

function keyedStore(initial: Record<string, string> = {}): StorageAdapter & { data: Map<string, string> } {
  const data = new Map(Object.entries(initial));
  return {
    data,
    getItem: async (k) => data.get(k) ?? null,
    setItem: async (k, v) => { data.set(k, v); },
    removeItem: async (k) => { data.delete(k); },
  };
}

function sentBodies(fn: ReturnType<typeof mockFetch>): { target: string; url: string; body: Record<string, unknown> }[] {
  return fn.mock.calls.map(([url, init]) => ({
    url,
    target: ((init as RequestInit).headers as Record<string, string>)['X-Amz-Target'].split('.')[1],
    body: JSON.parse((init as RequestInit).body as string) as Record<string, unknown>,
  }));
}

function sessionTokens(username = 'bob', sub = 'sub-1') {
  const now = Math.floor(Date.now() / 1000);
  return {
    IdToken: makeJwt({ sub, 'cognito:username': username, iat: now, exp: now + 3600 }),
    AccessToken: makeJwt({ sub, username, origin_jti: 'o1', iat: now, exp: now + 3600 }),
    RefreshToken: 'refresh-1',
  };
}

afterEach(() => { resetSignInStateStore(); });

describe('CognitoAuth password', () => {
  afterEach(() => { jest.restoreAllMocks(); });

  test('resetPassword and confirmResetPassword take clientMetadata inside options', async () => {
    const fetchMock = mockFetch({ ForgotPassword: () => ({}), ConfirmForgotPassword: () => ({}) });
    const auth = new CognitoAuth(CONFIG, keyedStore(), false);
    await auth.resetPassword({ username: 'bob', options: { clientMetadata: { a: '1' } } });
    await auth.confirmResetPassword({ username: 'bob', confirmationCode: '1', newPassword: 'n', options: { clientMetadata: { b: '2' } } });
    expect(sentBodies(fetchMock).map((c) => c.body.ClientMetadata)).toEqual([{ a: '1' }, { b: '2' }]);
  });

  test('resetPassword sends ForgotPassword and returns the confirm step', async () => {
    const fetchMock = mockFetch({
      ForgotPassword: () => ({ CodeDeliveryDetails: { Destination: 'b***@x.com', DeliveryMedium: 'EMAIL', AttributeName: 'email' } }),
    });
    const auth = new CognitoAuth(CONFIG, memStore());
    const out = await auth.resetPassword({ username: 'bob' });

    expect(out.isPasswordReset).toBe(false);
    expect(out.nextStep.resetPasswordStep).toBe('CONFIRM_RESET_PASSWORD_WITH_CODE');
    const body = JSON.parse((fetchMock.mock.calls[0][1] as RequestInit).body as string);
    expect(body.ClientId).toBe('client1');
    expect(body.Username).toBe('bob');
  });

  test('updatePassword goes through the session and sends ChangePassword with the access token', async () => {
    const store = signedInStore();
    const accessToken = (await store.getItem('accessToken'))!;
    const fetchMock = mockFetch({ ChangePassword: () => ({}) });
    const auth = new CognitoAuth(CONFIG, store);

    await auth.updatePassword({ oldPassword: 'Old1!', newPassword: 'New1!' });

    const body = JSON.parse((fetchMock.mock.calls[0][1] as RequestInit).body as string);
    expect(body.AccessToken).toBe(accessToken);
    expect(body.PreviousPassword).toBe('Old1!');
    expect(body.ProposedPassword).toBe('New1!');
  });

  test('updatePassword throws UserUnAuthenticatedException when not signed in', async () => {
    const auth = new CognitoAuth(CONFIG, memStore());
    await expect(auth.updatePassword({ oldPassword: 'a', newPassword: 'b' }))
      .rejects.toBeInstanceOf(UserUnAuthenticatedException);
  });
});

describe('CognitoAuth account', () => {
  afterEach(() => { jest.restoreAllMocks(); });

  test('signOut({ global: true }) calls GlobalSignOut with the session token and clears storage', async () => {
    const store = signedInStore();
    const fetchMock = mockFetch({ GlobalSignOut: () => ({}) });
    const auth = new CognitoAuth(CONFIG, store);

    await auth.signOut({ global: true });

    const init = fetchMock.mock.calls[0][1] as RequestInit;
    const headers = init.headers as Record<string, string>;
    expect(headers['X-Amz-Target']).toBe('AWSCognitoIdentityProviderService.GlobalSignOut');
    expect(await store.getItem('accessToken')).toBeNull();
    expect(await store.getItem('idToken')).toBeNull();
    expect(await store.getItem('refreshToken')).toBeNull();
  });

  test('signOut({ global: true }) without a session signs out locally without calling Cognito', async () => {
    const fetchMock = mockFetch({});
    const auth = new CognitoAuth(CONFIG, memStore());
    const events: string[] = [];
    auth.listen(({ event }) => events.push(event));
    await expect(auth.signOut({ global: true })).resolves.toBeUndefined();
    expect(fetchMock).not.toHaveBeenCalled();
    expect(events).toEqual(['signedOut']);
  });

  test('deleteUser calls DeleteUser and clears storage', async () => {
    const store = signedInStore();
    const fetchMock = mockFetch({ DeleteUser: () => ({}) });
    const auth = new CognitoAuth(CONFIG, store);

    await auth.deleteUser();

    const target = (fetchMock.mock.calls.at(-1)![1] as RequestInit).headers as Record<string, string>;
    expect(target['X-Amz-Target']).toBe('AWSCognitoIdentityProviderService.DeleteUser');
    expect(await store.getItem('accessToken')).toBeNull();
  });

  test('deleteUser throws UserUnAuthenticatedException when not signed in', async () => {
    const auth = new CognitoAuth(CONFIG, memStore());
    await expect(auth.deleteUser()).rejects.toBeInstanceOf(UserUnAuthenticatedException);
  });

  test('signOut clears stored tokens', async () => {
    const store = signedInStore();
    const auth = new CognitoAuth(CONFIG, store);
    await auth.signOut();
    expect(await store.getItem('accessToken')).toBeNull();
    expect(await store.getItem('idToken')).toBeNull();
    expect(await store.getItem('refreshToken')).toBeNull();
  });
});

describe('CognitoAuth fetchAuthSession', () => {
  afterEach(() => { jest.restoreAllMocks(); });

  test('returns no tokens when not signed in', async () => {
    const auth = new CognitoAuth(CONFIG, memStore());
    const session = await auth.fetchAuthSession();
    expect(session.tokens).toBeUndefined();
  });

  test('returns the current tokens when the access token is valid', async () => {
    const store = signedInStore();
    const auth = new CognitoAuth(CONFIG, store);
    const session = await auth.fetchAuthSession();
    expect(session.tokens).toBeDefined();
    expect(session.tokens!.accessToken.toString()).toBe(await store.getItem('accessToken'));
    expect(session.tokens!.accessToken.payload.sub).toBe('user-1');
    expect(session.tokens!.idToken?.payload['cognito:username']).toBe('bob');
    expect(session.userSub).toBe('user-1');
    expect(session.tokens).not.toHaveProperty('refreshToken');
  });

  test('an access token with no exp claim counts as expired', async () => {
    const now = Math.floor(Date.now() / 1000);
    const store = memStore({ idToken: makeJwt({ iat: now }), accessToken: makeJwt({ sub: 'x' }) });
    const auth = new CognitoAuth(CONFIG, store);
    await expect(auth.fetchAuthSession()).rejects.toBeInstanceOf(UserUnAuthenticatedException);
  });

  test('an id token is optional', async () => {
    const now = Math.floor(Date.now() / 1000);
    const store = memStore({ accessToken: makeJwt({ sub: 'x', iat: now, exp: now + 3600 }), refreshToken: 'r' });
    const { tokens } = await new CognitoAuth(CONFIG, store).fetchAuthSession();
    expect(tokens?.accessToken.payload.sub).toBe('x');
    expect(tokens?.idToken).toBeUndefined();
  });

  test('unreadable tokens in storage read as no session instead of throwing', async () => {
    const store = memStore({ idToken: 'not-a-jwt', accessToken: 'also-not-a-jwt', refreshToken: 'rt' });
    const auth = new CognitoAuth(CONFIG, store);
    await expect(auth.fetchAuthSession()).resolves.toEqual({ tokens: undefined });
    await expect(auth.getCurrentUser()).rejects.toBeInstanceOf(UserUnAuthenticatedException);
  });

  test('refreshes a near-expiry session via GetTokensFromRefreshToken', async () => {
    const now = Math.floor(Date.now() / 1000);
    const store = memStore({
      idToken: makeJwt({ iat: now, exp: now + 10 }),        // within the 60s refresh threshold
      accessToken: makeJwt({ sub: 'user-1', iat: now, exp: now + 10 }),
      refreshToken: 'refresh-1',
      clockDrift: '0',
    });
    const newAccess = makeJwt({ sub: 'user-1', iat: now, exp: now + 3600 });
    const fetchMock = mockFetch({
      GetTokensFromRefreshToken: () => ({ AuthenticationResult: { IdToken: makeJwt({ iat: now, exp: now + 3600 }), AccessToken: newAccess } }),
    });
    const auth = new CognitoAuth(CONFIG, store);

    const session = await auth.fetchAuthSession();
    expect(fetchMock).toHaveBeenCalledTimes(1);

    const body = JSON.parse((fetchMock.mock.calls[0][1] as RequestInit).body as string);
    expect(body).toEqual({ ClientId: 'client1', RefreshToken: 'refresh-1' });
    expect(session.tokens!.accessToken.toString()).toBe(newAccess);
    expect(await store.getItem('refreshToken')).toBe('refresh-1');
  });

  function validStore(extra: Record<string, string> = {}): StorageAdapter {
    const now = Math.floor(Date.now() / 1000);
    return memStore({
      idToken: makeJwt({ sub: 'user-1', 'cognito:username': 'bob', iat: now, exp: now + 3600 }),
      accessToken: makeJwt({ sub: 'user-1', iat: now, exp: now + 3600 }),
      refreshToken: 'refresh-1',
      clockDrift: '0',
      ...extra,
    });
  }

  function refreshResult() {
    const now = Math.floor(Date.now() / 1000);
    return { AuthenticationResult: { IdToken: makeJwt({ iat: now, exp: now + 3600 }), AccessToken: makeJwt({ sub: 'user-1', iat: now, exp: now + 3600 }) } };
  }

  test('forceRefresh refreshes a valid session and sends clientMetadata', async () => {
    const fetchMock = mockFetch({ GetTokensFromRefreshToken: () => refreshResult() });
    await new CognitoAuth(CONFIG, validStore()).fetchAuthSession({ forceRefresh: true, clientMetadata: { app: 'web' } });
    expect(fetchMock).toHaveBeenCalledTimes(1);
    const body = JSON.parse((fetchMock.mock.calls[0][1] as RequestInit).body as string);
    expect(body.ClientMetadata).toEqual({ app: 'web' });
  });

  test('a valid session is not refreshed without forceRefresh', async () => {
    const fetchMock = mockFetch({});
    await new CognitoAuth(CONFIG, validStore()).fetchAuthSession();
    expect(fetchMock).not.toHaveBeenCalled();
  });

  test('a stored device key is sent with the refresh', async () => {
    const fetchMock = mockFetch({ GetTokensFromRefreshToken: () => refreshResult() });
    await new CognitoAuth(CONFIG, validStore({ deviceKey: 'us-east-1_device' })).fetchAuthSession({ forceRefresh: true });
    expect(JSON.parse((fetchMock.mock.calls[0][1] as RequestInit).body as string).DeviceKey).toBe('us-east-1_device');
  });

  test('a rotated refresh token from the response replaces the stored one', async () => {
    const now = Math.floor(Date.now() / 1000);
    mockFetch({ GetTokensFromRefreshToken: () => ({ AuthenticationResult: { ...refreshResult().AuthenticationResult, RefreshToken: 'refresh-2', AccessToken: makeJwt({ sub: 'user-1', iat: now, exp: now + 3600 }) } }) });
    const store = validStore();
    await new CognitoAuth(CONFIG, store).fetchAuthSession({ forceRefresh: true });
    expect(await store.getItem('refreshToken')).toBe('refresh-2');
  });

  test('clock drift is stored in milliseconds as server time minus local time, from the access token', async () => {
    const now = Math.floor(Date.now() / 1000);
    mockFetch({ GetTokensFromRefreshToken: () => ({ AuthenticationResult: { AccessToken: makeJwt({ sub: 'user-1', iat: now + 120, exp: now + 3720 }) } }) });
    const store = validStore();
    await new CognitoAuth(CONFIG, store).fetchAuthSession({ forceRefresh: true });
    const drift = Number(await store.getItem('clockDrift'));
    expect(drift).toBeGreaterThan(118_000);
    expect(drift).toBeLessThanOrEqual(120_000);
  });

  test('clock drift is applied when checking expiry', async () => {
    const now = Math.floor(Date.now() / 1000);
    const fetchMock = mockFetch({ GetTokensFromRefreshToken: () => refreshResult() });
    const store = memStore({
      idToken: makeJwt({ iat: now, exp: now + 600 }),
      accessToken: makeJwt({ sub: 'user-1', iat: now, exp: now + 600 }),
      refreshToken: 'refresh-1',
      clockDrift: String(900_000),
      clockDriftUnit: 'ms',
    });
    await new CognitoAuth(CONFIG, store).fetchAuthSession();
    expect(fetchMock).toHaveBeenCalledTimes(1);
  });

  test('a v6 session from a device clock one hour behind refreshes once and stores the drift in milliseconds', async () => {
    const local = Math.floor(Date.now() / 1000);
    const server = local + 3600;
    const fetchMock = mockFetch({
      GetTokensFromRefreshToken: () => ({ AuthenticationResult: { AccessToken: makeJwt({ sub: 'user-1', iat: server, exp: server + 3600 }) } }),
    });
    const store = memStore({
      idToken: makeJwt({ sub: 'user-1', iat: server - 3660, exp: server - 60 }),
      accessToken: makeJwt({ sub: 'user-1', iat: server - 3660, exp: server - 60 }),
      refreshToken: 'refresh-1',
      clockDrift: '-3600',
    });
    const auth = new CognitoAuth(CONFIG, store);

    await auth.fetchAuthSession();
    await auth.fetchAuthSession();

    expect(fetchMock).toHaveBeenCalledTimes(1);
    expect(await store.getItem('clockDriftUnit')).toBe('ms');
    const drift = Number(await store.getItem('clockDrift'));
    expect(drift).toBeGreaterThan(3_598_000);
    expect(drift).toBeLessThanOrEqual(3_600_000);
  });

  test('a v6 session from a device clock one hour ahead refreshes once and then stops refreshing', async () => {
    const local = Math.floor(Date.now() / 1000);
    const server = local - 3600;
    const fetchMock = mockFetch({
      GetTokensFromRefreshToken: () => ({ AuthenticationResult: { AccessToken: makeJwt({ sub: 'user-1', iat: server, exp: server + 3600 }) } }),
    });
    const store = memStore({
      idToken: makeJwt({ sub: 'user-1', iat: server - 600, exp: server + 3000 }),
      accessToken: makeJwt({ sub: 'user-1', iat: server - 600, exp: server + 3000 }),
      refreshToken: 'refresh-1',
      clockDrift: '3600',
    });
    const auth = new CognitoAuth(CONFIG, store);

    await auth.fetchAuthSession();
    await auth.fetchAuthSession();
    await auth.fetchAuthSession();

    expect(fetchMock).toHaveBeenCalledTimes(1);
    const drift = Number(await store.getItem('clockDrift'));
    expect(drift).toBeGreaterThan(-3_602_000);
    expect(drift).toBeLessThanOrEqual(-3_600_000);
  });

  test('a drift value written by this SDK is applied without a refresh', async () => {
    const local = Math.floor(Date.now() / 1000);
    const server = local + 3600;
    const fetchMock = mockFetch({});
    const store = memStore({
      idToken: makeJwt({ sub: 'user-1', iat: server, exp: server + 1800 }),
      accessToken: makeJwt({ sub: 'user-1', iat: server, exp: server + 1800 }),
      refreshToken: 'refresh-1',
      clockDrift: '3600000',
      clockDriftUnit: 'ms',
    });

    const { tokens } = await new CognitoAuth(CONFIG, store).fetchAuthSession();

    expect(tokens?.accessToken.payload.sub).toBe('user-1');
    expect(fetchMock).not.toHaveBeenCalled();
  });

  test('a zero drift from v6 or Amplify needs no refresh', async () => {
    const fetchMock = mockFetch({});
    const { tokens } = await new CognitoAuth(CONFIG, signedInStore()).fetchAuthSession();
    expect(tokens?.accessToken.payload.sub).toBe('user-1');
    expect(fetchMock).not.toHaveBeenCalled();
  });

  test('an older-format drift with no refresh token is ignored rather than misread', async () => {
    const now = Math.floor(Date.now() / 1000);
    const fetchMock = mockFetch({});
    const store = memStore({ accessToken: makeJwt({ sub: 'user-1', iat: now, exp: now + 3600 }), clockDrift: '-3600' });
    const { tokens } = await new CognitoAuth(CONFIG, store).fetchAuthSession();
    expect(tokens?.accessToken.payload.sub).toBe('user-1');
    expect(fetchMock).not.toHaveBeenCalled();
  });

  test('a refresh without an id token removes the stored one, as Amplify does', async () => {
    const now = Math.floor(Date.now() / 1000);
    const fetchMock = mockFetch({ GetTokensFromRefreshToken: () => ({ AuthenticationResult: { AccessToken: makeJwt({ sub: 'user-1', iat: now, exp: now + 3600 }) } }) });
    const store = memStore({
      idToken: makeJwt({ sub: 'user-1', iat: now - 3600, exp: now - 10 }),
      accessToken: makeJwt({ sub: 'user-1', iat: now - 3600, exp: now - 10 }),
      refreshToken: 'refresh-1',
    });
    const auth = new CognitoAuth(CONFIG, store);

    const { tokens } = await auth.fetchAuthSession();
    const again = await auth.fetchAuthSession();

    expect(tokens?.idToken).toBeUndefined();
    expect(await store.getItem('idToken')).toBeNull();
    expect(again.tokens?.accessToken.toString()).toBe(tokens?.accessToken.toString());
    expect(fetchMock).toHaveBeenCalledTimes(1);
  });

  test('a refresh without an id token keeps the id token of a session that replaced it during the check', async () => {
    const now = Math.floor(Date.now() / 1000);
    const data = memStore({
      idToken: makeJwt({ sub: 'old', 'cognito:username': 'old', iat: now - 3600, exp: now - 10 }),
      accessToken: makeJwt({ sub: 'old', iat: now - 3600, exp: now - 10 }),
      refreshToken: 'old-refresh',
    });
    const newId = makeJwt({ sub: 'new', 'cognito:username': 'newuser', iat: now, exp: now + 3600 });
    let swappedOn: string | null = null;
    const store: StorageAdapter = {
      async getItem(k) {
        const value = await data.getItem(k);
        if (k === 'refreshToken' && swappedOn === null && (await data.getItem('clockDriftUnit')) === 'ms') {
          swappedOn = k;
          await data.setItem('idToken', newId);
          await data.setItem('accessToken', makeJwt({ sub: 'new', iat: now, exp: now + 3600 }));
          await data.setItem('refreshToken', 'new-refresh');
        }
        return value;
      },
      setItem: (k, v) => data.setItem(k, v),
      removeItem: (k) => data.removeItem(k),
    };
    mockFetch({ GetTokensFromRefreshToken: () => ({ AuthenticationResult: { AccessToken: makeJwt({ sub: 'old', iat: now, exp: now + 3600 }) } }) });
    const auth = new CognitoAuth(CONFIG, store);

    await auth.fetchAuthSession();

    expect(swappedOn).toBe('refreshToken');
    expect(await data.getItem('idToken')).toBe(newId);
    expect(await data.getItem('refreshToken')).toBe('new-refresh');
    expect(await auth.getCurrentUser()).toEqual({ username: 'newuser', userId: 'new' });
  });

  test('an unreadable clock drift value counts as zero', async () => {
    const fetchMock = mockFetch({});
    const { tokens } = await new CognitoAuth(CONFIG, validStore({ clockDrift: 'garbage' })).fetchAuthSession();
    expect(tokens).toBeDefined();
    expect(fetchMock).not.toHaveBeenCalled();
  });
});

describe('CognitoAuth refresh failures', () => {
  afterEach(() => { jest.restoreAllMocks(); });

  function expiredStore(): StorageAdapter {
    const now = Math.floor(Date.now() / 1000);
    return memStore({
      idToken: makeJwt({ sub: 'user-1', iat: now - 3600, exp: now - 10 }),
      accessToken: makeJwt({ sub: 'user-1', iat: now - 3600, exp: now - 10 }),
      refreshToken: 'refresh-1',
      clockDrift: '0',
      signInDetails: '{"loginId":"bob"}',
    });
  }

  function nearExpiryStore(): StorageAdapter {
    const now = Math.floor(Date.now() / 1000);
    return memStore({
      idToken: makeJwt({ sub: 'user-1', iat: now, exp: now + 30 }),
      accessToken: makeJwt({ sub: 'user-1', iat: now, exp: now + 30 }),
      refreshToken: 'refresh-1',
      clockDrift: '0',
    });
  }

  function failRefresh(status: number, type: string): void {
    (global as unknown as { fetch: unknown }).fetch = jest.fn(async () => fakeResponse(status, { __type: type, message: 'refresh failed' }));
  }

  test('NotAuthorizedException clears the session, emits tokenRefresh_failure with the error, and reads as signed out', async () => {
    failRefresh(400, 'NotAuthorizedException');
    const store = expiredStore();
    const f = fakeSync();
    const auth = new CognitoAuth(CONFIG, store, f.adapter);
    const events: AuthEvent[] = [];
    auth.listen((e) => events.push(e));

    await expect(auth.fetchAuthSession()).resolves.toEqual({ tokens: undefined, userSub: undefined });

    for (const key of ['accessToken', 'idToken', 'refreshToken', 'clockDrift', 'signInDetails']) {
      expect(await store.getItem(key)).toBeNull();
    }
    expect(events).toEqual([{ event: 'tokenRefresh_failure', data: { error: expect.objectContaining({ name: 'NotAuthorizedException' }) } }]);
    expect(f.events).toContainEqual(expect.objectContaining({ type: 'SIGN_OUT', clientId: 'client1' }));
    await expect(auth.getCurrentUser()).rejects.toBeInstanceOf(UserUnAuthenticatedException);
  });

  test.each([
    'TokenRevokedException',
    'UserNotFoundException',
    'PasswordResetRequiredException',
    'UserNotConfirmedException',
    'RefreshTokenReuseException',
  ])('%s clears the session and is thrown', async (type) => {
    failRefresh(400, type);
    const store = expiredStore();
    const auth = new CognitoAuth(CONFIG, store);
    const events: string[] = [];
    auth.listen(({ event }) => events.push(event));

    await expect(auth.fetchAuthSession()).rejects.toMatchObject({ name: type });

    expect(await store.getItem('refreshToken')).toBeNull();
    expect(await store.getItem('accessToken')).toBeNull();
    expect(events).toEqual(['tokenRefresh_failure']);
  });

  test('a service error leaves the session in place and is thrown when the tokens have expired', async () => {
    failRefresh(400, 'InvalidParameterException');
    const store = expiredStore();
    const auth = new CognitoAuth(CONFIG, store);
    const events: string[] = [];
    auth.listen(({ event }) => events.push(event));

    await expect(auth.fetchAuthSession()).rejects.toMatchObject({ name: 'InvalidParameterException' });

    expect(await store.getItem('refreshToken')).toBe('refresh-1');
    expect(events).toEqual(['tokenRefresh_failure']);
  });

  test('a failed early refresh still returns the valid tokens and emits tokenRefresh_failure', async () => {
    failRefresh(400, 'InvalidParameterException');
    const store = nearExpiryStore();
    const auth = new CognitoAuth(CONFIG, store);
    const events: string[] = [];
    auth.listen(({ event }) => events.push(event));

    const { tokens } = await auth.fetchAuthSession();

    expect(tokens?.accessToken.toString()).toBe(await store.getItem('accessToken'));
    expect(events).toEqual(['tokenRefresh_failure']);
  });

  test('a failed early refresh throws with the strict strategy', async () => {
    failRefresh(400, 'InvalidParameterException');
    const auth = new CognitoAuth({ ...CONFIG, refreshStrategy: 'strict' }, nearExpiryStore());
    await expect(auth.fetchAuthSession()).rejects.toMatchObject({ name: 'InvalidParameterException' });
  });

  test('a failed forced refresh throws even though the tokens are still valid', async () => {
    failRefresh(400, 'InvalidParameterException');
    const now = Math.floor(Date.now() / 1000);
    const store = memStore({
      idToken: makeJwt({ iat: now, exp: now + 3600 }),
      accessToken: makeJwt({ sub: 'user-1', iat: now, exp: now + 3600 }),
      refreshToken: 'refresh-1',
    });
    await expect(new CognitoAuth(CONFIG, store).fetchAuthSession({ forceRefresh: true })).rejects.toMatchObject({ name: 'InvalidParameterException' });
  });

  test('an early refresh rejected by Cognito ends the session', async () => {
    failRefresh(400, 'NotAuthorizedException');
    const store = nearExpiryStore();
    await expect(new CognitoAuth(CONFIG, store).fetchAuthSession()).resolves.toEqual({ tokens: undefined });
    expect(await store.getItem('refreshToken')).toBeNull();
  });

  test('expired tokens with no refresh token throw UserUnAuthenticatedException and emit tokenRefresh_failure', async () => {
    const now = Math.floor(Date.now() / 1000);
    const fetchMock = mockFetch({});
    const auth = new CognitoAuth(CONFIG, memStore({ accessToken: makeJwt({ sub: 'user-1', iat: now - 3600, exp: now - 10 }) }));
    const events: string[] = [];
    auth.listen(({ event }) => events.push(event));
    await expect(auth.fetchAuthSession()).rejects.toBeInstanceOf(UserUnAuthenticatedException);
    expect(fetchMock).not.toHaveBeenCalled();
    expect(events).toEqual(['tokenRefresh_failure']);
  });

  test('near-expiry tokens with no refresh token are returned as they are', async () => {
    const now = Math.floor(Date.now() / 1000);
    const fetchMock = mockFetch({});
    const { tokens } = await new CognitoAuth(CONFIG, memStore({ accessToken: makeJwt({ sub: 'user-1', iat: now, exp: now + 30 }) })).fetchAuthSession();
    expect(tokens).toBeDefined();
    expect(fetchMock).not.toHaveBeenCalled();
  });

  test.each([
    'NotAuthorizedException',
    'RefreshTokenReuseException',
  ])('a refresh rejected with %s keeps the session another tab stored meanwhile, without tokenRefresh_failure', async (type) => {
    const now = Math.floor(Date.now() / 1000);
    const store = expiredStore();
    let release: () => void = () => {};
    const gate = new Promise<void>((r) => { release = r; });
    let refreshStarted: () => void = () => {};
    const started = new Promise<void>((r) => { refreshStarted = r; });
    const fetchMock = jest.fn(async () => {
      refreshStarted();
      await gate;
      return fakeResponse(400, { __type: type, message: 'no' });
    });
    (global as unknown as { fetch: unknown }).fetch = fetchMock;
    const auth = new CognitoAuth(CONFIG, store);
    const events: string[] = [];
    auth.listen(({ event }) => events.push(event));

    const pending = auth.fetchAuthSession();
    await started;
    await store.setItem('idToken', makeJwt({ sub: 'user-2', iat: now, exp: now + 3600 }));
    await store.setItem('accessToken', makeJwt({ sub: 'user-2', iat: now, exp: now + 3600 }));
    await store.setItem('refreshToken', 'refresh-other');
    release();
    const { tokens } = await pending;

    expect(await store.getItem('refreshToken')).toBe('refresh-other');
    expect(tokens?.accessToken.payload.sub).toBe('user-2');
    expect(fetchMock).toHaveBeenCalledTimes(1);
    expect(events).toEqual([]);
  });

  test('a rejected refresh keeps a session that lands during the clean-up check', async () => {
    const now = Math.floor(Date.now() / 1000);
    const data = expiredStore();
    const fresh = {
      idToken: makeJwt({ sub: 'user-2', 'cognito:username': 'carol', iat: now, exp: now + 3600 }),
      accessToken: makeJwt({ sub: 'user-2', iat: now, exp: now + 3600 }),
      refreshToken: 'refresh-new',
    };
    let refreshFailed = false;
    let swappedOn: string | null = null;
    const store: StorageAdapter = {
      async getItem(k) {
        const value = await data.getItem(k);
        if (k === 'refreshToken' && refreshFailed && swappedOn === null) {
          swappedOn = k;
          for (const [key, v] of Object.entries(fresh)) await data.setItem(key, v);
        }
        return value;
      },
      setItem: (k, v) => data.setItem(k, v),
      removeItem: (k) => data.removeItem(k),
    };
    (global as unknown as { fetch: unknown }).fetch = jest.fn(async () => {
      refreshFailed = true;
      return fakeResponse(400, { __type: 'NotAuthorizedException', message: 'expired' });
    });
    const f = fakeSync();
    const auth = new CognitoAuth(CONFIG, store, f.adapter);
    const events: string[] = [];
    auth.listen(({ event }) => events.push(event));

    const { tokens } = await auth.fetchAuthSession();

    expect(swappedOn).toBe('refreshToken');
    for (const [key, value] of Object.entries(fresh)) expect(await data.getItem(key)).toBe(value);
    expect(tokens?.accessToken.payload.sub).toBe('user-2');
    expect(f.events.filter((e) => e.type === 'SIGN_OUT')).toEqual([]);
    expect(events).toEqual([]);
  });

  test('a rejected refresh leaves a different user\'s session alone when it signs in from another tab during clean-up', async () => {
    const now = Math.floor(Date.now() / 1000);
    const shared = keyedStore({
      [`${KEY_PREFIX}.LastAuthUser`]: 'bob',
      [`${KEY_PREFIX}.bob.accessToken`]: makeJwt({ sub: 'sub-bob', iat: now - 3600, exp: now - 10 }),
      [`${KEY_PREFIX}.bob.idToken`]: makeJwt({ sub: 'sub-bob', iat: now - 3600, exp: now - 10 }),
      [`${KEY_PREFIX}.bob.refreshToken`]: 'refresh-bob',
    });
    const alice = {
      [`${KEY_PREFIX}.LastAuthUser`]: 'alice',
      [`${KEY_PREFIX}.alice.accessToken`]: makeJwt({ sub: 'sub-alice', iat: now, exp: now + 3600 }),
      [`${KEY_PREFIX}.alice.idToken`]: makeJwt({ sub: 'sub-alice', 'cognito:username': 'alice', iat: now, exp: now + 3600 }),
      [`${KEY_PREFIX}.alice.refreshToken`]: 'refresh-alice',
      [`${KEY_PREFIX}.alice.clockDrift`]: '0',
      [`${KEY_PREFIX}.alice.clockDriftUnit`]: 'ms',
      [`${KEY_PREFIX}.alice.signInDetails`]: '{"loginId":"alice"}',
    };
    let refreshFailed = false;
    let swappedOn: string | null = null;
    const store: StorageAdapter = {
      async getItem(k) {
        const value = await shared.getItem(k);
        if (k === `${KEY_PREFIX}.LastAuthUser` && refreshFailed && swappedOn === null) {
          swappedOn = k;
          for (const [key, v] of Object.entries(alice)) await shared.setItem(key, v);
        }
        return value;
      },
      setItem: (k, v) => shared.setItem(k, v),
      removeItem: (k) => shared.removeItem(k),
    };
    (global as unknown as { fetch: unknown }).fetch = jest.fn(async () => {
      refreshFailed = true;
      return fakeResponse(400, { __type: 'NotAuthorizedException', message: 'expired' });
    });
    const auth = new CognitoAuth({ ...CONFIG, tokenStorage: store }, undefined, false);

    await auth.fetchAuthSession();

    expect(swappedOn).toBe(`${KEY_PREFIX}.LastAuthUser`);
    for (const [key, value] of Object.entries(alice)) expect(shared.data.get(key)).toBe(value);
    expect((await auth.getCurrentUser()).username).toBe('alice');
  });
});

describe('CognitoAuth refresh concurrency', () => {
  afterEach(() => { jest.restoreAllMocks(); });

  test('concurrent fetchAuthSession calls share a single refresh', async () => {
    const now = Math.floor(Date.now() / 1000);
    const store = memStore({
      idToken: makeJwt({ iat: now, exp: now + 10 }),
      accessToken: makeJwt({ sub: 'user-1', iat: now, exp: now + 10 }),
      refreshToken: 'refresh-1',
      clockDrift: '0',
    });
    const newAccess = makeJwt({ sub: 'user-1', iat: now, exp: now + 3600 });
    const fetchMock = mockFetch({
      GetTokensFromRefreshToken: () => ({ AuthenticationResult: { IdToken: makeJwt({ iat: now, exp: now + 3600 }), AccessToken: newAccess } }),
    });
    const auth = new CognitoAuth(CONFIG, store);

    const [a, b, c] = await Promise.all([
      auth.fetchAuthSession(),
      auth.fetchAuthSession(),
      auth.fetchAuthSession(),
    ]);

    expect(fetchMock).toHaveBeenCalledTimes(1);
    expect(a.tokens!.accessToken.toString()).toBe(newAccess);
    expect(b.tokens!.accessToken.toString()).toBe(newAccess);
    expect(c.tokens!.accessToken.toString()).toBe(newAccess);
  });

  test('a later refresh starts fresh after the in-flight one settles', async () => {
    const now = Math.floor(Date.now() / 1000);
    const store = memStore({
      idToken: makeJwt({ iat: now, exp: now + 10 }),
      accessToken: makeJwt({ sub: 'user-1', iat: now, exp: now + 10 }),
      refreshToken: 'refresh-1',
      clockDrift: '0',
    });
    const fetchMock = mockFetch({
      GetTokensFromRefreshToken: () => ({ AuthenticationResult: { IdToken: makeJwt({ iat: now, exp: now + 3600 }), AccessToken: makeJwt({ sub: 'user-1', iat: now, exp: now + 3600 }) } }),
    });
    const auth = new CognitoAuth(CONFIG, store);

    await auth.fetchAuthSession();
    await store.setItem('idToken', makeJwt({ iat: now, exp: now + 10 }));
    await store.setItem('accessToken', makeJwt({ sub: 'user-1', iat: now, exp: now + 10 }));
    await auth.fetchAuthSession();

    expect(fetchMock).toHaveBeenCalledTimes(2);
  });
});

function fakeSync() {
  const events: TokenEvent[] = [];
  const api = {
    events,
    handler: undefined as ((e: TokenEvent) => void) | undefined,
    adapter: {
      start(onEvent: (e: TokenEvent) => void) { api.handler = onEvent; },
      broadcast(e: TokenEvent) { events.push(e); },
      stop() {},
    } as CrossTabSyncAdapter,
    fire(e: TokenEvent) { api.handler?.(e); },
  };
  return api;
}

describe('CognitoAuth cross-tab sync', () => {
  afterEach(() => { jest.restoreAllMocks(); });

  test('a sign-in in another tab emits signedIn with the user here', async () => {
    const shared = keyedStore();
    const handlers: ((e: TokenEvent) => void)[] = [];
    const bus = (): CrossTabSyncAdapter => {
      let mine: ((e: TokenEvent) => void) | undefined;
      return {
        start(onEvent) { mine = onEvent; handlers.push(onEvent); },
        broadcast(e) { for (const h of handlers) if (h !== mine) h(e); },
        stop() {},
      };
    };
    mockFetch({ InitiateAuth: () => ({ AuthenticationResult: sessionTokens('bob', 'sub-1') }) });
    const tabA = new CognitoAuth({ ...CONFIG, tokenStorage: shared }, undefined, bus());
    const tabB = new CognitoAuth({ ...CONFIG, tokenStorage: shared }, undefined, bus());
    const events: AuthEvent[] = [];
    tabB.listen((e) => events.push(e));

    await tabA.signIn({ username: 'bob', password: 'p', options: { authFlowType: 'USER_PASSWORD_AUTH' } });
    await until(() => events.length > 0);

    expect(events).toEqual([{ event: 'signedIn', data: { username: 'bob', userId: 'sub-1', signInDetails: { loginId: 'bob', authFlowType: 'USER_PASSWORD_AUTH' } } }]);
  });

  test('signOut broadcasts SIGN_OUT', async () => {
    const f = fakeSync();
    const auth = new CognitoAuth(CONFIG, signedInStore(), f.adapter);
    await auth.signOut();
    expect(f.events).toContainEqual({ type: 'SIGN_OUT', clientId: 'client1', stamp: expect.any(String), sub: 'user-1', at: expect.any(Number) });
  });

  test.each([
    ['succeeds', 200, true],
    ['fails', 400, undefined],
  ])('signOut({ global: true }) marks the SIGN_OUT broadcast as global only when GlobalSignOut %s', async (_outcome, status, expectedGlobal) => {
    (global as unknown as { fetch: unknown }).fetch = jest.fn(async () =>
      fakeResponse(status, status === 200 ? {} : { __type: 'NotAuthorizedException', message: 'no' }));
    const f = fakeSync();
    await new CognitoAuth(CONFIG, signedInStore(), f.adapter).signOut({ global: true });

    const sent = f.events.filter((e) => e.type === 'SIGN_OUT');
    expect(sent.map((e) => e.global)).toEqual([expectedGlobal]);
  });

  test('deleteUser marks the SIGN_OUT broadcast as global', async () => {
    mockFetch({ DeleteUser: () => ({}), ForgetDevice: () => ({}) });
    const f = fakeSync();
    await new CognitoAuth(CONFIG, signedInStore(), f.adapter).deleteUser();

    expect(f.events.filter((e) => e.type === 'SIGN_OUT').map((e) => e.global)).toEqual([true]);
  });

  test('a token refresh broadcasts TOKEN_UPDATE', async () => {
    const now = Math.floor(Date.now() / 1000);
    const store = memStore({
      idToken: makeJwt({ iat: now, exp: now + 10 }),
      accessToken: makeJwt({ sub: 'user-1', iat: now, exp: now + 10 }),
      refreshToken: 'refresh-1',
      clockDrift: '0',
    });
    mockFetch({
      GetTokensFromRefreshToken: () => ({ AuthenticationResult: { IdToken: makeJwt({ iat: now, exp: now + 3600 }), AccessToken: makeJwt({ sub: 'user-1', iat: now, exp: now + 3600 }) } }),
    });
    const f = fakeSync();
    const auth = new CognitoAuth(CONFIG, store, f.adapter);

    await auth.fetchAuthSession();

    expect(f.events).toContainEqual({ type: 'TOKEN_UPDATE', clientId: 'client1', stamp: expect.any(String) });
  });

  test('receiving a cross-tab SIGN_OUT is wired and handled safely', () => {
    const f = fakeSync();
    new CognitoAuth(CONFIG, memStore(), f.adapter);
    expect(typeof f.handler).toBe('function');
    expect(() => f.fire({ type: 'SIGN_OUT', clientId: 'client1' })).not.toThrow();
  });

  test('ignores events from a different clientId', () => {
    const f = fakeSync();
    const auth = new CognitoAuth(CONFIG, memStore(), f.adapter);
    const events: string[] = [];
    auth.listen(({ event }) => events.push(event));
    f.fire({ type: 'SIGN_OUT', clientId: 'other-client' });
    f.fire({ type: 'TOKEN_UPDATE', clientId: 'other-client' });
    expect(events).toEqual([]);
  });

  test('a cross-tab event during a refresh does not start a second refresh', async () => {
    const now = Math.floor(Date.now() / 1000);
    const store = memStore({
      idToken: makeJwt({ iat: now, exp: now + 10 }),
      accessToken: makeJwt({ sub: 'user-1', iat: now, exp: now + 10 }),
      refreshToken: 'refresh-1',
      clockDrift: '0',
    });
    let release: () => void = () => {};
    const gate = new Promise<void>((resolve) => { release = resolve; });
    const fetchMock = jest.fn(async () => {
      await gate;
      return fakeResponse(200, { AuthenticationResult: { IdToken: makeJwt({ iat: now, exp: now + 3600 }), AccessToken: makeJwt({ sub: 'user-1', iat: now, exp: now + 3600 }) } });
    });
    (global as unknown as { fetch: unknown }).fetch = fetchMock;
    const f = fakeSync();
    const auth = new CognitoAuth(CONFIG, store, f.adapter);

    const first = auth.fetchAuthSession();
    await new Promise((r) => setTimeout(r, 0));
    f.fire({ type: 'TOKEN_UPDATE', clientId: 'client1' });
    const second = auth.fetchAuthSession();
    await new Promise((r) => setTimeout(r, 0));
    release();
    await Promise.all([first, second]);

    expect(fetchMock).toHaveBeenCalledTimes(1);
  });
});

describe('CognitoAuth refresh vs sign-out', () => {
  afterEach(() => { jest.restoreAllMocks(); });

  const tick = () => new Promise((r) => setTimeout(r, 0));

  function nearExpiryStore() {
    const now = Math.floor(Date.now() / 1000);
    return memStore({
      idToken: makeJwt({ iat: now, exp: now + 10 }),
      accessToken: makeJwt({ sub: 'user-1', iat: now, exp: now + 10 }),
      refreshToken: 'refresh-1',
      clockDrift: '0',
    });
  }

  function gatedFetch(signInTokens?: Record<string, unknown>) {
    const now = Math.floor(Date.now() / 1000);
    let release: () => void = () => {};
    const gate = new Promise<void>((resolve) => { release = resolve; });
    (global as unknown as { fetch: unknown }).fetch = jest.fn(async (_url: string, init: RequestInit) => {
      const target = (init.headers as Record<string, string>)['X-Amz-Target'].split('.')[1];
      if (target === 'GetTokensFromRefreshToken') {
        await gate;
        return fakeResponse(200, { AuthenticationResult: { IdToken: makeJwt({ sub: 'refreshed', iat: now, exp: now + 3600 }), AccessToken: makeJwt({ sub: 'user-1', iat: now, exp: now + 3600 }), RefreshToken: 'refresh-2' } });
      }
      return fakeResponse(200, { AuthenticationResult: signInTokens });
    });
    return () => release();
  }

  test('a refresh that finishes after signOut does not write tokens back or broadcast', async () => {
    const store = nearExpiryStore();
    const release = gatedFetch();
    const f = fakeSync();
    const auth = new CognitoAuth(CONFIG, store, f.adapter);
    const events: string[] = [];
    auth.listen(({ event }) => events.push(event));

    const pending = auth.fetchAuthSession();
    await tick();
    await auth.signOut();
    release();
    const session = await pending;

    expect(session.tokens).toBeUndefined();
    expect(await store.getItem('accessToken')).toBeNull();
    expect(await store.getItem('refreshToken')).toBeNull();
    expect(f.events.filter((e) => e.type === 'TOKEN_UPDATE')).toHaveLength(0);
    expect(events).not.toContain('tokenRefresh');
    expect(events).not.toContain('tokenRefresh_failure');
    expect((await auth.fetchAuthSession()).tokens).toBeUndefined();
  });

  test('a refresh in another tab that finishes after this tab signs out does not restore the session', async () => {
    const shared = nearExpiryStore();
    const release = gatedFetch();
    const tabA = new CognitoAuth(CONFIG, shared);
    const tabB = new CognitoAuth(CONFIG, shared);

    const pending = tabB.fetchAuthSession();
    await tick();
    await tabA.signOut();
    release();
    await pending;

    expect(await shared.getItem('accessToken')).toBeNull();
    expect(await shared.getItem('refreshToken')).toBeNull();
    expect((await tabA.fetchAuthSession()).tokens).toBeUndefined();
  });

  test('a cross-tab SIGN_OUT during a refresh discards the refresh result', async () => {
    const store = nearExpiryStore();
    const release = gatedFetch();
    const f = fakeSync();
    const auth = new CognitoAuth(CONFIG, store, f.adapter);

    const pending = auth.fetchAuthSession();
    await tick();
    f.fire({ type: 'SIGN_OUT', clientId: 'client1' });
    release();
    const session = await pending;

    expect(session.tokens).toBeUndefined();
    expect(await store.getItem('refreshToken')).not.toBe('refresh-2');
    expect(f.events.filter((e) => e.type === 'TOKEN_UPDATE')).toHaveLength(0);
  });

  test('a stale refresh does not overwrite a sign-in that happened after signOut', async () => {
    const store = nearExpiryStore();
    const signInTokens = tokenResult();
    const release = gatedFetch(signInTokens);
    const auth = new CognitoAuth(CONFIG, store);

    const pending = auth.fetchAuthSession();
    await tick();
    await auth.signOut();
    await auth.signIn({ username: 'bob', password: 'p', options: { authFlowType: 'USER_PASSWORD_AUTH' } });
    release();
    await pending;

    expect(await store.getItem('accessToken')).toBe(signInTokens.AccessToken);
    expect(await store.getItem('refreshToken')).toBe(signInTokens.RefreshToken);
  });

  test('a sign-in that lands while a stale refresh is writing tokens is kept', async () => {
    const inner = nearExpiryStore();
    let paused = false;
    let resume: () => void = () => {};
    let armed = true;
    const store: StorageAdapter = {
      getItem: (k) => inner.getItem(k),
      removeItem: (k) => inner.removeItem(k),
      async setItem(k, v) {
        await inner.setItem(k, v);
        if (armed && k === 'idToken') {
          armed = false;
          paused = true;
          await new Promise<void>((r) => { resume = r; });
        }
      },
    };
    const signInTokens = tokenResult();
    gatedFetch(signInTokens)();
    const auth = new CognitoAuth(CONFIG, store);

    const pending = auth.fetchAuthSession();
    for (let i = 0; i < 50 && !paused; i++) await tick();
    expect(paused).toBe(true);
    await auth.signOut();
    await auth.signIn({ username: 'bob', password: 'p', options: { authFlowType: 'USER_PASSWORD_AUTH' } });
    resume();
    const session = await pending;

    expect(session.tokens?.accessToken.toString()).toBe(signInTokens.AccessToken);
    expect(await inner.getItem('idToken')).toBe(signInTokens.IdToken);
    expect(await inner.getItem('accessToken')).toBe(signInTokens.AccessToken);
    expect(await inner.getItem('refreshToken')).toBe(signInTokens.RefreshToken);
  });

  test('no refresh starts while a global sign-out is in progress', async () => {
    const now = Math.floor(Date.now() / 1000);
    const store = nearExpiryStore();
    let releaseSignOut: () => void = () => {};
    const signOutGate = new Promise<void>((r) => { releaseSignOut = r; });
    let signOutCalled = false;
    let refreshes = 0;
    (global as unknown as { fetch: unknown }).fetch = jest.fn(async (_url: string, init: RequestInit) => {
      const target = (init.headers as Record<string, string>)['X-Amz-Target'].split('.')[1];
      if (target === 'GlobalSignOut') {
        signOutCalled = true;
        await signOutGate;
        return fakeResponse(200, {});
      }
      refreshes += 1;
      return fakeResponse(200, { AuthenticationResult: { IdToken: makeJwt({ iat: now, exp: now + 10 }), AccessToken: makeJwt({ sub: 'user-1', iat: now, exp: now + 10 }) } });
    });
    const f = fakeSync();
    const auth = new CognitoAuth(CONFIG, store, f.adapter);

    const signingOut = auth.signOut({ global: true });
    for (let i = 0; i < 50 && !signOutCalled; i++) await tick();
    expect(signOutCalled).toBe(true);
    const during = await auth.fetchAuthSession();
    releaseSignOut();
    await signingOut;

    expect(refreshes).toBe(0);
    expect(during.tokens).toBeUndefined();
    expect(f.events.filter((e) => e.type === 'TOKEN_UPDATE')).toHaveLength(0);
    expect(await store.getItem('refreshToken')).toBeNull();
  });
});

function laggyStores(initial: Record<string, string>, lagMs: number): { tabA: StorageAdapter; tabB: StorageAdapter } {
  const a = new Map(Object.entries(initial));
  const b = new Map(Object.entries(initial));
  const view = (own: Map<string, string>, other: Map<string, string>): StorageAdapter => ({
    async getItem(k) { return own.has(k) ? (own.get(k) as string) : null; },
    async setItem(k, v) { own.set(k, v); setTimeout(() => other.set(k, v), lagMs); },
    async removeItem(k) { own.delete(k); setTimeout(() => other.delete(k), lagMs); },
  });
  return { tabA: view(a, b), tabB: view(b, a) };
}

function fakeBus(): () => CrossTabSyncAdapter {
  const handlers: ((e: TokenEvent) => void)[] = [];
  return () => {
    let mine: ((e: TokenEvent) => void) | undefined;
    return {
      start(onEvent: (e: TokenEvent) => void) { mine = onEvent; handlers.push(onEvent); },
      broadcast(e: TokenEvent) { for (const h of handlers) if (h !== mine) h(e); },
      stop() {},
    };
  };
}

async function until(cond: () => boolean, ms = 3000): Promise<void> {
  const end = Date.now() + ms;
  while (!cond()) {
    if (Date.now() > end) throw new Error('timed out waiting');
    await new Promise((r) => setTimeout(r, 5));
  }
}

describe('CognitoAuth cross-tab storage lag', () => {
  afterEach(() => { jest.restoreAllMocks(); });

  function sessionValues(sub: string) {
    const now = Math.floor(Date.now() / 1000);
    return {
      idToken: makeJwt({ sub, iat: now, exp: now + 3600 }),
      accessToken: makeJwt({ sub, username: 'bob', iat: now, exp: now + 3600 }),
      refreshToken: `refresh-${sub}`,
      clockDrift: '0',
    };
  }

  test('another tab emits signedIn only once the new tokens are visible in its storage', async () => {
    const { tabA, tabB } = laggyStores({}, 50);
    const bus = fakeBus();
    mockFetch({ InitiateAuth: () => ({ AuthenticationResult: tokenResult() }) });
    const a = new CognitoAuth(CONFIG, tabA, bus());
    const b = new CognitoAuth(CONFIG, tabB, bus());
    const seen: { event: string; hasTokens: boolean }[] = [];
    b.listen(({ event }) => { void b.fetchAuthSession().then((s) => seen.push({ event, hasTokens: !!s.tokens })); });

    await a.signIn({ username: 'bob', password: 'p', options: { authFlowType: 'USER_PASSWORD_AUTH' } });
    await until(() => seen.length > 0);

    expect(seen).toEqual([{ event: 'signedIn', hasTokens: true }]);
  });

  test('a sign-out in another tab is not undone by a refresh that reads stale storage', async () => {
    const now = Math.floor(Date.now() / 1000);
    const { tabA, tabB } = laggyStores({
      idToken: makeJwt({ iat: now, exp: now + 10 }),
      accessToken: makeJwt({ sub: 'user-1', iat: now, exp: now + 10 }),
      refreshToken: 'refresh-1',
      clockDrift: '0',
    }, 50);
    const bus = fakeBus();
    const fetchMock = mockFetch({
      GetTokensFromRefreshToken: () => ({ AuthenticationResult: { IdToken: makeJwt({ sub: 'refreshed', iat: now, exp: now + 3600 }), AccessToken: makeJwt({ sub: 'user-1', iat: now + 1, exp: now + 3600 }), RefreshToken: 'refresh-2' } }),
    });
    const a = new CognitoAuth(CONFIG, tabA, bus());
    const b = new CognitoAuth(CONFIG, tabB, bus());
    const seen: { event: string; hasTokens: boolean }[] = [];
    b.listen(({ event }) => { void b.fetchAuthSession().then((s) => seen.push({ event, hasTokens: !!s.tokens })); });

    await a.signOut();
    const during = await b.fetchAuthSession();
    await until(() => seen.length > 0);
    await new Promise((r) => setTimeout(r, 100));

    expect(during.tokens).toBeUndefined();
    expect(fetchMock).not.toHaveBeenCalled();
    expect(seen).toEqual([{ event: 'signedOut', hasTokens: false }]);
    expect(await tabA.getItem('refreshToken')).toBeNull();
    expect(await tabB.getItem('refreshToken')).toBeNull();
  });

  test('during a sign-out from another tab, fetchAuthSession does not return the stale session', async () => {
    const { tabA, tabB } = laggyStores(sessionValues('user-1'), 50);
    const bus = fakeBus();
    const a = new CognitoAuth(CONFIG, tabA, bus());
    const b = new CognitoAuth(CONFIG, tabB, bus());

    await a.signOut();

    expect(await tabB.getItem('accessToken')).not.toBeNull();
    expect((await b.fetchAuthSession()).tokens).toBeUndefined();
  });

  test('a sign-out clears a duplicated per-tab session that holds the same tokens', async () => {
    const values = sessionValues('user-1');
    const bus = fakeBus();
    const storeB = memStore({ ...values });
    const a = new CognitoAuth(CONFIG, memStore({ ...values }), bus());
    const b = new CognitoAuth(CONFIG, storeB, bus());
    const events: string[] = [];
    b.listen(({ event }) => events.push(event));

    await a.signOut();
    await until(() => events.length > 0);

    expect(events).toEqual(['signedOut']);
    expect(await storeB.getItem('accessToken')).toBeNull();
    expect((await b.fetchAuthSession()).tokens).toBeUndefined();
  });

  test('a sign-out does not touch another tab that holds a different per-tab session', async () => {
    const bus = fakeBus();
    const storeB = memStore(sessionValues('user-2'));
    const a = new CognitoAuth(CONFIG, memStore(sessionValues('user-1')), bus());
    const b = new CognitoAuth(CONFIG, storeB, bus());
    const events: string[] = [];
    b.listen(({ event }) => events.push(event));

    await a.signOut();
    await new Promise((r) => setTimeout(r, 50));

    expect(events).toEqual([]);
    expect(await storeB.getItem('refreshToken')).toBe('refresh-user-2');
  });

  test('a sign-out for a different per-tab session keeps this tab\'s in-flight refresh', async () => {
    const bus = fakeBus();
    const now = Math.floor(Date.now() / 1000);
    const storeB = memStore({
      idToken: makeJwt({ sub: 'user-2', iat: now, exp: now + 10 }),
      accessToken: makeJwt({ sub: 'user-2', iat: now, exp: now + 10 }),
      refreshToken: 'refresh-user-2',
      clockDrift: '0',
    });
    let release: () => void = () => {};
    const gate = new Promise<void>((r) => { release = r; });
    mockFetch({
      GetTokensFromRefreshToken: () => gate.then(() => ({
        AuthenticationResult: {
          IdToken: makeJwt({ sub: 'user-2', iat: now, exp: now + 3600 }),
          AccessToken: makeJwt({ sub: 'user-2', iat: now, exp: now + 3600 }),
          RefreshToken: 'refresh-user-2-rotated',
        },
      })),
    });
    const b = new CognitoAuth(CONFIG, storeB, bus());
    const sender = bus();
    sender.start(() => {});

    const pending = b.fetchAuthSession();
    await new Promise((r) => setTimeout(r, 10));
    sender.broadcast({ type: 'SIGN_OUT', clientId: CONFIG.clientId, stamp: 'user-1-stamp', sub: 'user-1', at: Date.now() });
    release();

    expect((await pending).tokens?.accessToken.payload.sub).toBe('user-2');
    expect(await storeB.getItem('refreshToken')).toBe('refresh-user-2-rotated');
  });

  test.each([
    ['a global sign-out', 'user-1', true, 0, undefined],
    ['a global sign-out', 'user-2', true, 0, 'user-2'],
    ['a global sign-out', 'user-1', true, 60_000, 'user-1'],
    ['a local sign-out', 'user-1', false, 0, 'user-1'],
  ])('%s by user-1 in another tab, seen by a separately signed-in tab of %s (global %s, sent %d ms before its sign-in), leaves %s signed in', async (_kind, sub, isGlobal, sentBeforeMs, expectedSub) => {
    const bus = fakeBus();
    const now = Math.floor(Date.now() / 1000);
    const store = memStore({
      idToken: makeJwt({ sub, iat: now, exp: now + 3600, jti: 'tab-b-id' }),
      accessToken: makeJwt({ sub, username: 'bob', iat: now, exp: now + 3600, jti: 'tab-b-access' }),
      refreshToken: 'refresh-tab-b',
      clockDrift: '0',
    });
    const tabB = new CognitoAuth(CONFIG, store, bus());
    const events: string[] = [];
    tabB.listen(({ event }) => events.push(event));
    const sender = bus();
    sender.start(() => {});

    sender.broadcast({
      type: 'SIGN_OUT', clientId: CONFIG.clientId, stamp: 'tab-a-access', sub: 'user-1', at: now * 1000 - sentBeforeMs, ...(isGlobal ? { global: true } : {}),
    });
    if (expectedSub === undefined) await until(() => events.length > 0);
    else await new Promise((r) => setTimeout(r, 10));

    expect((await tabB.fetchAuthSession()).tokens?.accessToken.payload.sub).toBe(expectedSub);
    expect(events).toEqual(expectedSub === undefined ? ['signedOut'] : []);
  });

  test('a sign-out for a different per-tab session does not block fetchAuthSession behind queued events', async () => {
    const bus = fakeBus();
    const b = new CognitoAuth(CONFIG, memStore(sessionValues('user-2')), bus());
    const sender = bus();
    sender.start(() => {});

    sender.broadcast({ type: 'SIGN_IN', clientId: CONFIG.clientId, stamp: 'never-visible' });
    sender.broadcast({ type: 'SIGN_OUT', clientId: CONFIG.clientId, stamp: 'user-1-stamp' });
    await new Promise((r) => setTimeout(r, 0));

    expect((await b.fetchAuthSession()).tokens).toBeDefined();
  });

  test('a sign-out from another tab during a refresh write does not bring the session back (shared storage)', async () => {
    const bus = fakeBus();
    const now = Math.floor(Date.now() / 1000);
    const data = memStore({
      idToken: makeJwt({ sub: 'user-1', iat: now, exp: now + 10 }),
      accessToken: makeJwt({ sub: 'user-1', iat: now, exp: now + 10 }),
      refreshToken: 'refresh-1',
      clockDrift: '0',
    });
    let releaseWrite: () => void = () => {};
    const writeGate = new Promise<void>((r) => { releaseWrite = r; });
    let writing: () => void = () => {};
    const writeStarted = new Promise<void>((r) => { writing = r; });
    const shared: StorageAdapter = {
      getItem: (k) => data.getItem(k),
      setItem: async (k, v) => { writing(); await writeGate; await data.setItem(k, v); },
      removeItem: (k) => data.removeItem(k),
    };
    mockFetch({
      GetTokensFromRefreshToken: () => ({
        AuthenticationResult: {
          IdToken: makeJwt({ sub: 'user-1', iat: now, exp: now + 3600 }),
          AccessToken: makeJwt({ sub: 'user-1', iat: now, exp: now + 3600 }),
          RefreshToken: 'refresh-2',
        },
      }),
    });
    const b = new CognitoAuth(CONFIG, shared, bus());
    const sender = bus();
    sender.start(() => {});

    const pending = b.fetchAuthSession();
    await writeStarted;
    for (const key of ['idToken', 'accessToken', 'refreshToken', 'clockDrift']) await data.removeItem(key);
    sender.broadcast({ type: 'SIGN_OUT', clientId: CONFIG.clientId, stamp: 'stamp-from-tab-a-refresh' });
    await new Promise((r) => setTimeout(r, 0));
    releaseWrite();

    expect((await pending).tokens).toBeUndefined();
    expect(await data.getItem('refreshToken')).toBeNull();
    expect(await data.getItem('accessToken')).toBeNull();
    expect(await data.getItem('idToken')).toBeNull();
  });

  function expiringStore(sub: string, refreshToken: string): StorageAdapter {
    const now = Math.floor(Date.now() / 1000);
    return memStore({
      idToken: makeJwt({ sub, iat: now, exp: now + 10 }),
      accessToken: makeJwt({ sub, iat: now, exp: now + 10 }),
      refreshToken,
      clockDrift: '0',
    });
  }

  function refreshedTokens(sub: string, refreshToken: string) {
    const now = Math.floor(Date.now() / 1000);
    return {
      AuthenticationResult: {
        IdToken: makeJwt({ sub, iat: now, exp: now + 3600 }),
        AccessToken: makeJwt({ sub, iat: now, exp: now + 3600 }),
        RefreshToken: refreshToken,
      },
    };
  }

  test('a sign-out from another tab removes tokens that a refresh wrote back after the sign-out', async () => {
    const bus = fakeBus();
    const store = expiringStore('user-1', 'refresh-1');
    let signedOutAt = 0;
    mockFetch({
      GetTokensFromRefreshToken: () => {
        signedOutAt = Date.now();
        return refreshedTokens('user-1', 'refresh-2');
      },
    });
    const b = new CognitoAuth(CONFIG, store, bus());
    const events: string[] = [];
    b.listen(({ event }) => events.push(event));
    const sender = bus();
    const seen: TokenEvent[] = [];
    sender.start((e) => seen.push(e));

    const refreshed = (await b.fetchAuthSession()).tokens;
    expect(await store.getItem('refreshToken')).toBe('refresh-2');
    sender.broadcast({ type: 'SIGN_OUT', clientId: CONFIG.clientId, stamp: 'stamp-from-tab-a-refresh', sub: 'user-1', at: signedOutAt });
    await until(() => events.includes('signedOut'));

    expect(await store.getItem('refreshToken')).toBeNull();
    expect(await store.getItem('accessToken')).toBeNull();
    expect((await b.fetchAuthSession()).tokens).toBeUndefined();
    const revivedStamp = `user-1:${String(decodeJwt(refreshed?.accessToken.toString() ?? '')['iat'])}:${String(decodeJwt(refreshed?.accessToken.toString() ?? '')['exp'])}`;
    expect(seen).toContainEqual(expect.objectContaining({ type: 'SIGN_OUT', stamp: revivedStamp }));
  });

  test('a failed clean-up of written-back tokens still signs this tab out', async () => {
    const bus = fakeBus();
    const store = expiringStore('user-1', 'refresh-1');
    let removes = 0;
    const failing: StorageAdapter = {
      getItem: (k) => store.getItem(k),
      setItem: (k, v) => store.setItem(k, v),
      removeItem: async (k) => {
        removes += 1;
        if (removes === 1) throw new Error('storage unavailable');
        return store.removeItem(k);
      },
    };
    let signedOutAt = 0;
    mockFetch({
      GetTokensFromRefreshToken: () => {
        signedOutAt = Date.now();
        return refreshedTokens('user-1', 'refresh-2');
      },
    });
    const b = new CognitoAuth(CONFIG, failing, bus());
    const events: string[] = [];
    b.listen(({ event }) => events.push(event));
    const sender = bus();
    sender.start(() => {});

    expect((await b.fetchAuthSession()).tokens).toBeDefined();
    expect(await store.getItem('refreshToken')).toBe('refresh-2');
    sender.broadcast({ type: 'SIGN_OUT', clientId: CONFIG.clientId, stamp: 'stamp-from-tab-a-refresh', sub: 'user-1', at: signedOutAt });
    await until(() => events.includes('signedOut'));

    expect(await store.getItem('refreshToken')).toBeNull();
    expect((await b.fetchAuthSession()).tokens).toBeUndefined();
  });

  test('a sign-out from another tab ends an overlapping refresh even when this tab still sees the old tokens', async () => {
    const bus = fakeBus();
    const store = expiringStore('user-1', 'refresh-1');
    let release: () => void = () => {};
    const gate = new Promise<void>((r) => { release = r; });
    mockFetch({ GetTokensFromRefreshToken: () => gate.then(() => refreshedTokens('user-1', 'refresh-2')) });
    const b = new CognitoAuth(CONFIG, store, bus());
    const events: string[] = [];
    b.listen(({ event }) => events.push(event));
    const sender = bus();
    sender.start(() => {});

    const pending = b.fetchAuthSession();
    await new Promise((r) => setTimeout(r, 10));
    sender.broadcast({ type: 'SIGN_OUT', clientId: CONFIG.clientId, stamp: 'stamp-from-tab-a-refresh', sub: 'user-1', at: Date.now() });
    release();

    expect((await pending).tokens).toBeUndefined();
    await until(() => events.includes('signedOut'));
    expect(await store.getItem('refreshToken')).toBeNull();
  });

  test('a sign-in in another tab during a refresh keeps the new session', async () => {
    const now = Math.floor(Date.now() / 1000);
    const store = expiringStore('user-1', 'refresh-1');
    let release: () => void = () => {};
    const gate = new Promise<void>((r) => { release = r; });
    mockFetch({ GetTokensFromRefreshToken: () => gate.then(() => refreshedTokens('user-1', 'refresh-2')) });
    const b = new CognitoAuth(CONFIG, store);

    const pending = b.fetchAuthSession();
    await new Promise((r) => setTimeout(r, 10));
    const newAccess = makeJwt({ sub: 'user-1', jti: 'tab-c', iat: now, exp: now + 3600 });
    await store.setItem('idToken', makeJwt({ sub: 'user-1', iat: now, exp: now + 3600 }));
    await store.setItem('accessToken', newAccess);
    await store.setItem('refreshToken', 'refresh-c');
    release();

    const tokens = (await pending).tokens;
    expect(tokens?.accessToken.toString()).toBe(newAccess);
    expect(await store.getItem('refreshToken')).toBe('refresh-c');
    expect(await store.getItem('accessToken')).toBe(newAccess);
  });

  test('a refresh in another tab that lands between this tab\'s writes leaves one whole session', async () => {
    const now = Math.floor(Date.now() / 1000);
    const data = expiringStore('user-1', 'refresh-1');
    const otherId = makeJwt({ sub: 'user-1', jti: 'tab-a-id', iat: now, exp: now + 3600 });
    const otherAccess = makeJwt({ sub: 'user-1', jti: 'tab-a', iat: now, exp: now + 3600 });
    let first = true;
    const store: StorageAdapter = {
      getItem: (k) => data.getItem(k),
      removeItem: (k) => data.removeItem(k),
      async setItem(k, v) {
        if (!first) return data.setItem(k, v);
        first = false;
        await data.setItem('idToken', otherId);
        await data.setItem('accessToken', otherAccess);
        await data.setItem(k, v);
        await data.setItem('refreshToken', 'refresh-a');
      },
    };
    mockFetch({ GetTokensFromRefreshToken: () => refreshedTokens('user-1', 'refresh-b') });
    const b = new CognitoAuth(CONFIG, store);

    const tokens = (await b.fetchAuthSession()).tokens;

    expect(await data.getItem('idToken')).toBe(otherId);
    expect(await data.getItem('accessToken')).toBe(otherAccess);
    expect(await data.getItem('refreshToken')).toBe('refresh-a');
    expect(tokens?.accessToken.toString()).toBe(otherAccess);
  });
});

describe('CognitoAuth listen (auth events)', () => {
  afterEach(() => { jest.restoreAllMocks(); });

  test('signOut emits signedOut to listeners', async () => {
    const auth = new CognitoAuth(CONFIG, signedInStore());
    const events: string[] = [];
    auth.listen(({ event }) => events.push(event));
    await auth.signOut();
    expect(events).toContain('signedOut');
  });

  test('a refresh emits tokenRefresh (not signedIn)', async () => {
    const now = Math.floor(Date.now() / 1000);
    const store = memStore({
      idToken: makeJwt({ iat: now, exp: now + 10 }),
      accessToken: makeJwt({ sub: 'user-1', iat: now, exp: now + 10 }),
      refreshToken: 'refresh-1',
      clockDrift: '0',
    });
    mockFetch({
      GetTokensFromRefreshToken: () => ({ AuthenticationResult: { IdToken: makeJwt({ iat: now, exp: now + 3600 }), AccessToken: makeJwt({ sub: 'user-1', iat: now, exp: now + 3600 }) } }),
    });
    const auth = new CognitoAuth(CONFIG, store);
    const events: string[] = [];
    auth.listen(({ event }) => events.push(event));

    await auth.fetchAuthSession();

    expect(events).toContain('tokenRefresh');
    expect(events).not.toContain('signedIn');
  });

  test('a cross-tab SIGN_OUT emits signedOut locally', async () => {
    const f = fakeSync();
    const auth = new CognitoAuth(CONFIG, memStore(), f.adapter);
    const events: string[] = [];
    auth.listen(({ event }) => events.push(event));
    f.fire({ type: 'SIGN_OUT', clientId: 'client1' });
    await new Promise((r) => setTimeout(r, 0));
    expect(events).toEqual(['signedOut']);
  });

  test('unsubscribe stops further events', async () => {
    const auth = new CognitoAuth(CONFIG, signedInStore());
    const events: string[] = [];
    const unsub = auth.listen(({ event }) => events.push(event));
    unsub();
    await auth.signOut();
    expect(events).toEqual([]);
  });

  test('concurrent callers on one rejected refresh get a single tokenRefresh_failure and all read as signed out', async () => {
    const now = Math.floor(Date.now() / 1000);
    const store = memStore({
      idToken: makeJwt({ iat: now - 3600, exp: now - 10 }),
      accessToken: makeJwt({ sub: 'user-1', iat: now - 3600, exp: now - 10 }),
      refreshToken: 'refresh-1',
      clockDrift: '0',
    });
    const fetchMock = jest.fn<(url: string, init: RequestInit) => Promise<Response>>(async () => fakeResponse(400, { __type: 'NotAuthorizedException', message: 'Refresh Token has expired' }));
    (global as unknown as { fetch: unknown }).fetch = fetchMock;
    const auth = new CognitoAuth(CONFIG, store);
    const events: string[] = [];
    auth.listen(({ event }) => events.push(event));

    const results = await Promise.all([auth.fetchAuthSession(), auth.fetchAuthSession(), auth.fetchAuthSession()]);

    expect(results.map((r) => r.tokens)).toEqual([undefined, undefined, undefined]);
    expect(fetchMock).toHaveBeenCalledTimes(1);
    expect(events.filter((e) => e === 'tokenRefresh_failure')).toHaveLength(1);
  });

  test('a throwing listener does not break the auth flow', async () => {
    const auth = new CognitoAuth(CONFIG, signedInStore());
    auth.listen(() => { throw new Error('listener boom'); });
    await expect(auth.signOut()).resolves.toBeUndefined();
  });
});

describe('CognitoAuth attributes', () => {
  afterEach(() => { jest.restoreAllMocks(); });

  test('fetchUserAttributes returns mapped attributes using the session token', async () => {
    const store = signedInStore();
    const accessToken = (await store.getItem('accessToken'))!;
    const fetchMock = mockFetch({
      GetUser: () => ({ UserAttributes: [{ Name: 'email', Value: 'b@x.com' }] }),
    });
    const auth = new CognitoAuth(CONFIG, store);

    const out = await auth.fetchUserAttributes();

    const body = JSON.parse((fetchMock.mock.calls[0][1] as RequestInit).body as string);
    expect(body.AccessToken).toBe(accessToken);
    expect(out).toEqual({ email: 'b@x.com' });
  });

  test('updateUserAttribute takes the Amplify userAttribute shape and returns that attribute\'s result', async () => {
    const fetchMock = mockFetch({
      UpdateUserAttributes: () => ({ CodeDeliveryDetailsList: [{ AttributeName: 'email', DeliveryMedium: 'EMAIL', Destination: 'b***@x.com' }] }),
    });
    const out = await new CognitoAuth(CONFIG, signedInStore()).updateUserAttribute({ userAttribute: { attributeKey: 'email', value: 'n@x.com' } });
    expect(JSON.parse((fetchMock.mock.calls[0][1] as RequestInit).body as string).UserAttributes).toEqual([{ Name: 'email', Value: 'n@x.com' }]);
    expect(out).toEqual({
      isUpdated: false,
      nextStep: { updateAttributeStep: 'CONFIRM_ATTRIBUTE_WITH_CODE', codeDeliveryDetails: { destination: 'b***@x.com', deliveryMedium: 'EMAIL', attributeName: 'email' } },
    });
  });

  test('sendUserAttributeVerificationCode and confirmUserAttribute take userAttributeKey', async () => {
    const fetchMock = mockFetch({ GetUserAttributeVerificationCode: () => ({}), VerifyUserAttribute: () => ({}) });
    const auth = new CognitoAuth(CONFIG, signedInStore());
    await auth.sendUserAttributeVerificationCode({ userAttributeKey: 'email' });
    await auth.confirmUserAttribute({ userAttributeKey: 'email', confirmationCode: '123456' });
    const bodies = fetchMock.mock.calls.map((c) => JSON.parse((c[1] as RequestInit).body as string) as Record<string, unknown>);
    expect(bodies[0].AttributeName).toBe('email');
    expect(bodies[1]).toMatchObject({ AttributeName: 'email', Code: '123456' });
  });

  test('updateUserAttributes sends UpdateUserAttributes and maps per-attribute next steps', async () => {
    const store = signedInStore();
    const fetchMock = mockFetch({
      UpdateUserAttributes: () => ({
        CodeDeliveryDetailsList: [{ AttributeName: 'email', DeliveryMedium: 'EMAIL', Destination: 'b***@x.com' }],
      }),
    });
    const auth = new CognitoAuth(CONFIG, store);

    const out = await auth.updateUserAttributes({ userAttributes: { email: 'b@x.com', nickname: 'bo' } });

    const init = fetchMock.mock.calls[0][1] as RequestInit;
    expect((init.headers as Record<string, string>)['X-Amz-Target']).toBe('AWSCognitoIdentityProviderService.UpdateUserAttributes');
    expect(out.email.nextStep.updateAttributeStep).toBe('CONFIRM_ATTRIBUTE_WITH_CODE');
    expect(out.nickname.nextStep.updateAttributeStep).toBe('DONE');
  });

  test('deleteUserAttributes sends DeleteUserAttributes with the attribute names', async () => {
    const store = signedInStore();
    const fetchMock = mockFetch({ DeleteUserAttributes: () => ({}) });
    const auth = new CognitoAuth(CONFIG, store);

    await auth.deleteUserAttributes({ userAttributeKeys: ['nickname'] });

    const init = fetchMock.mock.calls[0][1] as RequestInit;
    expect((init.headers as Record<string, string>)['X-Amz-Target']).toBe('AWSCognitoIdentityProviderService.DeleteUserAttributes');
    expect(JSON.parse(init.body as string).UserAttributeNames).toEqual(['nickname']);
  });

  test('an attribute call refreshes a near-expiry session before calling the API', async () => {
    const now = Math.floor(Date.now() / 1000);
    const store = memStore({
      idToken: makeJwt({ iat: now, exp: now + 10 }),
      accessToken: makeJwt({ sub: 'user-1', iat: now, exp: now + 10 }),
      refreshToken: 'refresh-1',
      clockDrift: '0',
    });
    const newAccess = makeJwt({ sub: 'user-1', iat: now, exp: now + 3600 });
    const fetchMock = mockFetch({
      GetTokensFromRefreshToken: () => ({ AuthenticationResult: { IdToken: makeJwt({ iat: now, exp: now + 3600 }), AccessToken: newAccess } }),
      UpdateUserAttributes: () => ({}),
    });
    const auth = new CognitoAuth(CONFIG, store);

    await auth.updateUserAttributes({ userAttributes: { nickname: 'bo' } });

    const calls = fetchMock.mock.calls.map((c) => {
      const init = c[1] as RequestInit;
      return {
        target: (init.headers as Record<string, string>)['X-Amz-Target'].split('.')[1],
        body: JSON.parse(init.body as string) as Record<string, unknown>,
      };
    });
    expect(calls.map((c) => c.target)).toEqual(['GetTokensFromRefreshToken', 'UpdateUserAttributes']);
    expect(calls[1].body.AccessToken).toBe(newAccess);
  });

  test('throws UserUnAuthenticatedException when not signed in', async () => {
    const auth = new CognitoAuth(CONFIG, memStore());
    await expect(auth.updateUserAttributes({ userAttributes: { nickname: 'bo' } }))
      .rejects.toBeInstanceOf(UserUnAuthenticatedException);
  });
});

describe('CognitoAuth mfa', () => {
  afterEach(() => { jest.restoreAllMocks(); });

  test('setUpTOTP fills the setup URI account name with the signed-in username', async () => {
    mockFetch({ InitiateAuth: () => ({ AuthenticationResult: sessionTokens('bob') }), AssociateSoftwareToken: () => ({ SecretCode: 'SECRET' }) });
    const auth = new CognitoAuth(CONFIG, keyedStore(), false);
    await auth.signIn({ username: 'bob', password: 'p', options: { authFlowType: 'USER_PASSWORD_AUTH' } });
    const details = await auth.setUpTOTP();
    expect(details.getSetupUri('MyApp').toString()).toBe('otpauth://totp/MyApp:bob?secret=SECRET&issuer=MyApp');
    expect(details.getSetupUri('MyApp', 'other').toString()).toBe('otpauth://totp/MyApp:other?secret=SECRET&issuer=MyApp');
  });

  test('fetchMFAPreference uses the session token and maps settings', async () => {
    const store = signedInStore();
    const accessToken = (await store.getItem('accessToken'))!;
    const fetchMock = mockFetch({
      GetUser: () => ({ PreferredMfaSetting: 'SOFTWARE_TOKEN_MFA', UserMFASettingList: ['SOFTWARE_TOKEN_MFA'] }),
    });
    const auth = new CognitoAuth(CONFIG, store);

    const pref = await auth.fetchMFAPreference();

    expect(JSON.parse((fetchMock.mock.calls[0][1] as RequestInit).body as string).AccessToken).toBe(accessToken);
    expect(pref.preferred).toBe('TOTP');
    expect(pref.enabled).toEqual(['TOTP']);
  });

  test('setUpTOTP returns the secret via the session', async () => {
    const store = signedInStore();
    mockFetch({ AssociateSoftwareToken: () => ({ SecretCode: 'SECRET1' }) });
    const auth = new CognitoAuth(CONFIG, store);

    const details = await auth.setUpTOTP();

    expect(details.sharedSecret).toBe('SECRET1');
  });

  test('updateMFAPreference sends SetUserMFAPreference', async () => {
    const store = signedInStore();
    const fetchMock = mockFetch({ SetUserMFAPreference: () => ({}) });
    const auth = new CognitoAuth(CONFIG, store);

    await auth.updateMFAPreference({ totp: 'PREFERRED' });

    const init = fetchMock.mock.calls[0][1] as RequestInit;
    expect((init.headers as Record<string, string>)['X-Amz-Target']).toBe('AWSCognitoIdentityProviderService.SetUserMFAPreference');
  });

  test('throws UserUnAuthenticatedException when not signed in', async () => {
    const auth = new CognitoAuth(CONFIG, memStore());
    await expect(auth.fetchMFAPreference()).rejects.toBeInstanceOf(UserUnAuthenticatedException);
  });
});

describe('CognitoAuth webauthn', () => {
  afterEach(() => { jest.restoreAllMocks(); });

  test('listWebAuthnCredentials uses the session token and maps credentials', async () => {
    const store = signedInStore();
    const accessToken = (await store.getItem('accessToken'))!;
    const fetchMock = mockFetch({
      ListWebAuthnCredentials: () => ({ Credentials: [{ CredentialId: 'c1', FriendlyCredentialName: 'Pixel' }] }),
    });
    const auth = new CognitoAuth(CONFIG, store);

    const { credentials } = await auth.listWebAuthnCredentials();

    expect(JSON.parse((fetchMock.mock.calls[0][1] as RequestInit).body as string).AccessToken).toBe(accessToken);
    expect(credentials).toHaveLength(1);
    expect(credentials[0].credentialId).toBe('c1');
    expect(credentials[0].friendlyCredentialName).toBe('Pixel');
  });

  test('deleteWebAuthnCredential sends CredentialId via the session', async () => {
    const store = signedInStore();
    const fetchMock = mockFetch({ DeleteWebAuthnCredential: () => ({}) });
    const auth = new CognitoAuth(CONFIG, store);

    await auth.deleteWebAuthnCredential({ credentialId: 'c1' });

    const init = fetchMock.mock.calls[0][1] as RequestInit;
    expect((init.headers as Record<string, string>)['X-Amz-Target']).toBe('AWSCognitoIdentityProviderService.DeleteWebAuthnCredential');
    expect(JSON.parse(init.body as string).CredentialId).toBe('c1');
  });

  test('throws UserUnAuthenticatedException when not signed in', async () => {
    const auth = new CognitoAuth(CONFIG, memStore());
    await expect(auth.listWebAuthnCredentials()).rejects.toBeInstanceOf(UserUnAuthenticatedException);
  });
});

// Sign In flow
function tokenResult() {
  const now = Math.floor(Date.now() / 1000);
  return {
    IdToken: makeJwt({ sub: 'user-sub-1', 'cognito:username': 'bob', iat: now, exp: now + 3600 }),
    AccessToken: makeJwt({ sub: 'user-sub-1', username: 'bob', exp: now + 3600, iat: now }),
    RefreshToken: 'refresh-token-1',
  };
}

describe('CognitoAuth sign-up', () => {
  afterEach(() => { jest.restoreAllMocks(); });

  test('signUp sends options.validationData as ValidationData', async () => {
    const fetchMock = mockFetch({ SignUp: () => ({ UserConfirmed: false, UserSub: 's' }) });
    await new CognitoAuth(CONFIG, keyedStore(), false).signUp({ username: 'bob', password: 'p', options: { validationData: { invite: 'abc' } } });
    expect(sentBodies(fetchMock)[0].body.ValidationData).toEqual([{ Name: 'invite', Value: 'abc' }]);
  });

  test('signUp returns CONFIRM_SIGN_UP with delivery details', async () => {
    mockFetch({ SignUp: () => ({ UserConfirmed: false, UserSub: 'sub-1', CodeDeliveryDetails: { Destination: 'b***@x.com', DeliveryMedium: 'EMAIL', AttributeName: 'email' } }) });
    const auth = new CognitoAuth(CONFIG, memStore());
    const out = await auth.signUp({ username: 'bob', password: 'p', options: { userAttributes: { email: 'b@x.com' } } });
    expect(out.isSignUpComplete).toBe(false);
    expect(out.userId).toBe('sub-1');
    expect(out.nextStep.signUpStep).toBe('CONFIRM_SIGN_UP');
  });

  test('confirmSignUp completes', async () => {
    mockFetch({ ConfirmSignUp: () => ({}) });
    const auth = new CognitoAuth(CONFIG, memStore());
    const out = await auth.confirmSignUp({ username: 'bob', confirmationCode: '123456' });
    expect(out.isSignUpComplete).toBe(true);
    expect(out.nextStep.signUpStep).toBe('DONE');
  });

  test('resendSignUpCode sends ResendConfirmationCode and returns parsed delivery details', async () => {
    const fetchMock = mockFetch({
      ResendConfirmationCode: () => ({ CodeDeliveryDetails: { Destination: 'b***@x.com', DeliveryMedium: 'EMAIL', AttributeName: 'email' } }),
    });
    const auth = new CognitoAuth(CONFIG, memStore());
    const out = await auth.resendSignUpCode({ username: 'bob' });

    expect(out).toEqual({ destination: 'b***@x.com', deliveryMedium: 'EMAIL', attributeName: 'email' });
    const init = fetchMock.mock.calls[0][1] as RequestInit;
    expect((init.headers as Record<string, string>)['X-Amz-Target']).toBe('AWSCognitoIdentityProviderService.ResendConfirmationCode');
    const req = JSON.parse(init.body as string);
    expect(req.ClientId).toBe('client1');
    expect(req.Username).toBe('bob');
  });

  test('signUp with autoSignIn returns COMPLETE_AUTO_SIGN_IN when the user is already confirmed', async () => {
    mockFetch({ SignUp: () => ({ UserConfirmed: true, UserSub: 'sub-1' }) });
    const auth = new CognitoAuth(CONFIG, memStore());
    const out = await auth.signUp({ username: 'bob', password: 'p', options: { autoSignIn: true } });
    expect(out.isSignUpComplete).toBe(true);
    expect(out.nextStep.signUpStep).toBe('COMPLETE_AUTO_SIGN_IN');
  });

  test('autoSignIn completes the sign-in after confirmSignUp', async () => {
    mockFetch({
      SignUp: () => ({ UserConfirmed: false, UserSub: 'sub-1', CodeDeliveryDetails: { Destination: 'b***@x.com', DeliveryMedium: 'EMAIL', AttributeName: 'email' } }),
      ConfirmSignUp: () => ({}),
      InitiateAuth: () => ({ ChallengeName: 'PASSWORD_VERIFIER', ChallengeParameters: { USERNAME: 'bob', SRP_B: 'abc123def456', SALT: 'deadbeef', SECRET_BLOCK: 'c2VjcmV0' } }),
      RespondToAuthChallenge: () => ({ AuthenticationResult: tokenResult() }),
    });
    const auth = new CognitoAuth(CONFIG, memStore());

    const signUp = await auth.signUp({ username: 'bob', password: 'myPassword', options: { autoSignIn: true, userAttributes: { email: 'b@x.com' } } });
    expect(signUp.nextStep.signUpStep).toBe('CONFIRM_SIGN_UP');

    const confirm = await auth.confirmSignUp({ username: 'bob', confirmationCode: '123456' });
    expect(confirm.nextStep.signUpStep).toBe('COMPLETE_AUTO_SIGN_IN');

    const signedIn = await auth.autoSignIn();
    expect(signedIn.isSignedIn).toBe(true);
    expect(signedIn.nextStep.signInStep).toBe('DONE');
  });

  test('autoSignIn throws when no flow has started', async () => {
    const auth = new CognitoAuth(CONFIG, memStore());
    await expect(auth.autoSignIn()).rejects.toThrow('autoSignIn flow has not started');
  });

  test('confirmSignUp for a different user returns DONE and drops the pending auto sign-in', async () => {
    mockFetch({
      SignUp: () => ({ UserConfirmed: false, UserSub: 'sub-a', CodeDeliveryDetails: { Destination: 'a***@x.com', DeliveryMedium: 'EMAIL', AttributeName: 'email' } }),
      ConfirmSignUp: () => ({}),
    });
    const auth = new CognitoAuth(CONFIG, memStore());
    await auth.signUp({ username: 'alice', password: 'pa', options: { autoSignIn: true } });

    const out = await auth.confirmSignUp({ username: 'bob', confirmationCode: '123456' });
    expect(out.nextStep.signUpStep).toBe('DONE');
    await expect(auth.autoSignIn()).rejects.toThrow('autoSignIn flow has not started');
  });

  test('signUp without autoSignIn clears a pending auto sign-in from an earlier signUp', async () => {
    mockFetch({
      SignUp: () => ({ UserConfirmed: false, UserSub: 'sub-1', CodeDeliveryDetails: { Destination: 'b***@x.com', DeliveryMedium: 'EMAIL', AttributeName: 'email' } }),
      ConfirmSignUp: () => ({}),
    });
    const auth = new CognitoAuth(CONFIG, memStore());
    await auth.signUp({ username: 'alice', password: 'pa', options: { autoSignIn: true } });
    await auth.signUp({ username: 'bob', password: 'pb' });

    const out = await auth.confirmSignUp({ username: 'bob', confirmationCode: '123456' });
    expect(out.nextStep.signUpStep).toBe('DONE');
    await expect(auth.autoSignIn()).rejects.toThrow('autoSignIn flow has not started');
  });

  test('autoSignIn options are passed through to the sign-in', async () => {
    const fetchMock = mockFetch({
      SignUp: () => ({ UserConfirmed: false, UserSub: 'sub-1', CodeDeliveryDetails: { Destination: 'b***@x.com', DeliveryMedium: 'EMAIL', AttributeName: 'email' } }),
      ConfirmSignUp: () => ({}),
      InitiateAuth: () => ({ AuthenticationResult: tokenResult() }),
    });
    const auth = new CognitoAuth(CONFIG, memStore());
    await auth.signUp({ username: 'bob', password: 'pw', options: { autoSignIn: { authFlowType: 'USER_PASSWORD_AUTH' } } });
    await auth.confirmSignUp({ username: 'bob', confirmationCode: '123456' });

    const out = await auth.autoSignIn();
    expect(out.isSignedIn).toBe(true);
    const init = JSON.parse((fetchMock.mock.calls[2][1] as RequestInit).body as string);
    expect(init.AuthFlow).toBe('USER_PASSWORD_AUTH');
    expect(init.AuthParameters.PASSWORD).toBe('pw');
  });

  test('autoSignIn with CUSTOM_WITHOUT_SRP does not send the password', async () => {
    const fetchMock = mockFetch({
      SignUp: () => ({ UserConfirmed: false, UserSub: 'sub-1', CodeDeliveryDetails: { Destination: 'b***@x.com', DeliveryMedium: 'EMAIL', AttributeName: 'email' } }),
      ConfirmSignUp: () => ({}),
      InitiateAuth: () => ({ AuthenticationResult: tokenResult() }),
    });
    const auth = new CognitoAuth(CONFIG, memStore());
    await auth.signUp({ username: 'bob', password: 'pw', options: { autoSignIn: { authFlowType: 'CUSTOM_WITHOUT_SRP' } } });
    await auth.confirmSignUp({ username: 'bob', confirmationCode: '123456' });

    await auth.autoSignIn();
    const init = JSON.parse((fetchMock.mock.calls[2][1] as RequestInit).body as string);
    expect(init.AuthFlow).toBe('CUSTOM_AUTH');
    expect(init.AuthParameters.PASSWORD).toBeUndefined();
  });

  test('autoSignIn before confirmSignUp throws AutoSignInException and keeps the pending flow', async () => {
    mockFetch({
      SignUp: () => ({ UserConfirmed: false, UserSub: 'sub-1', CodeDeliveryDetails: { Destination: 'b***@x.com', DeliveryMedium: 'EMAIL', AttributeName: 'email' } }),
      ConfirmSignUp: () => ({}),
    });
    const auth = new CognitoAuth(CONFIG, memStore());
    await auth.signUp({ username: 'bob', password: 'pw', options: { autoSignIn: true } });

    await expect(auth.autoSignIn()).rejects.toBeInstanceOf(AutoSignInException);
    const out = await auth.confirmSignUp({ username: 'bob', confirmationCode: '123456' });
    expect(out.nextStep.signUpStep).toBe('COMPLETE_AUTO_SIGN_IN');
  });

  test('passwordless USER_AUTH auto sign-in sends the ConfirmSignUp session', async () => {
    const fetchMock = mockFetch({
      SignUp: () => ({ UserConfirmed: false, UserSub: 'sub-1', Session: 'signup-sess', CodeDeliveryDetails: { Destination: 'b***@x.com', DeliveryMedium: 'EMAIL', AttributeName: 'email' } }),
      ConfirmSignUp: () => ({ Session: 'confirm-sess' }),
      InitiateAuth: () => ({ AuthenticationResult: tokenResult() }),
    });
    const auth = new CognitoAuth(CONFIG, memStore());
    await auth.signUp({ username: 'bob', options: { autoSignIn: { authFlowType: 'USER_AUTH' } } });
    await auth.confirmSignUp({ username: 'bob', confirmationCode: '123456' });

    const out = await auth.autoSignIn();
    expect(out.isSignedIn).toBe(true);
    const signUpReq = JSON.parse((fetchMock.mock.calls[0][1] as RequestInit).body as string);
    expect(signUpReq.Password).toBeUndefined();
    const init = JSON.parse((fetchMock.mock.calls[2][1] as RequestInit).body as string);
    expect(init.AuthFlow).toBe('USER_AUTH');
    expect(init.Session).toBe('confirm-sess');
  });

  test('concurrent autoSignIn calls share one sign-in', async () => {
    const fetchMock = mockFetch({
      SignUp: () => ({ UserConfirmed: true, UserSub: 'sub-1' }),
      InitiateAuth: () => ({ AuthenticationResult: tokenResult() }),
    });
    const auth = new CognitoAuth(CONFIG, memStore());
    await auth.signUp({ username: 'bob', password: 'pw', options: { autoSignIn: { authFlowType: 'USER_PASSWORD_AUTH' } } });

    const [a, b] = await Promise.all([auth.autoSignIn(), auth.autoSignIn()]);
    expect(a).toEqual(b);
    expect(a.isSignedIn).toBe(true);
    const initCalls = fetchMock.mock.calls.filter(([, init]) => ((init as RequestInit).headers as Record<string, string>)['X-Amz-Target'].endsWith('.InitiateAuth'));
    expect(initCalls).toHaveLength(1);
  });

  test('an already-confirmed auto sign-up expires its pending flow after 3 minutes', async () => {
    jest.useFakeTimers();
    try {
      mockFetch({ SignUp: () => ({ UserConfirmed: true, UserSub: 'sub-1' }) });
      const auth = new CognitoAuth(CONFIG, memStore());
      const out = await auth.signUp({ username: 'bob', password: 'pw', options: { autoSignIn: true } });
      expect(out.nextStep.signUpStep).toBe('COMPLETE_AUTO_SIGN_IN');

      jest.advanceTimersByTime(3 * 60 * 1000);

      await expect(auth.autoSignIn()).rejects.toBeInstanceOf(AutoSignInException);
    } finally {
      jest.useRealTimers();
    }
  });

  test('a pending auto sign-in expires 3 minutes after signUp', async () => {
    jest.useFakeTimers();
    try {
      mockFetch({
        SignUp: () => ({ UserConfirmed: false, UserSub: 'sub-1', CodeDeliveryDetails: { Destination: 'b***@x.com', DeliveryMedium: 'EMAIL', AttributeName: 'email' } }),
        ConfirmSignUp: () => ({}),
      });
      const auth = new CognitoAuth(CONFIG, memStore());
      await auth.signUp({ username: 'bob', password: 'pw', options: { autoSignIn: true } });

      jest.advanceTimersByTime(3 * 60 * 1000);

      const out = await auth.confirmSignUp({ username: 'bob', confirmationCode: '123456' });
      expect(out.nextStep.signUpStep).toBe('DONE');
      await expect(auth.autoSignIn()).rejects.toThrow('autoSignIn flow has not started');
    } finally {
      jest.useRealTimers();
    }
  });
  test('confirmSignUp sends the Session from signUp, also from a new instance, and only once', async () => {
    const fetchMock = mockFetch({
      SignUp: () => ({ UserConfirmed: false, UserSub: 'sub-1', Session: 'signup-session' }),
      ConfirmSignUp: () => ({}),
    });
    const storage = memStore();
    await new CognitoAuth(CONFIG, storage).signUp({ username: 'bob', password: 'pw' });

    const auth = new CognitoAuth(CONFIG, storage);
    await auth.confirmSignUp({ username: 'bob', confirmationCode: '123456' });
    await auth.confirmSignUp({ username: 'bob', confirmationCode: '123456' });

    expect(sentBodies(fetchMock).map((call) => call.body.Session)).toEqual([undefined, 'signup-session', undefined]);
  });

  test('confirmSignUp keeps the Session after a wrong code, so the next attempt still sends it', async () => {
    let attempts = 0;
    const fetchMock = jest.fn(async (_url: string, init: RequestInit) => {
      const target = (init.headers as Record<string, string>)['X-Amz-Target'].split('.')[1];
      if (target === 'SignUp') return fakeResponse(200, { UserConfirmed: false, UserSub: 'sub-1', Session: 'signup-session' });
      attempts += 1;
      return attempts === 1
        ? fakeResponse(400, { __type: 'CodeMismatchException', message: 'Invalid verification code provided, please try again.' })
        : fakeResponse(200, {});
    });
    (global as unknown as { fetch: unknown }).fetch = fetchMock;
    const auth = new CognitoAuth(CONFIG, memStore());
    await auth.signUp({ username: 'bob', password: 'pw' });

    await expect(auth.confirmSignUp({ username: 'bob', confirmationCode: '000000' })).rejects.toThrow('Invalid verification code');
    await auth.confirmSignUp({ username: 'bob', confirmationCode: '123456' });

    expect(sentBodies(fetchMock).slice(1).map((call) => call.body.Session)).toEqual(['signup-session', 'signup-session']);
  });

  test.each<[string, Record<string, unknown>, string, number]>([
    ['signUp returned no Session', { UserConfirmed: false, UserSub: 'sub-1' }, 'bob', 0],
    ['the code is for a different user', { UserConfirmed: false, UserSub: 'sub-1', Session: 'signup-session' }, 'alice', 0],
    ['the Session is older than 15 minutes', { UserConfirmed: false, UserSub: 'sub-1', Session: 'signup-session' }, 'bob', 15 * 60 * 1000],
  ])('confirmSignUp sends no Session when %s', async (_name, signUpResponse, confirmUsername, elapsedMs) => {
    jest.useFakeTimers();
    try {
      const fetchMock = mockFetch({ SignUp: () => signUpResponse, ConfirmSignUp: () => ({}) });
      const auth = new CognitoAuth(CONFIG, memStore());
      await auth.signUp({ username: 'bob', password: 'pw' });
      jest.advanceTimersByTime(elapsedMs);

      await auth.confirmSignUp({ username: confirmUsername, confirmationCode: '123456' });

      expect(sentBodies(fetchMock)[1]).toMatchObject({ target: 'ConfirmSignUp', body: { Username: confirmUsername } });
      expect(sentBodies(fetchMock)[1].body).not.toHaveProperty('Session');
    } finally {
      jest.useRealTimers();
    }
  });
});

describe('signIn', () => {
  test('a pending sign-in step stays with the storage that started it', async () => {
    const fetchMock = mockFetch({
      InitiateAuth: () => ({ ChallengeName: 'NEW_PASSWORD_REQUIRED', Session: 'alice-session', ChallengeParameters: { USER_ID_FOR_SRP: 'alice', userAttributes: '{}', requiredAttributes: '[]' } }),
      RespondToAuthChallenge: () => ({ AuthenticationResult: tokenResult() }),
    });
    const aliceStorage = memStore();
    await new CognitoAuth(CONFIG, aliceStorage).signIn({ username: 'alice', password: 'temp', options: { authFlowType: 'USER_PASSWORD_AUTH' } });

    await expect(new CognitoAuth(CONFIG, memStore()).confirmSignIn({ challengeResponse: 'New-Passw0rd!' })).rejects.toThrow('No pending sign-in challenge');
    const out = await new CognitoAuth(CONFIG, aliceStorage).confirmSignIn({ challengeResponse: 'New-Passw0rd!' });

    expect(out.isSignedIn).toBe(true);
    expect(sentBodies(fetchMock).map((call) => call.target)).toEqual(['InitiateAuth', 'RespondToAuthChallenge']);
    expect(sentBodies(fetchMock)[1].body).toMatchObject({ Session: 'alice-session', ChallengeResponses: { USERNAME: 'alice' } });
  });

  afterEach(() => { jest.restoreAllMocks(); });

  test('signIn while a user is signed in throws UserAlreadyAuthenticatedException and calls nothing', async () => {
    const fetchMock = mockFetch({ InitiateAuth: () => ({ AuthenticationResult: sessionTokens() }) });
    const auth = new CognitoAuth(CONFIG, keyedStore(), false);
    await auth.signIn({ username: 'bob', password: 'p', options: { authFlowType: 'USER_PASSWORD_AUTH' } });

    await expect(auth.signIn({ username: 'bob', password: 'p', options: { authFlowType: 'USER_PASSWORD_AUTH' } }))
      .rejects.toBeInstanceOf(UserAlreadyAuthenticatedException);
    expect(fetchMock).toHaveBeenCalledTimes(1);
  });

  test('signedIn carries the user, matching Amplify\'s Hub payload', async () => {
    mockFetch({ InitiateAuth: () => ({ AuthenticationResult: sessionTokens('bob', 'sub-1') }) });
    const auth = new CognitoAuth(CONFIG, keyedStore(), false);
    const events: AuthEvent[] = [];
    auth.listen((e) => events.push(e));

    await auth.signIn({ username: 'bob', password: 'p', options: { authFlowType: 'USER_PASSWORD_AUTH' } });

    expect(events).toEqual([{ event: 'signedIn', data: { username: 'bob', userId: 'sub-1', signInDetails: { loginId: 'bob', authFlowType: 'USER_PASSWORD_AUTH' } } }]);
  });

  test('USER_PASSWORD_AUTH success stores tokens and returns DONE', async () => {
    mockFetch({ InitiateAuth: () => ({ AuthenticationResult: tokenResult() }) });
    const auth = new CognitoAuth(CONFIG, memStore());

    const out = await auth.signIn({ username: 'bob', password: 'p', options: { authFlowType: 'USER_PASSWORD_AUTH' } });
    expect(out.isSignedIn).toBe(true);
    expect(out.nextStep.signInStep).toBe('DONE');

    const session = await auth.fetchAuthSession();
    expect(session.tokens).toBeDefined();
    const user = await auth.getCurrentUser();
    expect(user.username).toBe('bob');
    expect(user.userId).toBe('user-sub-1');
  });

  test('maps an SMS_MFA challenge to CONFIRM_SIGN_IN_WITH_SMS_CODE', async () => {
    mockFetch({
      InitiateAuth: () => ({
        ChallengeName: 'SMS_MFA',
        Session: 'sess-1',
        ChallengeParameters: { USERNAME: 'bob', CODE_DELIVERY_DELIVERY_MEDIUM: 'SMS', CODE_DELIVERY_DESTINATION: '+1***1234' },
      }),
    });
    const auth = new CognitoAuth(CONFIG, memStore());
    const out = await auth.signIn({ username: 'bob', password: 'p', options: { authFlowType: 'USER_PASSWORD_AUTH' } });
    expect(out.isSignedIn).toBe(false);
    expect(out.nextStep.signInStep).toBe('CONFIRM_SIGN_IN_WITH_SMS_CODE');
  });

  test('USER_AUTH with no preference returns first-factor selection', async () => {
    mockFetch({
      InitiateAuth: () => ({ ChallengeName: 'SELECT_CHALLENGE', Session: 'sess-1', ChallengeParameters: { USERNAME: 'bob' }, AvailableChallenges: ['PASSWORD', 'EMAIL_OTP'] }),
    });
    const auth = new CognitoAuth(CONFIG, memStore());
    const out = await auth.signIn({ username: 'bob', options: { authFlowType: 'USER_AUTH' } });
    expect(out.nextStep.signInStep).toBe('CONTINUE_SIGN_IN_WITH_FIRST_FACTOR_SELECTION');
    expect((out.nextStep as { availableFactors: string[] }).availableFactors).toEqual(['PASSWORD', 'EMAIL_OTP']);
  });

  test('throws on an unknown challenge', async () => {
    mockFetch({ InitiateAuth: () => ({ ChallengeName: 'MADE_UP_CHALLENGE', Session: 's', ChallengeParameters: {} }) });
    const auth = new CognitoAuth(CONFIG, memStore());
    await expect(auth.signIn({ username: 'bob', password: 'p', options: { authFlowType: 'USER_PASSWORD_AUTH' } }))
      .rejects.toThrow('Unsupported challenge: MADE_UP_CHALLENGE');
  });
});

describe('confirmSignIn', () => {
  afterEach(() => { jest.restoreAllMocks(); delete (global as any).window; delete (global as any).navigator; });

  test('SMS_MFA code is sent as SMS_MFA_CODE and completes to DONE', async () => {
    const fetchMock = mockFetch({
      InitiateAuth: () => ({ ChallengeName: 'SMS_MFA', Session: 'sess-1', ChallengeParameters: { USERNAME: 'bob' } }),
      RespondToAuthChallenge: () => ({ AuthenticationResult: tokenResult() }),
    });
    const auth = new CognitoAuth(CONFIG, memStore());
    await auth.signIn({ username: 'bob', password: 'p', options: { authFlowType: 'USER_PASSWORD_AUTH' } });

    const out = await auth.confirmSignIn({ challengeResponse: '123456' });
    expect(out.isSignedIn).toBe(true);
    expect(out.nextStep.signInStep).toBe('DONE');

    const rtac = fetchMock.mock.calls.find(c => JSON.parse((c[1] as RequestInit).body as string).ChallengeName === 'SMS_MFA');
    const body = JSON.parse((rtac![1] as RequestInit).body as string);
    expect(body.ChallengeResponses.SMS_MFA_CODE).toBe('123456');
  });

  test('first-factor EMAIL_OTP selection returns the email code step', async () => {
    mockFetch({
      InitiateAuth: () => ({ ChallengeName: 'SELECT_CHALLENGE', Session: 'sess-1', ChallengeParameters: { USERNAME: 'bob' }, AvailableChallenges: ['EMAIL_OTP'] }),
      RespondToAuthChallenge: () => ({ ChallengeName: 'EMAIL_OTP', Session: 'sess-2', ChallengeParameters: { USERNAME: 'bob', CODE_DELIVERY_DELIVERY_MEDIUM: 'EMAIL', CODE_DELIVERY_DESTINATION: 'b***@x.com' } }),
    });
    const auth = new CognitoAuth(CONFIG, memStore());
    await auth.signIn({ username: 'bob', options: { authFlowType: 'USER_AUTH' } });

    const out = await auth.confirmSignIn({ challengeResponse: 'EMAIL_OTP' });
    expect(out.nextStep.signInStep).toBe('CONFIRM_SIGN_IN_WITH_EMAIL_CODE');
  });

  test('first-factor PASSWORD is a two-step: select then provide the password', async () => {
    const fetchMock = mockFetch({
      InitiateAuth: () => ({ ChallengeName: 'SELECT_CHALLENGE', Session: 'sess-1', ChallengeParameters: { USERNAME: 'bob' }, AvailableChallenges: ['PASSWORD'] }),
      RespondToAuthChallenge: () => ({ AuthenticationResult: tokenResult() }),
    });
    const auth = new CognitoAuth(CONFIG, memStore());
    await auth.signIn({ username: 'bob', options: { authFlowType: 'USER_AUTH' } });

    const step1 = await auth.confirmSignIn({ challengeResponse: 'PASSWORD' });
    expect(step1.nextStep.signInStep).toBe('CONFIRM_SIGN_IN_WITH_PASSWORD');
    // no API call happened for the selection
    expect(fetchMock.mock.calls).toHaveLength(1);

    const step2 = await auth.confirmSignIn({ challengeResponse: 'myPassword' });
    expect(step2.isSignedIn).toBe(true);
    const rtac = JSON.parse((fetchMock.mock.calls[1][1] as RequestInit).body as string);
    expect(rtac.ChallengeName).toBe('SELECT_CHALLENGE');
    expect(rtac.ChallengeResponses.ANSWER).toBe('PASSWORD');
    expect(rtac.ChallengeResponses.PASSWORD).toBe('myPassword');
  });

  test('first-factor PASSWORD_SRP is a two-step: select then run the SRP verifier', async () => {
    const fetchMock = mockFetch({
      InitiateAuth: () => ({ ChallengeName: 'SELECT_CHALLENGE', Session: 'sess-1', ChallengeParameters: { USERNAME: 'bob' }, AvailableChallenges: ['PASSWORD_SRP'] }),
      RespondToAuthChallenge: (body) => {
        if (body.ChallengeName === 'PASSWORD_VERIFIER') {
          return { AuthenticationResult: tokenResult() };
        }
        return {
          ChallengeName: 'PASSWORD_VERIFIER',
          Session: 'sess-2',
          ChallengeParameters: { USERNAME: 'bob', SRP_B: 'abc123def456', SALT: 'deadbeef', SECRET_BLOCK: 'c2VjcmV0' },
        };
      },
    });
    const auth = new CognitoAuth(CONFIG, memStore());
    await auth.signIn({ username: 'bob', options: { authFlowType: 'USER_AUTH' } });

    const step1 = await auth.confirmSignIn({ challengeResponse: 'PASSWORD_SRP' });
    expect(step1.nextStep.signInStep).toBe('CONFIRM_SIGN_IN_WITH_PASSWORD');
    // selecting the factor makes no API call
    expect(fetchMock.mock.calls).toHaveLength(1);

    const step2 = await auth.confirmSignIn({ challengeResponse: 'myPassword' });
    expect(step2.isSignedIn).toBe(true);
    expect(step2.nextStep.signInStep).toBe('DONE');

    // step 2 first answers SELECT_CHALLENGE with ANSWER=PASSWORD_SRP + SRP_A
    const selectReq = JSON.parse((fetchMock.mock.calls[1][1] as RequestInit).body as string);
    expect(selectReq.ChallengeName).toBe('SELECT_CHALLENGE');
    expect(selectReq.ChallengeResponses.ANSWER).toBe('PASSWORD_SRP');
    expect(typeof selectReq.ChallengeResponses.SRP_A).toBe('string');
    expect(selectReq.ChallengeResponses.SRP_A.length).toBeGreaterThan(0);

    // then it completes the PASSWORD_VERIFIER round with a claim signature
    const verifierReq = JSON.parse((fetchMock.mock.calls[2][1] as RequestInit).body as string);
    expect(verifierReq.ChallengeName).toBe('PASSWORD_VERIFIER');
    expect(verifierReq.ChallengeResponses.PASSWORD_CLAIM_SIGNATURE).toBeDefined();
    expect(verifierReq.ChallengeResponses.TIMESTAMP).toBeDefined();
  });

  test('first-factor WEB_AUTHN runs the passkey ceremony and completes to DONE', async () => {
    const ab = (bytes: number[]) => new Uint8Array(bytes).buffer;
    const getMock = jest.fn(async () => ({
      id: 'cred-id',
      type: 'public-key',
      rawId: ab([10, 11, 12]),
      authenticatorAttachment: 'platform',
      getClientExtensionResults: () => ({}),
      response: { clientDataJSON: ab([1, 2, 3]), authenticatorData: ab([4, 5, 6]), signature: ab([7, 8, 9]), userHandle: null },
    }));
    (global as any).window = { isSecureContext: true, PublicKeyCredential: function () {} };
    (global as any).navigator = { credentials: { get: getMock } };

    const credentialRequestOptions = JSON.stringify({ challenge: 'AQID', allowCredentials: [{ id: 'BAUG', type: 'public-key' }] });
    const fetchMock = mockFetch({
      InitiateAuth: () => ({ ChallengeName: 'SELECT_CHALLENGE', Session: 'sess-1', ChallengeParameters: { USERNAME: 'bob' }, AvailableChallenges: ['WEB_AUTHN'] }),
      RespondToAuthChallenge: (body) => {
        if (body.ChallengeName === 'WEB_AUTHN') {
          return { AuthenticationResult: tokenResult() };
        }
        // the SELECT_CHALLENGE answer returns the WEB_AUTHN challenge
        return { ChallengeName: 'WEB_AUTHN', Session: 'sess-2', ChallengeParameters: { USERNAME: 'bob', CREDENTIAL_REQUEST_OPTIONS: credentialRequestOptions } };
      },
    });

    const auth = new CognitoAuth(CONFIG, memStore(), false);
    await auth.signIn({ username: 'bob', options: { authFlowType: 'USER_AUTH' } });

    const out = await auth.confirmSignIn({ challengeResponse: 'WEB_AUTHN' });
    expect(out.isSignedIn).toBe(true);
    expect(out.nextStep.signInStep).toBe('DONE');

    // the browser ceremony ran with a deserialized challenge
    expect(getMock).toHaveBeenCalledTimes(1);

    // SELECT_CHALLENGE with ANSWER=WEB_AUTHN
    const selectReq = JSON.parse((fetchMock.mock.calls[1][1] as RequestInit).body as string);
    expect(selectReq.ChallengeName).toBe('SELECT_CHALLENGE');
    expect(selectReq.ChallengeResponses.ANSWER).toBe('WEB_AUTHN');

    // WEB_AUTHN response carries a serialized CREDENTIAL
    const credReq = JSON.parse((fetchMock.mock.calls[2][1] as RequestInit).body as string);
    expect(credReq.ChallengeName).toBe('WEB_AUTHN');
    const credential = JSON.parse(credReq.ChallengeResponses.CREDENTIAL);
    expect(credential.id).toBe('cred-id');
    expect(credential.response.signature).toBeDefined();
  });

  test('SELECT_MFA_TYPE maps the friendly TOTP choice to SOFTWARE_TOKEN_MFA', async () => {
    const fetchMock = mockFetch({
      InitiateAuth: () => ({ ChallengeName: 'SELECT_MFA_TYPE', Session: 'sess-1', ChallengeParameters: { USERNAME: 'bob', MFAS_CAN_CHOOSE: '["SMS_MFA","SOFTWARE_TOKEN_MFA"]' } }),
      RespondToAuthChallenge: () => ({ ChallengeName: 'SOFTWARE_TOKEN_MFA', Session: 'sess-2', ChallengeParameters: { USERNAME: 'bob' } }),
    });
    const auth = new CognitoAuth(CONFIG, memStore());
    await auth.signIn({ username: 'bob', password: 'p', options: { authFlowType: 'USER_PASSWORD_AUTH' } });

    const out = await auth.confirmSignIn({ challengeResponse: 'TOTP' });
    expect(out.nextStep.signInStep).toBe('CONFIRM_SIGN_IN_WITH_TOTP_CODE');
    const rtac = JSON.parse((fetchMock.mock.calls[1][1] as RequestInit).body as string);
    expect(rtac.ChallengeResponses.ANSWER).toBe('SOFTWARE_TOKEN_MFA');
  });
});

describe('CognitoAuth custom auth', () => {
  afterEach(() => { jest.restoreAllMocks(); });

  test('CUSTOM_WITH_SRP runs an SRP handshake under CUSTOM_AUTH then completes', async () => {
    const fetchMock = mockFetch({
      InitiateAuth: () => ({
        ChallengeName: 'PASSWORD_VERIFIER',
        Session: 'sess-1',
        ChallengeParameters: { USERNAME: 'bob', SRP_B: 'abc123def456', SALT: 'deadbeef', SECRET_BLOCK: 'c2VjcmV0' },
      }),
      RespondToAuthChallenge: () => ({ AuthenticationResult: tokenResult() }),
    });
    const auth = new CognitoAuth(CONFIG, memStore());

    const out = await auth.signIn({ username: 'bob', password: 'pw', options: { authFlowType: 'CUSTOM_WITH_SRP' } });

    expect(out.isSignedIn).toBe(true);
    const initReq = JSON.parse((fetchMock.mock.calls[0][1] as RequestInit).body as string);
    expect(initReq.AuthFlow).toBe('CUSTOM_AUTH');
    expect(initReq.AuthParameters.CHALLENGE_NAME).toBe('SRP_A');
    expect(typeof initReq.AuthParameters.SRP_A).toBe('string');
    expect(initReq.AuthParameters.SRP_A.length).toBeGreaterThan(0);

    const verifierReq = JSON.parse((fetchMock.mock.calls[1][1] as RequestInit).body as string);
    expect(verifierReq.ChallengeName).toBe('PASSWORD_VERIFIER');
    expect(verifierReq.ChallengeResponses.PASSWORD_CLAIM_SIGNATURE).toBeDefined();
  });

  test('CUSTOM_WITHOUT_SRP sends a plain CUSTOM_AUTH and surfaces the custom challenge', async () => {
    const fetchMock = mockFetch({
      InitiateAuth: () => ({ ChallengeName: 'CUSTOM_CHALLENGE', Session: 'sess-1', ChallengeParameters: { foo: 'bar' } }),
    });
    const auth = new CognitoAuth(CONFIG, memStore());

    const out = await auth.signIn({ username: 'bob', options: { authFlowType: 'CUSTOM_WITHOUT_SRP' } });

    const initReq = JSON.parse((fetchMock.mock.calls[0][1] as RequestInit).body as string);
    expect(initReq.AuthFlow).toBe('CUSTOM_AUTH');
    expect(initReq.AuthParameters.CHALLENGE_NAME).toBeUndefined();
    expect(initReq.AuthParameters.SRP_A).toBeUndefined();
    expect(out.nextStep.signInStep).toBe('CONFIRM_SIGN_IN_WITH_CUSTOM_CHALLENGE');
  });
});

describe('CognitoAuth email MFA setup', () => {
  afterEach(() => { jest.restoreAllMocks(); });

  test('select EMAIL (no call) then submit the address to finish setup', async () => {
    const fetchMock = mockFetch({
      InitiateAuth: () => ({
        ChallengeName: 'MFA_SETUP',
        Session: 'sess-1',
        ChallengeParameters: { USERNAME: 'bob', MFAS_CAN_SETUP: '["EMAIL_OTP","SOFTWARE_TOKEN_MFA"]' },
      }),
      RespondToAuthChallenge: () => ({ AuthenticationResult: tokenResult() }),
    });
    const auth = new CognitoAuth(CONFIG, memStore());

    const start = await auth.signIn({ username: 'bob', password: 'pw', options: { authFlowType: 'USER_PASSWORD_AUTH' } });
    expect(start.nextStep.signInStep).toBe('CONTINUE_SIGN_IN_WITH_MFA_SETUP_SELECTION');

    // selecting EMAIL transitions without any network call
    const selected = await auth.confirmSignIn({ challengeResponse: 'EMAIL' });
    expect(selected.nextStep.signInStep).toBe('CONTINUE_SIGN_IN_WITH_EMAIL_SETUP');
    expect(fetchMock.mock.calls).toHaveLength(1);

    // submitting the address sends MFA_SETUP with { USERNAME, EMAIL } and completes
    const done = await auth.confirmSignIn({ challengeResponse: 'bob@example.com' });
    expect(done.isSignedIn).toBe(true);
    expect(done.nextStep.signInStep).toBe('DONE');

    const req = JSON.parse((fetchMock.mock.calls[1][1] as RequestInit).body as string);
    expect(req.ChallengeName).toBe('MFA_SETUP');
    expect(req.ChallengeResponses.USERNAME).toBe('bob');
    expect(req.ChallengeResponses.EMAIL).toBe('bob@example.com');
  });
});

describe('CognitoAuth MFA setup at sign-in', () => {
  afterEach(() => { jest.restoreAllMocks(); });

  test('offers only TOTP and EMAIL, because SMS cannot be set up during sign-in', async () => {
    mockFetch({
      InitiateAuth: () => ({
        ChallengeName: 'MFA_SETUP',
        Session: 'sess-1',
        ChallengeParameters: { USERNAME: 'bob', MFAS_CAN_SETUP: '["SMS_MFA","SOFTWARE_TOKEN_MFA","EMAIL_OTP"]' },
      }),
    });
    const auth = new CognitoAuth(CONFIG, memStore());

    const out = await auth.signIn({ username: 'bob', password: 'pw', options: { authFlowType: 'USER_PASSWORD_AUTH' } });

    expect(out.nextStep).toEqual({ signInStep: 'CONTINUE_SIGN_IN_WITH_MFA_SETUP_SELECTION', allowedMFATypes: ['TOTP', 'EMAIL'] });
  });

  test('TOTP setup sends the device name to VerifySoftwareToken and client metadata to RespondToAuthChallenge', async () => {
    const fetchMock = mockFetch({
      InitiateAuth: () => ({
        ChallengeName: 'MFA_SETUP',
        Session: 'sess-1',
        ChallengeParameters: { USERNAME: 'bob', MFAS_CAN_SETUP: '["SOFTWARE_TOKEN_MFA"]' },
      }),
      AssociateSoftwareToken: () => ({ SecretCode: 'SECRET', Session: 'sess-2' }),
      VerifySoftwareToken: () => ({ Status: 'SUCCESS', Session: 'sess-3' }),
      RespondToAuthChallenge: () => ({ AuthenticationResult: tokenResult() }),
    });
    const auth = new CognitoAuth(CONFIG, memStore());

    const setup = await auth.signIn({ username: 'bob', password: 'pw', options: { authFlowType: 'USER_PASSWORD_AUTH' } });
    expect(setup.nextStep.signInStep).toBe('CONTINUE_SIGN_IN_WITH_TOTP_SETUP');
    const done = await auth.confirmSignIn({ challengeResponse: '123456', options: { friendlyDeviceName: 'phone', clientMetadata: { app: 'web' } } });

    expect(done).toEqual({ isSignedIn: true, nextStep: { signInStep: 'DONE' } });
    const bodies = sentBodies(fetchMock);
    expect(bodies.find((b) => b.target === 'VerifySoftwareToken')?.body).toEqual({ Session: 'sess-2', UserCode: '123456', FriendlyDeviceName: 'phone' });
    const respond = bodies.find((b) => b.target === 'RespondToAuthChallenge')?.body;
    expect(respond?.ChallengeName).toBe('MFA_SETUP');
    expect(respond?.ClientMetadata).toEqual({ app: 'web' });
  });
});

describe('CognitoAuth MFA setup with one method', () => {
  afterEach(() => { jest.restoreAllMocks(); });

  const setupChallenge = (canSetup: string) => ({
    ChallengeName: 'MFA_SETUP',
    Session: 'sess-1',
    ChallengeParameters: { USERNAME: 'bob', MFAS_CAN_SETUP: canSetup },
  });

  test.each([
    ['TOTP only', '["SOFTWARE_TOKEN_MFA"]'],
    ['SMS and TOTP', '["SMS_MFA","SOFTWARE_TOKEN_MFA"]'],
  ])('%s starts TOTP setup without a picker', async (_label, canSetup) => {
    const fetchMock = mockFetch({
      InitiateAuth: () => setupChallenge(canSetup),
      AssociateSoftwareToken: () => ({ SecretCode: 'SECRET', Session: 'sess-2' }),
    });
    const auth = new CognitoAuth(CONFIG, memStore());

    const out = await auth.signIn({ username: 'bob', password: 'pw', options: { authFlowType: 'USER_PASSWORD_AUTH' } });

    if (out.nextStep.signInStep !== 'CONTINUE_SIGN_IN_WITH_TOTP_SETUP') throw new Error(`unexpected step ${out.nextStep.signInStep}`);
    expect(out.nextStep.totpSetupDetails.sharedSecret).toBe('SECRET');
    expect(sentBodies(fetchMock).find((b) => b.target === 'AssociateSoftwareToken')?.body).toEqual({ Session: 'sess-1' });
  });

  test('email only starts email setup without a picker or a network call', async () => {
    const fetchMock = mockFetch({
      InitiateAuth: () => setupChallenge('["EMAIL_OTP"]'),
      RespondToAuthChallenge: () => ({ AuthenticationResult: tokenResult() }),
    });
    const auth = new CognitoAuth(CONFIG, memStore());

    const out = await auth.signIn({ username: 'bob', password: 'pw', options: { authFlowType: 'USER_PASSWORD_AUTH' } });
    expect(out).toEqual({ isSignedIn: false, nextStep: { signInStep: 'CONTINUE_SIGN_IN_WITH_EMAIL_SETUP' } });
    expect(fetchMock.mock.calls).toHaveLength(1);

    const done = await auth.confirmSignIn({ challengeResponse: 'bob@example.com' });
    expect(done).toEqual({ isSignedIn: true, nextStep: { signInStep: 'DONE' } });
    expect(sentBodies(fetchMock).find((b) => b.target === 'RespondToAuthChallenge')?.body.ChallengeResponses).toEqual({ USERNAME: 'bob', EMAIL: 'bob@example.com' });
  });

  test('no method that can be set up during sign-in throws and leaves no sign-in pending', async () => {
    mockFetch({ InitiateAuth: () => setupChallenge('["SMS_MFA"]') });
    const auth = new CognitoAuth(CONFIG, memStore());

    await expect(auth.signIn({ username: 'bob', password: 'pw', options: { authFlowType: 'USER_PASSWORD_AUTH' } }))
      .rejects.toMatchObject({ name: 'SignInException', message: 'Cannot initiate MFA setup from available types: SMS' });
    await expect(auth.confirmSignIn({ challengeResponse: 'TOTP' })).rejects.toMatchObject({ name: 'SignInException', recoverySuggestion: expect.stringContaining('Call signIn first') });
  });
});

describe('CognitoAuth device tracking', () => {
  afterEach(() => { jest.restoreAllMocks(); });

  const modPow = (base: bigint, exponent: bigint, modulus: bigint): bigint => {
    let result = BigInt(1);
    let b = base % modulus;
    let e = exponent;
    while (e > BigInt(0)) {
      if (e & BigInt(1)) result = (result * b) % modulus;
      b = (b * b) % modulus;
      e >>= BigInt(1);
    }
    return result;
  };
  const padHex = (n: bigint): string => {
    let hex = n.toString(16);
    if (hex.length % 2) hex = `0${hex}`;
    return /^[89a-f]/i.test(hex) ? `00${hex}` : hex;
  };
  const hexHash = (hex: string): string => createHash('sha256').update(Buffer.from(hex, 'hex')).digest('hex');
  const toBig = (hex: string): bigint => BigInt(`0x${hex}`);

  // Plays Cognito's side of device SRP: keeps the verifier from ConfirmDevice and checks the device's signature.
  function fakeDeviceCognito(options: { confirmDeviceFails?: boolean; mfaOnNewDevice?: boolean } = {}) {
    const N = toBig((new AuthenticationHelper('pool') as unknown as { N: { toString(radix: number): string } }).N.toString(16));
    const g = BigInt(2);
    const k = toBig(hexHash(padHex(N) + padHex(g)));
    const devices = new Map<string, { salt: string; verifier: bigint }>();
    let handshake: { A: bigint; b: bigint; B: bigint; secretBlock: string } | null = null;
    const fetchMock = jest.fn(async (_url: string, init: RequestInit) => {
      const target = (init.headers as Record<string, string>)['X-Amz-Target'].split('.')[1];
      const body = JSON.parse(init.body as string) as Record<string, unknown>;
      if (target === 'InitiateAuth') {
        const deviceKey = (body['AuthParameters'] as Record<string, string>)['DEVICE_KEY'];
        if (deviceKey && devices.has(deviceKey)) {
          return fakeResponse(200, { ChallengeName: 'DEVICE_SRP_AUTH', Session: 'device-1', ChallengeParameters: { USERNAME: 'bob' } });
        }
        if (deviceKey) return fakeResponse(400, { __type: 'ResourceNotFoundException', message: 'Device does not exist.' });
        if (options.mfaOnNewDevice) {
          return fakeResponse(200, { ChallengeName: 'SOFTWARE_TOKEN_MFA', Session: 'mfa-1', ChallengeParameters: { USERNAME: 'bob' } });
        }
        return fakeResponse(200, { AuthenticationResult: { ...tokenResult(), NewDeviceMetadata: { DeviceKey: 'us-east-1_device', DeviceGroupKey: 'group-1' } } });
      }
      if (target === 'ConfirmDevice') {
        if (options.confirmDeviceFails) return fakeResponse(400, { __type: 'InvalidParameterException', message: 'bad verifier' });
        const config = body['DeviceSecretVerifierConfig'] as { Salt: string; PasswordVerifier: string };
        devices.set(body['DeviceKey'] as string, {
          salt: Buffer.from(config.Salt, 'base64').toString('hex'),
          verifier: toBig(Buffer.from(config.PasswordVerifier, 'base64').toString('hex')),
        });
        return fakeResponse(200, { UserConfirmationNecessary: false });
      }
      if (target === 'GetTokensFromRefreshToken') return fakeResponse(200, { AuthenticationResult: tokenResult() });
      if (target === 'DeleteUser') return fakeResponse(200, {});
      if (target !== 'RespondToAuthChallenge') throw new Error(`unexpected operation: ${target}`);
      const responses = body['ChallengeResponses'] as Record<string, string>;
      if (body['ChallengeName'] === 'SOFTWARE_TOKEN_MFA') {
        return fakeResponse(200, { AuthenticationResult: { ...tokenResult(), NewDeviceMetadata: { DeviceKey: 'us-east-1_device', DeviceGroupKey: 'group-1' } } });
      }
      const device = devices.get(responses['DEVICE_KEY']);
      if (!device) return fakeResponse(400, { __type: 'ResourceNotFoundException', message: 'Device does not exist.' });
      if (body['ChallengeName'] === 'DEVICE_SRP_AUTH') {
        const A = toBig(responses['SRP_A']);
        const b = toBig(randomBytes(32).toString('hex'));
        const B = (k * device.verifier + modPow(g, b, N)) % N;
        handshake = { A, b, B, secretBlock: randomBytes(16).toString('base64') };
        return fakeResponse(200, {
          ChallengeName: 'DEVICE_PASSWORD_VERIFIER',
          Session: 'device-2',
          ChallengeParameters: { USERNAME: 'bob', SRP_B: B.toString(16), SALT: device.salt, SECRET_BLOCK: handshake.secretBlock },
        });
      }
      const { A, b, B, secretBlock } = handshake as NonNullable<typeof handshake>;
      const u = toBig(hexHash(padHex(A) + padHex(B)));
      const S = modPow((A * modPow(device.verifier, u, N)) % N, b, N);
      const prk = createHmac('sha256', Buffer.from(padHex(u), 'hex')).update(Buffer.from(padHex(S), 'hex')).digest();
      const key = createHmac('sha256', prk).update(Buffer.concat([Buffer.from('Caldera Derived Key'), Buffer.from([1])])).digest().subarray(0, 16);
      const expected = createHmac('sha256', key)
        .update(Buffer.concat([Buffer.from('group-1'), Buffer.from(responses['DEVICE_KEY']), Buffer.from(secretBlock, 'base64'), Buffer.from(responses['TIMESTAMP'])]))
        .digest('base64');
      if (responses['PASSWORD_CLAIM_SIGNATURE'] !== expected) {
        return fakeResponse(400, { __type: 'NotAuthorizedException', message: 'Incorrect username or password.' });
      }
      return fakeResponse(200, { AuthenticationResult: tokenResult() });
    });
    (global as unknown as { fetch: unknown }).fetch = fetchMock;
    return Object.assign(fetchMock, { forgetDevices: () => { devices.clear(); } });
  }

  const passwordSignIn = { username: 'bob', password: 'pw', options: { authFlowType: 'USER_PASSWORD_AUTH' as const } };

  test('confirms the new device after sign-in and keeps it under the same keys as v6 and Amplify', async () => {
    const fetchMock = fakeDeviceCognito();
    const store = keyedStore();
    const auth = new CognitoAuth({ ...CONFIG, tokenStorage: store }, undefined, false);

    await auth.signIn(passwordSignIn);

    const confirm = sentBodies(fetchMock).find((b) => b.target === 'ConfirmDevice')?.body;
    expect(confirm).toMatchObject({
      AccessToken: expect.any(String),
      DeviceKey: 'us-east-1_device',
      DeviceName: expect.any(String),
      DeviceSecretVerifierConfig: { Salt: expect.any(String), PasswordVerifier: expect.any(String) },
    });
    expect(store.data.get(`${KEY_PREFIX}.bob.deviceKey`)).toBe('us-east-1_device');
    expect(store.data.get(`${KEY_PREFIX}.bob.deviceGroupKey`)).toBe('group-1');
    expect(store.data.get(`${KEY_PREFIX}.bob.randomPasswordKey`)?.length).toBeGreaterThan(0);
  });

  test.each<[string, () => CognitoAuth, string]>([
    ['default storage', () => new CognitoAuth({ ...CONFIG, tokenStorage: keyedStore() }, undefined, false), 'bob'],
    ['request storage and an email alias', () => new CognitoAuth(CONFIG, memStore(), false), 'bob@example.com'],
  ])('with %s, refresh sends the device key so a device-tracking pool accepts it', async (_label, makeAuth, username) => {
    const fetchMock = fakeDeviceCognito();
    const auth = makeAuth();
    await auth.signIn({ ...passwordSignIn, username });

    await auth.fetchAuthSession({ forceRefresh: true });

    expect(sentBodies(fetchMock).find((b) => b.target === 'GetTokensFromRefreshToken')?.body.DeviceKey).toBe('us-east-1_device');
  });

  test('a later sign-in on the remembered device answers DEVICE_SRP_AUTH with a signature Cognito accepts', async () => {
    const fetchMock = fakeDeviceCognito();
    const auth = new CognitoAuth({ ...CONFIG, tokenStorage: keyedStore() }, undefined, false);
    await auth.signIn(passwordSignIn);
    await auth.signOut();

    const out = await auth.signIn(passwordSignIn);

    expect(out).toEqual({ isSignedIn: true, nextStep: { signInStep: 'DONE' } });
    const bodies = sentBodies(fetchMock);
    expect((bodies.filter((b) => b.target === 'InitiateAuth')[1].body.AuthParameters as Record<string, string>).DEVICE_KEY).toBe('us-east-1_device');
    expect(bodies.filter((b) => b.target === 'RespondToAuthChallenge').map((b) => [b.body.ChallengeName, b.body.Session])).toEqual([
      ['DEVICE_SRP_AUTH', 'device-1'],
      ['DEVICE_PASSWORD_VERIFIER', 'device-2'],
    ]);
  });

  test('a stored device password that does not match the verifier fails the device signature check', async () => {
    fakeDeviceCognito();
    const store = keyedStore();
    const auth = new CognitoAuth({ ...CONFIG, tokenStorage: store }, undefined, false);
    await auth.signIn(passwordSignIn);
    await auth.signOut();
    store.data.set(`${KEY_PREFIX}.bob.randomPasswordKey`, 'not-the-device-password');

    await expect(auth.signIn(passwordSignIn)).rejects.toBeInstanceOf(NotAuthorizedException);
  });

  test.each<[string, Record<string, unknown>]>([
    ['a different challenge', { ChallengeName: 'SOFTWARE_TOKEN_MFA', Session: 's', ChallengeParameters: { USERNAME: 'bob' } }],
    ['missing parameters', { ChallengeName: 'DEVICE_PASSWORD_VERIFIER', Session: 's', ChallengeParameters: { USERNAME: 'bob', SALT: 'ab' } }],
  ])('a DEVICE_SRP_AUTH answer with %s fails with a clear error and ends the sign-in', async (_label, reply) => {
    const fetchMock = fakeDeviceCognito();
    const auth = new CognitoAuth({ ...CONFIG, tokenStorage: keyedStore() }, undefined, false);
    await auth.signIn(passwordSignIn);
    await auth.signOut();
    const remembered = fetchMock.getMockImplementation()!;
    fetchMock.mockImplementation(async (url: string, init: RequestInit) => {
      const body = JSON.parse(init.body as string) as Record<string, unknown>;
      return body['ChallengeName'] === 'DEVICE_SRP_AUTH' ? fakeResponse(200, reply) : remembered(url, init);
    });

    await expect(auth.signIn(passwordSignIn)).rejects.toThrow(/Expected a DEVICE_PASSWORD_VERIFIER challenge .* returned (SOFTWARE_TOKEN_MFA|DEVICE_PASSWORD_VERIFIER)/);
    await expect(auth.confirmSignIn({ challengeResponse: '123456' })).rejects.toThrow('No pending sign-in challenge');
  });

  test.each<[string, () => StorageAdapter, StorageAdapter | undefined]>([
    ['default storage', () => keyedStore(), undefined],
    ['request storage', () => memStore(), memStore()],
  ])('with %s, an email alias sign-in that passed MFA uses the remembered device next time', async (_label, tokenStore, storage) => {
    const fetchMock = fakeDeviceCognito({ mfaOnNewDevice: true });
    const auth = storage
      ? new CognitoAuth(CONFIG, storage, false)
      : new CognitoAuth({ ...CONFIG, tokenStorage: tokenStore() }, undefined, false);
    const aliasSignIn = { ...passwordSignIn, username: 'bob@example.com' };
    const first = await auth.signIn(aliasSignIn);
    await auth.confirmSignIn({ challengeResponse: '123456' });
    await auth.signOut();

    const second = await auth.signIn(aliasSignIn);

    expect(first.nextStep.signInStep).toBe('CONFIRM_SIGN_IN_WITH_TOTP_CODE');
    expect(second).toEqual({ isSignedIn: true, nextStep: { signInStep: 'DONE' } });
    const initiates = sentBodies(fetchMock).filter((b) => b.target === 'InitiateAuth');
    expect(initiates[1].body.AuthParameters).toEqual({ USERNAME: 'bob@example.com', PASSWORD: 'pw', DEVICE_KEY: 'us-east-1_device' });
  });

  test('a storage read error while looking up the device does not fail the sign-in', async () => {
    const fetchMock = fakeDeviceCognito();
    const store = keyedStore();
    const failing: StorageAdapter = {
      getItem: async (key) => {
        if (key.endsWith('.deviceKey')) throw new Error('store unavailable');
        return store.getItem(key);
      },
      setItem: store.setItem,
      removeItem: store.removeItem,
    };
    const auth = new CognitoAuth({ ...CONFIG, tokenStorage: failing }, undefined, false);

    const out = await auth.signIn(passwordSignIn);

    expect(out).toEqual({ isSignedIn: true, nextStep: { signInStep: 'DONE' } });
    expect(sentBodies(fetchMock).find((b) => b.target === 'InitiateAuth')?.body.AuthParameters).toEqual({ USERNAME: 'bob', PASSWORD: 'pw' });
  });

  test('sign-in still succeeds when ConfirmDevice fails, and no device is stored', async () => {
    fakeDeviceCognito({ confirmDeviceFails: true });
    const store = keyedStore();
    const auth = new CognitoAuth({ ...CONFIG, tokenStorage: store }, undefined, false);

    const out = await auth.signIn(passwordSignIn);

    expect(out).toEqual({ isSignedIn: true, nextStep: { signInStep: 'DONE' } });
    expect([...store.data.keys()].filter((key) => key.includes('device'))).toEqual([]);
  });

  test.each<[string, () => CognitoAuth]>([
    ['default storage', () => new CognitoAuth({ ...CONFIG, tokenStorage: keyedStore() }, undefined, false)],
    ['request storage', () => new CognitoAuth(CONFIG, memStore(), false)],
  ])('with %s, a device Cognito has forgotten is dropped and the sign-in is retried without it', async (_label, makeAuth) => {
    const fetchMock = fakeDeviceCognito();
    const auth = makeAuth();
    await auth.signIn(passwordSignIn);
    await auth.signOut();
    fetchMock.forgetDevices();

    const out = await auth.signIn(passwordSignIn);
    await auth.signOut();
    const third = await auth.signIn(passwordSignIn);

    expect(out).toEqual({ isSignedIn: true, nextStep: { signInStep: 'DONE' } });
    expect(third).toEqual({ isSignedIn: true, nextStep: { signInStep: 'DONE' } });
    const bodies = sentBodies(fetchMock);
    expect(bodies.filter((b) => b.target === 'InitiateAuth').map((b) => (b.body.AuthParameters as Record<string, string>).DEVICE_KEY))
      .toEqual([undefined, 'us-east-1_device', undefined, 'us-east-1_device']);
    expect(bodies.filter((b) => b.target === 'ConfirmDevice')).toHaveLength(2);
    expect(bodies.filter((b) => b.target === 'RespondToAuthChallenge').map((b) => b.body.ChallengeName))
      .toEqual(['DEVICE_SRP_AUTH', 'DEVICE_PASSWORD_VERIFIER']);
  });

  test('an SRP sign-in whose password verifier names a forgotten device is resent without it and the device is dropped', async () => {
    const store = keyedStore({
      [`${KEY_PREFIX}.bob.deviceKey`]: 'us-east-1_stale',
      [`${KEY_PREFIX}.bob.deviceGroupKey`]: 'group-1',
      [`${KEY_PREFIX}.bob.randomPasswordKey`]: 'device-password',
    });
    const fetchMock = mockFetch({
      InitiateAuth: () => ({ ChallengeName: 'PASSWORD_VERIFIER', Session: 'sess-1', ChallengeParameters: { USERNAME: 'bob', USER_ID_FOR_SRP: 'bob', SRP_B: 'abc123def456', SALT: 'deadbeef', SECRET_BLOCK: 'c2VjcmV0' } }),
      RespondToAuthChallenge: () => ({ AuthenticationResult: tokenResult() }),
    });
    const answer = fetchMock.getMockImplementation()!;
    fetchMock.mockImplementation(async (url: string, init: RequestInit) => {
      const body = JSON.parse(init.body as string) as Record<string, unknown>;
      return (body['ChallengeResponses'] as Record<string, string> | undefined)?.['DEVICE_KEY']
        ? fakeResponse(400, { __type: 'ResourceNotFoundException', message: 'Device does not exist.' })
        : answer(url, init);
    });
    const auth = new CognitoAuth({ ...CONFIG, tokenStorage: store }, undefined, false);

    const out = await auth.signIn({ username: 'bob', password: 'pw' });

    expect(out).toEqual({ isSignedIn: true, nextStep: { signInStep: 'DONE' } });
    const verifiers = sentBodies(fetchMock).filter((b) => b.target === 'RespondToAuthChallenge').map((b) => b.body);
    expect(verifiers.map((b) => (b.ChallengeResponses as Record<string, string>).DEVICE_KEY)).toEqual(['us-east-1_stale', undefined]);
    expect(verifiers[1].Session).toBe('sess-1');
    expect([...store.data.keys()].filter((key) => key.includes('device'))).toEqual([]);
  });

  test('a device error with another message is not retried and keeps the device', async () => {
    const store = keyedStore({
      [`${KEY_PREFIX}.bob.deviceKey`]: 'us-east-1_device',
      [`${KEY_PREFIX}.bob.deviceGroupKey`]: 'group-1',
      [`${KEY_PREFIX}.bob.randomPasswordKey`]: 'device-password',
    });
    const fetchMock = mockFetch({});
    fetchMock.mockImplementation(async () => fakeResponse(400, { __type: 'ResourceNotFoundException', message: 'User pool client does not exist.' }));
    const auth = new CognitoAuth({ ...CONFIG, tokenStorage: store }, undefined, false);

    await expect(auth.signIn(passwordSignIn)).rejects.toThrow('User pool client does not exist.');

    expect(sentBodies(fetchMock).filter((b) => b.target === 'InitiateAuth')).toHaveLength(1);
    expect(store.data.get(`${KEY_PREFIX}.bob.deviceKey`)).toBe('us-east-1_device');
  });

  test.each<[string, () => { auth: CognitoAuth; deviceKeys: () => Promise<string[]> }]>([
    ['default storage', () => {
      const store = keyedStore();
      return { auth: new CognitoAuth({ ...CONFIG, tokenStorage: store }, undefined, false), deviceKeys: async () => [...store.data.keys()].filter((key) => key.includes('device')) };
    }],
    ['request storage', () => {
      const storage = memStore();
      return { auth: new CognitoAuth(CONFIG, storage, false), deviceKeys: async () => ((await storage.getItem('deviceMetadata')) ? ['deviceMetadata'] : []) };
    }],
  ])('with %s, deleteUser removes the remembered device', async (_label, make) => {
    fakeDeviceCognito();
    const { auth, deviceKeys } = make();
    await auth.signIn(passwordSignIn);
    expect((await deviceKeys()).length).toBeGreaterThan(0);

    await auth.deleteUser();

    expect(await deviceKeys()).toEqual([]);
  });

  test('with request storage, the device is stored with its username and only sent for that user', async () => {
    const fetchMock = fakeDeviceCognito();
    const storage = memStore();
    const auth = new CognitoAuth(CONFIG, storage, false);
    await auth.signIn(passwordSignIn);
    await auth.signOut();
    expect(JSON.parse((await storage.getItem('deviceMetadata')) ?? '{}')).toMatchObject({ usernames: ['bob'], deviceKey: 'us-east-1_device', deviceGroupKey: 'group-1' });

    await auth.signIn({ ...passwordSignIn, username: 'carol' });

    const initiates = sentBodies(fetchMock).filter((b) => b.target === 'InitiateAuth');
    expect(initiates[1].body.AuthParameters).toEqual({ USERNAME: 'carol', PASSWORD: 'pw' });
  });
});

describe('CognitoAuth threat protection context data', () => {
  afterEach(() => { jest.restoreAllMocks(); delete (global as any).window; });

  test('sends the encoded data from the threat protection script with sign-in, sign-up and password reset', async () => {
    const fetchMock = mockFetch({
      InitiateAuth: () => ({ AuthenticationResult: tokenResult() }),
      SignUp: () => ({ UserConfirmed: false, UserSub: 'sub-2' }),
      ForgotPassword: () => ({}),
    });
    const auth = new CognitoAuth(CONFIG, memStore(), false);
    const getData = jest.fn((username: string) => `encoded-for-${username}`);
    (global as any).window = { AmazonCognitoAdvancedSecurityData: { getData } };

    await auth.signIn({ username: 'bob', password: 'pw', options: { authFlowType: 'USER_PASSWORD_AUTH' } });
    await auth.signUp({ username: 'carol', password: 'pw' });
    await auth.resetPassword({ username: 'dave' });

    expect(sentBodies(fetchMock).map((b) => [b.target, b.body.UserContextData])).toEqual([
      ['InitiateAuth', { EncodedData: 'encoded-for-bob' }],
      ['SignUp', { EncodedData: 'encoded-for-carol' }],
      ['ForgotPassword', { EncodedData: 'encoded-for-dave' }],
    ]);
    expect(getData).toHaveBeenCalledWith('bob', 'us-east-1_test', 'client1');
  });

  test.each<[string, Record<string, unknown>]>([
    ['the page has not loaded the threat protection script', {}],
    ['the threat protection script throws', { AmazonCognitoAdvancedSecurityData: { getData: () => { throw new Error('collector not ready'); } } }],
  ])('signs in without context data when %s', async (_label, window) => {
    const fetchMock = mockFetch({ InitiateAuth: () => ({ AuthenticationResult: tokenResult() }) });
    const auth = new CognitoAuth(CONFIG, memStore(), false);
    (global as any).window = window;

    const out = await auth.signIn({ username: 'bob', password: 'pw', options: { authFlowType: 'USER_PASSWORD_AUTH' } });

    expect(out).toEqual({ isSignedIn: true, nextStep: { signInStep: 'DONE' } });
    expect(sentBodies(fetchMock)[0].body).not.toHaveProperty('UserContextData');
  });
});

describe('chained WEB_AUTHN', () => {
  afterEach(() => { jest.restoreAllMocks(); delete (global as any).window; delete (global as any).navigator; });

  test('a second WEB_AUTHN challenge re-runs the ceremony then completes', async () => {
    const ab = (bytes: number[]) => new Uint8Array(bytes).buffer;
    const getMock = jest.fn(async () => ({
      id: 'cred',
      type: 'public-key',
      rawId: ab([1]),
      authenticatorAttachment: 'platform',
      getClientExtensionResults: () => ({}),
      response: { clientDataJSON: ab([1]), authenticatorData: ab([2]), signature: ab([3]), userHandle: null },
    }));
    (global as any).window = { isSecureContext: true, PublicKeyCredential: function () {} };
    (global as any).navigator = { credentials: { get: getMock } };

    const opts = JSON.stringify({ challenge: 'AQID', allowCredentials: [{ id: 'BAUG', type: 'public-key' }] });
    let count = 0;
    mockFetch({
      InitiateAuth: () => ({ ChallengeName: 'WEB_AUTHN', Session: 's1', ChallengeParameters: { USERNAME: 'bob', CREDENTIAL_REQUEST_OPTIONS: opts } }),
      RespondToAuthChallenge: () => {
        count += 1;
        return count === 1
          ? { ChallengeName: 'WEB_AUTHN', Session: 's2', ChallengeParameters: { USERNAME: 'bob', CREDENTIAL_REQUEST_OPTIONS: opts } }
          : { AuthenticationResult: tokenResult() };
      },
    });

    const auth = new CognitoAuth(CONFIG, memStore(), false);
    const out = await auth.signIn({ username: 'bob', options: { authFlowType: 'USER_AUTH', preferredChallenge: 'WEB_AUTHN' } });

    expect(out.isSignedIn).toBe(true);
    expect(getMock).toHaveBeenCalledTimes(2);
  });
});

describe('sign-in state rehydration', () => {
  afterEach(() => { jest.restoreAllMocks(); });

  test('a fresh instance resumes a pending challenge from persisted sign-in state', async () => {
    const CFG = { ...CONFIG, clientId: 'rehydrate-client' };
    mockFetch({
      InitiateAuth: () => ({ ChallengeName: 'SMS_MFA', Session: 'sess-1', ChallengeParameters: { USERNAME: 'bob' } }),
      RespondToAuthChallenge: () => ({ AuthenticationResult: tokenResult() }),
    });

    const storage = memStore();
    const first = new CognitoAuth(CFG, storage);
    const started = await first.signIn({ username: 'bob', password: 'p', options: { authFlowType: 'USER_PASSWORD_AUTH' } });
    expect(started.nextStep.signInStep).toBe('CONFIRM_SIGN_IN_WITH_SMS_CODE');

    const second = new CognitoAuth(CFG, storage);
    const done = await second.confirmSignIn({ challengeResponse: '123456' });
    expect(done.isSignedIn).toBe(true);
    expect(done.nextStep.signInStep).toBe('DONE');
  });
});

describe('signIn USER_AUTH PASSWORD_SRP', () => {
  afterEach(() => { jest.restoreAllMocks(); });

  test('preferredChallenge PASSWORD_SRP runs an SRP handshake, not a plaintext password', async () => {
    const fetchMock = mockFetch({
      InitiateAuth: () => ({ ChallengeName: 'PASSWORD_VERIFIER', Session: 'sess-1', ChallengeParameters: { USERNAME: 'bob', SRP_B: 'abc123def456', SALT: 'deadbeef', SECRET_BLOCK: 'c2VjcmV0' } }),
      RespondToAuthChallenge: () => ({ AuthenticationResult: tokenResult() }),
    });
    const auth = new CognitoAuth(CONFIG, memStore());

    const out = await auth.signIn({ username: 'bob', password: 'pw', options: { authFlowType: 'USER_AUTH', preferredChallenge: 'PASSWORD_SRP' } });

    expect(out.isSignedIn).toBe(true);
    const initReq = JSON.parse((fetchMock.mock.calls[0][1] as RequestInit).body as string);
    expect(initReq.AuthFlow).toBe('USER_AUTH');
    expect(initReq.AuthParameters.PREFERRED_CHALLENGE).toBe('PASSWORD_SRP');
    expect(typeof initReq.AuthParameters.SRP_A).toBe('string');
    expect(initReq.AuthParameters.PASSWORD).toBeUndefined();
  });
});

describe('SRP alias sign-in', () => {
  afterEach(() => { jest.restoreAllMocks(); });

  test('PASSWORD_VERIFIER uses USER_ID_FOR_SRP when the user signs in with an alias', async () => {
    const fetchMock = mockFetch({
      InitiateAuth: () => ({
        ChallengeName: 'PASSWORD_VERIFIER',
        Session: 'sess-1',
        ChallengeParameters: { USERNAME: 'bob@example.com', USER_ID_FOR_SRP: 'sub-uuid-1', SRP_B: 'abc123def456', SALT: 'deadbeef', SECRET_BLOCK: 'c2VjcmV0' },
      }),
      RespondToAuthChallenge: () => ({ AuthenticationResult: tokenResult() }),
    });
    const auth = new CognitoAuth(CONFIG, memStore());

    const out = await auth.signIn({ username: 'bob@example.com', password: 'pw' });

    expect(out.isSignedIn).toBe(true);
    const verifierReq = JSON.parse((fetchMock.mock.calls[1][1] as RequestInit).body as string);
    expect(verifierReq.ChallengeName).toBe('PASSWORD_VERIFIER');
    expect(verifierReq.ChallengeResponses.USERNAME).toBe('sub-uuid-1');
  });
});

describe('sign-in state cleanup', () => {
  afterEach(() => { jest.restoreAllMocks(); });

  test('a successful signIn clears stale pending state from a prior incomplete attempt', async () => {
    const CFG = { ...CONFIG, clientId: 'stale-clear-client' };
    let initCalls = 0;
    mockFetch({
      InitiateAuth: () => {
        initCalls += 1;
        return initCalls === 1
          ? { ChallengeName: 'SMS_MFA', Session: 's1', ChallengeParameters: { USERNAME: 'bob' } }
          : { AuthenticationResult: tokenResult() };
      },
    });

    const a = new CognitoAuth(CFG, memStore());
    const challenge = await a.signIn({ username: 'bob', password: 'p', options: { authFlowType: 'USER_PASSWORD_AUTH' } });
    expect(challenge.nextStep.signInStep).toBe('CONFIRM_SIGN_IN_WITH_SMS_CODE');

    const b = new CognitoAuth(CFG, memStore());
    const done = await b.signIn({ username: 'bob', password: 'p', options: { authFlowType: 'USER_PASSWORD_AUTH' } });
    expect(done.isSignedIn).toBe(true);

    const c = new CognitoAuth(CFG, memStore());
    await expect(c.confirmSignIn({ challengeResponse: '123456' })).rejects.toThrow('No pending sign-in challenge');
  });

  test('an unsupported challenge does not leave resumable pending state', async () => {
    const CFG = { ...CONFIG, clientId: 'unsupported-clear-client' };
    mockFetch({ InitiateAuth: () => ({ ChallengeName: 'MADE_UP_CHALLENGE', Session: 's', ChallengeParameters: { USERNAME: 'bob' } }) });

    const a = new CognitoAuth(CFG, memStore());
    await expect(a.signIn({ username: 'bob', password: 'p', options: { authFlowType: 'USER_PASSWORD_AUTH' } }))
      .rejects.toThrow('Unsupported challenge');

    const b = new CognitoAuth(CFG, memStore());
    await expect(b.confirmSignIn({ challengeResponse: 'x' })).rejects.toThrow('No pending sign-in challenge');
  });
});

describe('sign-in identity and username seeding', () => {
  afterEach(() => { jest.restoreAllMocks(); });

  test('getCurrentUser reads the username and sub from the id token and includes signInDetails', async () => {
    mockFetch({ InitiateAuth: () => ({ AuthenticationResult: sessionTokens('real-name', 'sub-7') }) });
    const auth = new CognitoAuth(CONFIG, keyedStore(), false);
    await auth.signIn({ username: 'alias@example.com', password: 'p', options: { authFlowType: 'USER_PASSWORD_AUTH' } });

    expect(await auth.getCurrentUser()).toEqual({
      username: 'real-name',
      userId: 'sub-7',
      signInDetails: { loginId: 'alias@example.com', authFlowType: 'USER_PASSWORD_AUTH' },
    });
  });

  test('getCurrentUser throws UserUnAuthenticatedException when not signed in', async () => {
    const auth = new CognitoAuth(CONFIG, memStore());
    await expect(auth.getCurrentUser()).rejects.toBeInstanceOf(UserUnAuthenticatedException);
  });

  test('confirmSignIn uses the caller username when the challenge omits it', async () => {
    let respondBody: Record<string, unknown> = {};
    mockFetch({
      InitiateAuth: () => ({
        ChallengeName: 'SMS_MFA',
        Session: 'sess-x',
        ChallengeParameters: { CODE_DELIVERY_DELIVERY_MEDIUM: 'SMS', CODE_DELIVERY_DESTINATION: '+1***1234' },
      }),
      RespondToAuthChallenge: (body) => { respondBody = body; return { AuthenticationResult: tokenResult() }; },
    });
    const auth = new CognitoAuth(CONFIG, memStore());

    const step = await auth.signIn({ username: 'carol', password: 'p', options: { authFlowType: 'USER_PASSWORD_AUTH' } });
    expect(step.nextStep.signInStep).toBe('CONFIRM_SIGN_IN_WITH_SMS_CODE');

    const done = await auth.confirmSignIn({ challengeResponse: '123456' });
    expect(done.isSignedIn).toBe(true);
    expect((respondBody['ChallengeResponses'] as Record<string, unknown>)['USERNAME']).toBe('carol');
  });
});

describe('sign-in input validation and required attributes', () => {
  afterEach(() => { jest.restoreAllMocks(); });

  test('USER_PASSWORD_AUTH without a password throws before any network call', async () => {
    const fn = mockFetch({});
    const auth = new CognitoAuth(CONFIG, memStore());
    await expect(auth.signIn({ username: 'bob', options: { authFlowType: 'USER_PASSWORD_AUTH' } }))
      .rejects.toThrow('Password is required');
    expect(fn).not.toHaveBeenCalled();
  });

  test('NEW_PASSWORD_REQUIRED forwards required user attributes', async () => {
    let respondBody: Record<string, unknown> = {};
    mockFetch({
      InitiateAuth: () => ({
        ChallengeName: 'NEW_PASSWORD_REQUIRED',
        Session: 'sess-np',
        ChallengeParameters: { USERNAME: 'bob', requiredAttributes: '["userAttributes.email"]' },
      }),
      RespondToAuthChallenge: (body) => { respondBody = body; return { AuthenticationResult: tokenResult() }; },
    });
    const auth = new CognitoAuth(CONFIG, memStore());

    const step = await auth.signIn({ username: 'bob', password: 'p', options: { authFlowType: 'USER_PASSWORD_AUTH' } });
    expect(step.nextStep.signInStep).toBe('CONFIRM_SIGN_IN_WITH_NEW_PASSWORD_REQUIRED');
    expect((step.nextStep as { missingAttributes?: string[] }).missingAttributes).toEqual(['email']);

    const done = await auth.confirmSignIn({ challengeResponse: 'NewPass1!', options: { userAttributes: { email: 'bob@example.com' } } });
    expect(done.isSignedIn).toBe(true);
    const cr = respondBody['ChallengeResponses'] as Record<string, string>;
    expect(cr['NEW_PASSWORD']).toBe('NewPass1!');
    expect(cr['userAttributes.email']).toBe('bob@example.com');
  });
});

describe('CognitoAuth MRR routing', () => {
  afterEach(() => { jest.restoreAllMocks(); });

  // Fetch mock that records the endpoint (URL) of each call and dispatches by operation.
  function mockFetchRecordingUrls(
    handler: (url: string, target: string, body: Record<string, unknown>) => { status: number; body: unknown },
  ): { fn: ReturnType<typeof jest.fn>; urls: string[] } {
    const urls: string[] = [];
    const fn = jest.fn(async (url: string, init: RequestInit) => {
      urls.push(url);
      const target = (init.headers as Record<string, string>)['X-Amz-Target'].split('.')[1];
      const body = JSON.parse(init.body as string) as Record<string, unknown>;
      const { status, body: resBody } = handler(url, target, body);
      return fakeResponse(status, resBody);
    });
    (global as unknown as { fetch: unknown }).fetch = fn;
    return { fn, urls };
  }

  const EAST = 'https://cognito-idp.us-east-1.amazonaws.com';
  const WEST = 'https://cognito-idp.us-west-2.amazonaws.com';

  const ERR500 = { status: 500, body: { __type: 'InternalErrorException' } };
  const failover = (operations: string[]) => {
    const failoverRegion = jest.fn(async () => 'us-west-2');
    return { failoverRegion, mrrConfig: { operations: operations as never, failoverRegion } };
  };
  const SRP_CHALLENGE = { ChallengeName: 'PASSWORD_VERIFIER', ChallengeParameters: { USERNAME: 'bob', SRP_B: 'abc123def456', SALT: 'deadbeef', SECRET_BLOCK: 'c2VjcmV0' } };

  test('successful calls stay on the primary and never ask the resolver', async () => {
    const { urls } = mockFetchRecordingUrls(() => ({ status: 200, body: { UserAttributes: [] } }));
    const { failoverRegion, mrrConfig } = failover(['fetchUserAttributes']);
    const auth = new CognitoAuth({ ...CONFIG, mrrConfig }, signedInStore());

    await auth.fetchUserAttributes();
    await auth.fetchUserAttributes();

    expect(urls).toEqual([EAST, EAST]);
    expect(failoverRegion).not.toHaveBeenCalled();
  });

  test('a listed operation retries once on the resolver region after a 5xx', async () => {
    const { urls } = mockFetchRecordingUrls((url) =>
      url.startsWith(EAST) ? ERR500 : { status: 200, body: { UserAttributes: [{ Name: 'email', Value: 'b@x.com' }] } },
    );
    const { failoverRegion, mrrConfig } = failover(['fetchUserAttributes']);
    const auth = new CognitoAuth({ ...CONFIG, mrrConfig }, signedInStore());

    const attrs = await auth.fetchUserAttributes();

    expect(attrs).toEqual({ email: 'b@x.com' });
    expect(urls[0]).toBe(EAST);
    expect(urls[urls.length - 1]).toBe(WEST);
    expect(failoverRegion).toHaveBeenCalledTimes(1);
    expect(failoverRegion).toHaveBeenCalledWith({ operation: 'fetchUserAttributes', primaryRegion: 'us-east-1', failedRegion: 'us-east-1', statusCode: 500 });
  });

  test('any SDK operation can be listed, including writes', async () => {
    const { urls } = mockFetchRecordingUrls((url) => (url.startsWith(EAST) ? ERR500 : { status: 200, body: {} }));
    const { failoverRegion, mrrConfig } = failover(['updatePassword']);
    const auth = new CognitoAuth({ ...CONFIG, mrrConfig }, signedInStore());

    await auth.updatePassword({ oldPassword: 'a', newPassword: 'b' });

    expect(urls[urls.length - 1]).toBe(WEST);
    expect(failoverRegion).toHaveBeenCalledWith({ operation: 'updatePassword', primaryRegion: 'us-east-1', failedRegion: 'us-east-1', statusCode: 500 });
  });

  test('an operation that is not listed does not fail over', async () => {
    const { urls } = mockFetchRecordingUrls(() => ERR500);
    const { failoverRegion, mrrConfig } = failover(['fetchMFAPreference']);
    const auth = new CognitoAuth({ ...CONFIG, mrrConfig }, signedInStore());

    await expect(auth.fetchUserAttributes()).rejects.toBeDefined();
    expect(failoverRegion).not.toHaveBeenCalled();
    expect(urls.every((u) => u.startsWith(EAST))).toBe(true);
  });

  test('a 4xx never fails over', async () => {
    const { urls } = mockFetchRecordingUrls(() => ({ status: 400, body: { __type: 'NotAuthorizedException', message: 'no' } }));
    const { failoverRegion, mrrConfig } = failover(['fetchUserAttributes']);
    const auth = new CognitoAuth({ ...CONFIG, mrrConfig }, signedInStore());

    await expect(auth.fetchUserAttributes()).rejects.toBeDefined();
    expect(failoverRegion).not.toHaveBeenCalled();
    expect(urls.every((u) => u.startsWith(EAST))).toBe(true);
  });

  test('when the failover region also fails, its error is thrown with the primary error as cause', async () => {
    mockFetchRecordingUrls(() => ERR500);
    const { failoverRegion, mrrConfig } = failover(['fetchUserAttributes']);
    const auth = new CognitoAuth({ ...CONFIG, mrrConfig }, signedInStore());

    const err = await auth.fetchUserAttributes().then(() => null, (e: unknown) => e);
    expect(err).toBeInstanceOf(Error);
    expect((err as { cause?: unknown }).cause).toBeInstanceOf(Error);
    expect(failoverRegion).toHaveBeenCalledTimes(1);
  });

  test('token refresh fails over when refreshTokens is listed', async () => {
    const { urls } = mockFetchRecordingUrls((url) => (url.startsWith(EAST) ? ERR500 : { status: 200, body: { AuthenticationResult: tokenResult() } }));
    const now = Math.floor(Date.now() / 1000);
    const store = memStore({
      idToken: makeJwt({ iat: now - 3600, exp: now - 10 }),
      accessToken: makeJwt({ sub: 'user-1', username: 'bob', iat: now - 3600, exp: now - 10 }),
      refreshToken: 'refresh-1',
      clockDrift: '0',
    });
    const { failoverRegion, mrrConfig } = failover(['refreshTokens']);
    const auth = new CognitoAuth({ ...CONFIG, mrrConfig }, store);

    const session = await auth.fetchAuthSession();

    expect(session.tokens).toBeDefined();
    expect(urls[urls.length - 1]).toBe(WEST);
    expect(failoverRegion).toHaveBeenCalledWith({ operation: 'refreshTokens', primaryRegion: 'us-east-1', failedRegion: 'us-east-1', statusCode: 500 });
  });

  test('signIn fails over on a 5xx and the rest of the sign-in stays in that region', async () => {
    const { urls } = mockFetchRecordingUrls((url, target) => {
      if (url.startsWith(EAST)) return ERR500;
      if (target === 'InitiateAuth') return { status: 200, body: { ChallengeName: 'SMS_MFA', Session: 'sess-west', ChallengeParameters: { USERNAME: 'bob' } } };
      return { status: 200, body: { AuthenticationResult: tokenResult() } };
    });
    const { mrrConfig } = failover(['signIn']);
    const auth = new CognitoAuth({ ...CONFIG, mrrConfig }, memStore());

    const step = await auth.signIn({ username: 'bob', password: 'p', options: { authFlowType: 'USER_PASSWORD_AUTH' } });
    expect(step.nextStep.signInStep).toBe('CONFIRM_SIGN_IN_WITH_SMS_CODE');
    const before = urls.length;

    const done = await auth.confirmSignIn({ challengeResponse: '123456' });

    expect(done.isSignedIn).toBe(true);
    expect(urls.slice(before)).toEqual([WEST]);
  });

  test('a rehydrated sign-in keeps the region it started in', async () => {
    const { urls } = mockFetchRecordingUrls((url, target) => {
      if (url.startsWith(EAST)) return ERR500;
      if (target === 'InitiateAuth') return { status: 200, body: { ChallengeName: 'SMS_MFA', Session: 'sess-west', ChallengeParameters: { USERNAME: 'bob' } } };
      return { status: 200, body: { AuthenticationResult: tokenResult() } };
    });
    const { mrrConfig } = failover(['signIn']);
    const CFG = { ...CONFIG, clientId: 'mrr-rehydrate-client', mrrConfig };
    const storage = memStore();
    await new CognitoAuth(CFG, storage).signIn({ username: 'bob', password: 'p', options: { authFlowType: 'USER_PASSWORD_AUTH' } });
    const before = urls.length;

    const done = await new CognitoAuth(CFG, storage).confirmSignIn({ challengeResponse: '123456' });

    expect(done.isSignedIn).toBe(true);
    expect(urls.slice(before)).toEqual([WEST]);
  });

  test('a 5xx on the SRP verifier restarts signIn from the top in the failover region', async () => {
    const { urls } = mockFetchRecordingUrls((url, target) => {
      if (target === 'InitiateAuth') return { status: 200, body: SRP_CHALLENGE };
      if (url.startsWith(EAST)) return ERR500;
      return { status: 200, body: { AuthenticationResult: tokenResult() } };
    });
    const { failoverRegion, mrrConfig } = failover(['signIn']);
    const auth = new CognitoAuth({ ...CONFIG, mrrConfig }, memStore());

    const out = await auth.signIn({ username: 'bob', password: 'myPassword' });

    expect(out.isSignedIn).toBe(true);
    expect(failoverRegion).toHaveBeenCalledTimes(1);
    expect(urls.slice(-2)).toEqual([WEST, WEST]);
  });

  test('a 5xx in confirmSignIn clears the sign-in and the next signIn goes straight to the failover region', async () => {
    let primaryDown = false;
    const { urls } = mockFetchRecordingUrls((url, target) => {
      if (url.startsWith(EAST) && primaryDown) return ERR500;
      if (target === 'InitiateAuth') return { status: 200, body: { ChallengeName: 'SMS_MFA', Session: 'sess-1', ChallengeParameters: { USERNAME: 'bob' } } };
      return { status: 200, body: { AuthenticationResult: tokenResult() } };
    });
    const { failoverRegion, mrrConfig } = failover(['confirmSignIn']);
    const auth = new CognitoAuth({ ...CONFIG, mrrConfig }, memStore());
    await auth.signIn({ username: 'bob', password: 'p', options: { authFlowType: 'USER_PASSWORD_AUTH' } });
    primaryDown = true;

    await expect(auth.confirmSignIn({ challengeResponse: '123456' })).rejects.toBeInstanceOf(SignInRestartRequiredException);
    expect(failoverRegion).toHaveBeenCalledWith({ operation: 'confirmSignIn', primaryRegion: 'us-east-1', failedRegion: 'us-east-1', statusCode: 500 });
    await expect(auth.confirmSignIn({ challengeResponse: '123456' })).rejects.toThrow('No pending sign-in challenge');

    const before = urls.length;
    await auth.signIn({ username: 'bob', password: 'p', options: { authFlowType: 'USER_PASSWORD_AUTH' } });
    expect(urls[before]).toBe(WEST);
    expect(urls.slice(before).every((u) => u.startsWith(WEST))).toBe(true);
  });

  test('a 5xx in confirmSignIn when it is not listed keeps the sign-in so it can be retried', async () => {
    let fail = false;
    mockFetchRecordingUrls((_url, target) => {
      if (target === 'InitiateAuth') return { status: 200, body: { ChallengeName: 'SMS_MFA', Session: 'sess-1', ChallengeParameters: { USERNAME: 'bob' } } };
      return fail ? ERR500 : { status: 200, body: { AuthenticationResult: tokenResult() } };
    });
    const { failoverRegion, mrrConfig } = failover(['signIn']);
    const auth = new CognitoAuth({ ...CONFIG, mrrConfig }, memStore());
    await auth.signIn({ username: 'bob', password: 'p', options: { authFlowType: 'USER_PASSWORD_AUTH' } });

    fail = true;
    await expect(auth.confirmSignIn({ challengeResponse: '123456' })).rejects.not.toBeInstanceOf(SignInRestartRequiredException);
    fail = false;
    const done = await auth.confirmSignIn({ challengeResponse: '123456' });

    expect(done.isSignedIn).toBe(true);
    expect(failoverRegion).not.toHaveBeenCalled();
  });

  test('autoSignIn fails over on a 5xx', async () => {
    const { urls } = mockFetchRecordingUrls((url, target) => {
      if (target === 'SignUp') return { status: 200, body: { UserConfirmed: true, UserSub: 'sub-1' } };
      if (url.startsWith(EAST)) return ERR500;
      return { status: 200, body: { AuthenticationResult: tokenResult() } };
    });
    const { failoverRegion, mrrConfig } = failover(['autoSignIn']);
    const auth = new CognitoAuth({ ...CONFIG, mrrConfig }, memStore());
    await auth.signUp({ username: 'bob', password: 'pw', options: { autoSignIn: { authFlowType: 'USER_PASSWORD_AUTH' } } });

    const out = await auth.autoSignIn();

    expect(out.isSignedIn).toBe(true);
    expect(urls[urls.length - 1]).toBe(WEST);
    expect(failoverRegion).toHaveBeenCalledWith({ operation: 'autoSignIn', primaryRegion: 'us-east-1', failedRegion: 'us-east-1', statusCode: 500 });
  });

  test('mrrConfig with a custom endpoint string throws at construction and points to the function form', () => {
    const { mrrConfig } = failover(['fetchUserAttributes']);
    expect(() => new CognitoAuth({ ...CONFIG, endpoint: 'https://proxy.example.com', mrrConfig }, memStore()))
      .toThrow('mrrConfig needs endpoint to be a function (region) => url');
  });

  test.each([
    ['without a trailing slash', 'https://cognito-idp.us-east-1.amazonaws.com'],
    ['with a trailing slash', 'https://cognito-idp.us-east-1.amazonaws.com/'],
  ])('the default endpoint string %s works with mrrConfig and fails over to the default endpoint', async (_label, endpoint) => {
    const { urls } = mockFetchRecordingUrls((url) => (url === EAST ? ERR500 : { status: 200, body: { UserAttributes: [] } }));
    const { failoverRegion, mrrConfig } = failover(['fetchUserAttributes']);
    const auth = new CognitoAuth({ ...CONFIG, endpoint, mrrConfig }, signedInStore());

    await auth.fetchUserAttributes();

    expect(urls[0]).toBe(EAST);
    expect(urls.at(-1)).toBe(WEST);
    expect(failoverRegion).toHaveBeenCalledWith({ operation: 'fetchUserAttributes', primaryRegion: 'us-east-1', failedRegion: 'us-east-1', statusCode: 500 });
  });

  test('an endpoint function is used for every region, including the failover region', async () => {
    const custom = (region: string) => `https://auth-${region}.example.com`;
    const { urls } = mockFetchRecordingUrls((url) => (url === custom('us-east-1') ? ERR500 : { status: 200, body: { UserAttributes: [] } }));
    const { failoverRegion, mrrConfig } = failover(['fetchUserAttributes']);
    const endpoint = jest.fn(custom);
    const auth = new CognitoAuth({ ...CONFIG, endpoint, mrrConfig }, signedInStore());

    await auth.fetchUserAttributes();
    await auth.fetchUserAttributes();

    expect(new Set(urls)).toEqual(new Set([custom('us-east-1'), custom('us-west-2')]));
    expect(urls.at(-1)).toBe(custom('us-west-2'));
    expect(failoverRegion).toHaveBeenCalledWith({ operation: 'fetchUserAttributes', primaryRegion: 'us-east-1', failedRegion: 'us-east-1', statusCode: 500 });
    expect(endpoint.mock.calls).toEqual([['us-east-1'], ['us-west-2']]);
  });

  test('an endpoint function works without mrrConfig', async () => {
    const { urls } = mockFetchRecordingUrls(() => ({ status: 200, body: { UserAttributes: [] } }));
    const auth = new CognitoAuth({ ...CONFIG, endpoint: (region) => `https://auth-${region}.example.com` }, signedInStore());

    await auth.fetchUserAttributes();

    expect(urls).toEqual(['https://auth-us-east-1.example.com']);
  });

  test('a routed region uses the endpoint function, and a failure there reports that region', async () => {
    const custom = (region: string) => `https://auth-${region}.example.com`;
    const { urls } = mockFetchRecordingUrls((url) => (url === custom('us-west-2') ? ERR500 : { status: 200, body: { UserAttributes: [] } }));
    const failoverRegion = jest.fn(async () => 'us-east-1');
    const auth = new CognitoAuth(
      { ...CONFIG, endpoint: custom, mrrConfig: { operations: ['fetchUserAttributes'], failoverRegion, routeRegion: () => 'us-west-2' } },
      signedInStore(),
    );

    await auth.fetchUserAttributes();

    expect(urls.at(-1)).toBe(custom('us-east-1'));
    expect(failoverRegion).toHaveBeenCalledWith({ operation: 'fetchUserAttributes', primaryRegion: 'us-east-1', failedRegion: 'us-west-2', statusCode: 500 });
  });

  test('a sign-in continued by another instance knows which custom endpoint region it started in', async () => {
    const custom = (region: string) => `https://auth-${region}.example.com`;
    const { urls } = mockFetchRecordingUrls((url, target) => {
      if (target === 'InitiateAuth') return { status: 200, body: { ChallengeName: 'SMS_MFA', Session: 'sess-1', ChallengeParameters: { USERNAME: 'bob' } } };
      return url === custom('us-west-2') ? ERR500 : { status: 200, body: { AuthenticationResult: tokenResult() } };
    });
    const failoverRegion = jest.fn(async () => 'us-east-1');
    const config = { ...CONFIG, endpoint: custom, mrrConfig: { operations: ['confirmSignIn' as const], failoverRegion, routeRegion: () => 'us-west-2' } };

    const storage = memStore();
    await new CognitoAuth(config, storage).signIn({ username: 'bob', password: 'p', options: { authFlowType: 'USER_PASSWORD_AUTH' } });
    const err = await new CognitoAuth(config, storage).confirmSignIn({ challengeResponse: '123456' }).then(() => null, (e: unknown) => e);

    expect(urls[0]).toBe(custom('us-west-2'));
    expect(err).toBeInstanceOf(SignInRestartRequiredException);
    expect(failoverRegion).toHaveBeenCalledWith({ operation: 'confirmSignIn', primaryRegion: 'us-east-1', failedRegion: 'us-west-2', statusCode: 500 });
  });

  test.each([
    ['an empty string', '', 'endpoint must be a URL string or a function (region) => url'],
    ['a number', 42, 'endpoint must be a URL string or a function (region) => url'],
    ['a function that returns nothing', () => undefined, 'endpoint function must return a non-empty URL string for region us-east-1'],
  ])('an endpoint that is %s is rejected at construction', (_label, endpoint, message) => {
    expect(() => new CognitoAuth({ ...CONFIG, endpoint: endpoint as string }, memStore())).toThrow(message);
  });

  test.each([
    ['a plain HTTP string', 'http://cognito-idp.us-east-1.amazonaws.com'],
    ['a plain HTTP function result', () => 'http://proxy.example.com'],
    ['a string that is not a URL', 'cognito-idp.us-east-1.amazonaws.com'],
    ['another scheme', 'ftp://proxy.example.com'],
  ])('an endpoint that is %s is rejected at construction before any request', (_label, endpoint) => {
    const fetchMock = mockFetch({});
    expect(() => new CognitoAuth({ ...CONFIG, endpoint: endpoint as string }, memStore())).toThrow(/^endpoint must /);
    expect(fetchMock).not.toHaveBeenCalled();
  });

  test.each([
    'http://localhost:9229',
    'http://127.0.0.1:9229',
    'http://[::1]:9229',
  ])('a plain HTTP endpoint on loopback (%s) is accepted for local testing', async (endpoint) => {
    const { urls } = mockFetchRecordingUrls(() => ({ status: 200, body: { UserAttributes: [] } }));
    await new CognitoAuth({ ...CONFIG, endpoint }, signedInStore()).fetchUserAttributes();
    expect(urls).toEqual([endpoint]);
  });

  test('an endpoint function that returns plain HTTP for a routed region is rejected before that request', async () => {
    const fetchMock = mockFetch({});
    const auth = new CognitoAuth({
      ...CONFIG,
      endpoint: (region) => (region === 'us-east-1' ? 'https://proxy.example.com/us-east-1' : `http://proxy.example.com/${region}`),
      mrrConfig: { operations: ['fetchUserAttributes'], routeRegion: () => 'us-west-2', failoverRegion: () => 'us-east-1' },
    }, signedInStore());

    await expect(auth.fetchUserAttributes()).rejects.toThrow(/^endpoint must use https:\/\//);
    expect(fetchMock).not.toHaveBeenCalled();
  });

  test('a custom endpoint without mrrConfig still works', async () => {
    const { urls } = mockFetchRecordingUrls(() => ({ status: 200, body: { UserAttributes: [] } }));
    const auth = new CognitoAuth({ ...CONFIG, endpoint: 'https://proxy.example.com' }, signedInStore());

    await auth.fetchUserAttributes();

    expect(urls).toEqual(['https://proxy.example.com']);
  });

  test('mrrConfig without failoverRegion throws at construction', () => {
    expect(() => new CognitoAuth({ ...CONFIG, mrrConfig: { operations: [] } as never }, memStore())).toThrow();
  });

  test('routeRegion picks the region for each call, and no answer means the primary', async () => {
    const { urls } = mockFetchRecordingUrls(() => ({ status: 200, body: { UserAttributes: [] } }));
    let pick: string | undefined = 'us-west-2';
    const routeRegion = jest.fn(() => pick);
    const auth = new CognitoAuth({ ...CONFIG, mrrConfig: { operations: [], failoverRegion: () => 'us-east-1', routeRegion } }, signedInStore());

    await auth.fetchUserAttributes();
    pick = undefined;
    await auth.fetchUserAttributes();

    expect(urls).toEqual([WEST, EAST]);
    expect(routeRegion).toHaveBeenCalledWith({ operation: 'fetchUserAttributes', primaryRegion: 'us-east-1' });
  });

  test('routeRegion can round robin calls across regions', async () => {
    const { urls } = mockFetchRecordingUrls(() => ({ status: 200, body: { UserAttributes: [] } }));
    let n = 0;
    const routeRegion = () => (n++ % 2 === 0 ? 'us-east-1' : 'us-west-2');
    const auth = new CognitoAuth({ ...CONFIG, mrrConfig: { operations: [], failoverRegion: () => 'us-east-1', routeRegion } }, signedInStore());

    await auth.fetchUserAttributes();
    await auth.fetchUserAttributes();
    await auth.fetchUserAttributes();

    expect(urls).toEqual([EAST, WEST, EAST]);
  });

  test('signIn asks routeRegion once and keeps every step in that region', async () => {
    const { urls } = mockFetchRecordingUrls((_url, target) =>
      target === 'InitiateAuth' ? { status: 200, body: SRP_CHALLENGE } : { status: 200, body: { AuthenticationResult: tokenResult() } });
    let n = 0;
    const routeRegion = jest.fn(() => (n++ % 2 === 0 ? 'us-west-2' : 'us-east-1'));
    const auth = new CognitoAuth({ ...CONFIG, mrrConfig: { operations: [], failoverRegion: () => 'us-east-1', routeRegion } }, memStore());

    const out = await auth.signIn({ username: 'bob', password: 'myPassword' });

    expect(out.isSignedIn).toBe(true);
    expect(urls).toEqual([WEST, WEST]);
    expect(routeRegion).toHaveBeenCalledTimes(1);
    expect(routeRegion).toHaveBeenCalledWith({ operation: 'signIn', primaryRegion: 'us-east-1' });
  });

  test('confirmSignIn stays in the region the sign-in started in', async () => {
    const { urls } = mockFetchRecordingUrls((_url, target) =>
      target === 'InitiateAuth'
        ? { status: 200, body: { ChallengeName: 'SMS_MFA', Session: 'sess-1', ChallengeParameters: { USERNAME: 'bob' } } }
        : { status: 200, body: { AuthenticationResult: tokenResult() } });
    let region = 'us-west-2';
    const routeRegion = jest.fn(() => region);
    const auth = new CognitoAuth({ ...CONFIG, mrrConfig: { operations: [], failoverRegion: () => 'us-east-1', routeRegion } }, memStore());

    await auth.signIn({ username: 'bob', password: 'p', options: { authFlowType: 'USER_PASSWORD_AUTH' } });
    region = 'us-east-1';
    const done = await auth.confirmSignIn({ challengeResponse: '123456' });

    expect(done.isSignedIn).toBe(true);
    expect(urls).toEqual([WEST, WEST]);
    expect(routeRegion).toHaveBeenCalledTimes(1);
  });

  test('a 5xx in the routed region fails over with failedRegion set to that region', async () => {
    const { urls } = mockFetchRecordingUrls((url) => (url.startsWith(WEST) ? ERR500 : { status: 200, body: { UserAttributes: [] } }));
    const failoverRegion = jest.fn(async () => 'us-east-1');
    const auth = new CognitoAuth(
      { ...CONFIG, mrrConfig: { operations: ['fetchUserAttributes'], failoverRegion, routeRegion: () => 'us-west-2' } },
      signedInStore(),
    );

    await auth.fetchUserAttributes();

    expect(failoverRegion).toHaveBeenCalledWith({ operation: 'fetchUserAttributes', primaryRegion: 'us-east-1', failedRegion: 'us-west-2', statusCode: 500 });
    expect(urls[urls.length - 1]).toBe(EAST);
  });

  test('after a failed confirmSignIn the next signIn uses the failover region, then routeRegion again', async () => {
    let primaryDown = false;
    const { urls } = mockFetchRecordingUrls((url, target) => {
      if (url.startsWith(EAST) && primaryDown) return ERR500;
      if (target === 'InitiateAuth') return { status: 200, body: { ChallengeName: 'SMS_MFA', Session: 'sess-1', ChallengeParameters: { USERNAME: 'bob' } } };
      return { status: 200, body: { AuthenticationResult: tokenResult() } };
    });
    const routeRegion = jest.fn(() => 'us-east-1');
    const auth = new CognitoAuth({ ...CONFIG, mrrConfig: { operations: ['confirmSignIn'], failoverRegion: () => 'us-west-2', routeRegion } }, memStore());
    const signIn = () => auth.signIn({ username: 'bob', password: 'p', options: { authFlowType: 'USER_PASSWORD_AUTH' } });

    await signIn();
    primaryDown = true;
    await expect(auth.confirmSignIn({ challengeResponse: '123456' })).rejects.toBeInstanceOf(SignInRestartRequiredException);
    primaryDown = false;

    let before = urls.length;
    await signIn();
    expect(urls[before]).toBe(WEST);
    before = urls.length;
    await signIn();
    expect(urls[before]).toBe(EAST);
    expect(routeRegion).toHaveBeenCalledTimes(2);
  });

  test('the restart region survives a new request: the next signIn from a new forRequest instance uses it once', async () => {
    let primaryDown = false;
    const { urls } = mockFetchRecordingUrls((url, target) => {
      if (url.startsWith(EAST) && primaryDown) return ERR500;
      if (target === 'InitiateAuth') return { status: 200, body: { ChallengeName: 'SMS_MFA', Session: 'sess-1', ChallengeParameters: { USERNAME: 'bob' } } };
      return { status: 200, body: { AuthenticationResult: tokenResult() } };
    });
    const base = new CognitoAuth({ ...CONFIG, mrrConfig: { operations: ['confirmSignIn'], failoverRegion: () => 'us-west-2' } });
    const cookies = memStore();
    const signIn = () => base.forRequest(cookies).signIn({ username: 'bob', password: 'p', options: { authFlowType: 'USER_PASSWORD_AUTH' } });

    await signIn();
    primaryDown = true;
    await expect(base.forRequest(cookies).confirmSignIn({ challengeResponse: '123456' })).rejects.toBeInstanceOf(SignInRestartRequiredException);
    primaryDown = false;

    let before = urls.length;
    await signIn();
    expect(urls[before]).toBe(WEST);
    before = urls.length;
    await signIn();
    expect(urls[before]).toBe(EAST);
  });

  test('the restart region survives a page reload: a new instance on the same storage uses it once', async () => {
    let primaryDown = false;
    const { urls } = mockFetchRecordingUrls((url, target) => {
      if (url.startsWith(EAST) && primaryDown) return ERR500;
      if (target === 'InitiateAuth') return { status: 200, body: { ChallengeName: 'SMS_MFA', Session: 'sess-1', ChallengeParameters: { USERNAME: 'bob' } } };
      return { status: 200, body: { AuthenticationResult: tokenResult() } };
    });
    const config = { ...CONFIG, mrrConfig: { operations: ['confirmSignIn' as const], failoverRegion: () => 'us-west-2' } };
    const store = memStore();
    const first = new CognitoAuth(config, store);
    await first.signIn({ username: 'bob', password: 'p', options: { authFlowType: 'USER_PASSWORD_AUTH' } });
    primaryDown = true;
    await expect(first.confirmSignIn({ challengeResponse: '123456' })).rejects.toBeInstanceOf(SignInRestartRequiredException);
    primaryDown = false;

    const reloaded = new CognitoAuth(config, store);
    const before = urls.length;
    await reloaded.signIn({ username: 'bob', password: 'p', options: { authFlowType: 'USER_PASSWORD_AUTH' } });
    expect(urls[before]).toBe(WEST);
  });

  test('after a restart, confirmSignIn without a new signIn still reports no pending sign-in', async () => {
    mockFetchRecordingUrls((url, target) => {
      if (url.startsWith(EAST) && target === 'RespondToAuthChallenge') return ERR500;
      return { status: 200, body: { ChallengeName: 'SMS_MFA', Session: 'sess-1', ChallengeParameters: { USERNAME: 'bob' } } };
    });
    const base = new CognitoAuth({ ...CONFIG, mrrConfig: { operations: ['confirmSignIn'], failoverRegion: () => 'us-west-2' } });
    const cookies = memStore();
    await base.forRequest(cookies).signIn({ username: 'bob', password: 'p', options: { authFlowType: 'USER_PASSWORD_AUTH' } });
    await expect(base.forRequest(cookies).confirmSignIn({ challengeResponse: '123456' })).rejects.toBeInstanceOf(SignInRestartRequiredException);

    await expect(base.forRequest(cookies).confirmSignIn({ challengeResponse: '123456' })).rejects.toThrow('No pending sign-in challenge');
  });

  test('a routeRegion that is not a function throws at construction', () => {
    expect(() => new CognitoAuth({ ...CONFIG, mrrConfig: { operations: [], failoverRegion: () => 'us-west-2', routeRegion: 'us-west-2' } as never }, memStore()))
      .toThrow('routeRegion');
  });

  test('a restart-region record is not read as a pending sign-in', async () => {
    mockFetchRecordingUrls(() => ({ status: 200, body: {} }));
    const key = `CognitoSignInState.${CONFIG.clientId}`;
    const cookies = memStore({ [key]: JSON.stringify({ kind: 'restart', restartRegion: 'us-west-2', expiresAt: Date.now() + 60_000 }) });
    const base = new CognitoAuth({ ...CONFIG, mrrConfig: { operations: ['signIn'], failoverRegion: () => 'us-west-2' } });

    await expect(base.forRequest(cookies).confirmSignIn({ challengeResponse: '123456' })).rejects.toThrow('No pending sign-in challenge');
    expect(await cookies.getItem(key)).not.toBeNull();
  });

  test('a pending sign-in record is not read as a restart region', async () => {
    const { urls } = mockFetchRecordingUrls(() => ({ status: 200, body: { AuthenticationResult: tokenResult() } }));
    const key = `CognitoSignInState.${CONFIG.clientId}`;
    const cookies = memStore({ [key]: JSON.stringify({ kind: 'pending', username: 'bob', challengeName: 'SMS_MFA', session: 'sess-1', endpoint: WEST, expiresAt: Date.now() + 60_000 }) });
    const base = new CognitoAuth({ ...CONFIG, mrrConfig: { operations: ['signIn'], failoverRegion: () => 'us-west-2' } });

    await base.forRequest(cookies).signIn({ username: 'bob', password: 'p', options: { authFlowType: 'USER_PASSWORD_AUTH' } });
    expect(urls.every((u) => u.startsWith(EAST))).toBe(true);
  });
});

describe('CognitoAuth token claim decoding', () => {
  afterEach(() => { jest.restoreAllMocks(); });

  test('non-ASCII claims survive decoding', async () => {
    const now = Math.floor(Date.now() / 1000);
    const auth = new CognitoAuth(CONFIG, memStore({
      accessToken: makeJwt({ sub: 'sub-1', username: 'josé', exp: now + 3600, iat: now }),
      idToken: makeJwt({ sub: 'sub-1', 'cognito:username': 'josé', iat: now, exp: now + 3600 }),
      refreshToken: 'r0',
      clockDrift: '0',
    }));

    const user = await auth.getCurrentUser();
    expect(user.username).toBe('josé');
  });

  test('a refresh rejected with NotAuthorizedException reads as signed out', async () => {
    const now = Math.floor(Date.now() / 1000);
    mockFetch({ GetTokensFromRefreshToken: () => { throw new NotAuthorizedException('Refresh Token has expired'); } });
    const auth = new CognitoAuth(CONFIG, memStore({
      accessToken: makeJwt({ sub: 'sub-1', username: 'bob', exp: now - 10, iat: now - 3610 }),
      idToken: makeJwt({ iat: now - 3610, exp: now - 10 }),
      refreshToken: 'r0',
      clockDrift: '0',
    }));

    const events: AuthEvent[] = [];
    auth.listen((e) => events.push(e));
    await expect(auth.fetchAuthSession()).resolves.toEqual({ tokens: undefined });
    expect(events).toEqual([{ event: 'tokenRefresh_failure', data: { error: expect.any(NotAuthorizedException) } }]);
  });
});

describe('CognitoAuth sign-out revocation', () => {
  afterEach(() => { jest.restoreAllMocks(); });

  function revocableStore(): StorageAdapter {
    const now = Math.floor(Date.now() / 1000);
    return memStore({
      idToken: makeJwt({ iat: now, exp: now + 3600 }),
      accessToken: makeJwt({ sub: 'user-1', username: 'bob', origin_jti: 'origin-1', iat: now, exp: now + 3600 }),
      refreshToken: 'refresh-1',
      clockDrift: '0',
    });
  }

  function recordingFetch(statusFor: (target: string) => number): { target: string; body: Record<string, unknown> }[] {
    const calls: { target: string; body: Record<string, unknown> }[] = [];
    (global as unknown as { fetch: unknown }).fetch = jest.fn(async (_url: string, init: RequestInit) => {
      const target = (init.headers as Record<string, string>)['X-Amz-Target'].split('.')[1];
      calls.push({ target, body: JSON.parse(init.body as string) as Record<string, unknown> });
      const status = statusFor(target);
      return fakeResponse(status, status === 200 ? {} : { __type: 'InternalErrorException', message: 'down' });
    });
    return calls;
  }

  test('signOut revokes the refresh token when the session is revocable', async () => {
    const calls = recordingFetch(() => 200);
    const store = revocableStore();
    await new CognitoAuth(CONFIG, store, false).signOut();
    expect(calls).toEqual([{ target: 'RevokeToken', body: { Token: 'refresh-1', ClientId: 'client1' } }]);
    expect(await store.getItem('refreshToken')).toBeNull();
  });

  test('signOut makes no network call when the session is not revocable', async () => {
    const calls = recordingFetch(() => 200);
    await new CognitoAuth(CONFIG, signedInStore(), false).signOut();
    expect(calls).toEqual([]);
  });

  test('a failed revocation does not fail sign-out and is attempted once', async () => {
    const calls = recordingFetch(() => 500);
    const auth = new CognitoAuth(CONFIG, revocableStore(), false);
    const events: string[] = [];
    auth.listen(({ event }) => events.push(event));
    await expect(auth.signOut()).resolves.toBeUndefined();
    expect(calls).toHaveLength(1);
    expect(events).toEqual(['signedOut']);
  });

  test('a successful global sign-out does not also revoke', async () => {
    const calls = recordingFetch(() => 200);
    await new CognitoAuth(CONFIG, revocableStore(), false).signOut({ global: true });
    expect(calls.map((c) => c.target)).toEqual(['GlobalSignOut']);
  });

  test('a failed global sign-out still signs out locally, announces it and revokes, without throwing', async () => {
    const calls = recordingFetch((target) => (target === 'GlobalSignOut' ? 500 : 200));
    const broadcast = jest.fn<(event: TokenEvent) => void>();
    const bus = { start: () => undefined, broadcast, stop: () => undefined } as CrossTabSyncAdapter;
    const store = revocableStore();
    const auth = new CognitoAuth(CONFIG, store, bus);
    const events: string[] = [];
    auth.listen(({ event }) => events.push(event));

    await expect(auth.signOut({ global: true })).resolves.toBeUndefined();

    expect(await store.getItem('accessToken')).toBeNull();
    expect(events).toEqual(['signedOut']);
    expect(broadcast).toHaveBeenCalledWith(expect.objectContaining({ type: 'SIGN_OUT', clientId: 'client1' }));
    expect(calls.at(-1)).toEqual({ target: 'RevokeToken', body: { Token: 'refresh-1', ClientId: 'client1' } });
  });
});

describe('CognitoAuth storage keys', () => {
  afterEach(() => { jest.restoreAllMocks(); });

  test('sign-in writes the keys amazon-cognito-identity-js v6 and Amplify use', async () => {
    const result = sessionTokens();
    mockFetch({ InitiateAuth: () => ({ AuthenticationResult: result }) });
    const store = keyedStore();
    const auth = new CognitoAuth({ ...CONFIG, tokenStorage: store }, undefined, false);

    await auth.signIn({ username: 'bob', password: 'p', options: { authFlowType: 'USER_PASSWORD_AUTH' } });

    expect(Object.fromEntries(store.data)).toEqual({
      [`${KEY_PREFIX}.LastAuthUser`]: 'bob',
      [`${KEY_PREFIX}.bob.accessToken`]: result.AccessToken,
      [`${KEY_PREFIX}.bob.idToken`]: result.IdToken,
      [`${KEY_PREFIX}.bob.refreshToken`]: 'refresh-1',
      [`${KEY_PREFIX}.bob.clockDrift`]: expect.stringMatching(/^-?\d+$/),
      [`${KEY_PREFIX}.bob.clockDriftUnit`]: 'ms',
      [`${KEY_PREFIX}.bob.signInDetails`]: JSON.stringify({ loginId: 'bob', authFlowType: 'USER_PASSWORD_AUTH' }),
    });
  });

  test('a session written by v6 is picked up without signing in again', async () => {
    const result = sessionTokens('bob', 'sub-9');
    const store = keyedStore({
      [`${KEY_PREFIX}.LastAuthUser`]: 'bob',
      [`${KEY_PREFIX}.bob.accessToken`]: result.AccessToken,
      [`${KEY_PREFIX}.bob.idToken`]: result.IdToken,
      [`${KEY_PREFIX}.bob.refreshToken`]: 'refresh-1',
      [`${KEY_PREFIX}.bob.clockDrift`]: '0',
    });
    const fetchMock = mockFetch({});
    const auth = new CognitoAuth({ ...CONFIG, tokenStorage: store }, undefined, false);

    const user = await auth.getCurrentUser();

    expect(user).toEqual({ username: 'bob', userId: 'sub-9' });
    expect(fetchMock).not.toHaveBeenCalled();
  });

  test('signOut removes every session key including LastAuthUser and leaves other keys alone', async () => {
    const result = sessionTokens();
    mockFetch({ InitiateAuth: () => ({ AuthenticationResult: result }), RevokeToken: () => ({}) });
    const store = keyedStore({ unrelated: 'keep', [`${KEY_PREFIX}.bob.deviceKey`]: 'device-1' });
    const auth = new CognitoAuth({ ...CONFIG, tokenStorage: store }, undefined, false);
    await auth.signIn({ username: 'bob', password: 'p', options: { authFlowType: 'USER_PASSWORD_AUTH' } });

    await auth.signOut();

    expect(Object.fromEntries(store.data)).toEqual({ unrelated: 'keep', [`${KEY_PREFIX}.bob.deviceKey`]: 'device-1' });
  });

  test('SRP sign-in keys the session by USER_ID_FOR_SRP, the user\'s real username', async () => {
    const result = sessionTokens('6a1b-uuid');
    mockFetch({
      InitiateAuth: () => ({ ChallengeName: 'PASSWORD_VERIFIER', ChallengeParameters: { USER_ID_FOR_SRP: '6a1b-uuid', SRP_B: 'abc123def456', SALT: 'deadbeef', SECRET_BLOCK: 'c2VjcmV0' } }),
      RespondToAuthChallenge: () => ({ AuthenticationResult: result }),
    });
    const store = keyedStore();
    const auth = new CognitoAuth({ ...CONFIG, tokenStorage: store }, undefined, false);

    await auth.signIn({ username: 'bob@example.com', password: 'p' });

    expect(store.data.get(`${KEY_PREFIX}.LastAuthUser`)).toBe('6a1b-uuid');
    expect(store.data.get(`${KEY_PREFIX}.6a1b-uuid.accessToken`)).toBe(result.AccessToken);
    expect(JSON.parse(store.data.get(`${KEY_PREFIX}.6a1b-uuid.signInDetails`)!)).toEqual({ loginId: 'bob@example.com', authFlowType: 'USER_SRP_AUTH' });
  });

  test('a refresh keeps signInDetails and LastAuthUser', async () => {
    const now = Math.floor(Date.now() / 1000);
    const store = keyedStore({
      [`${KEY_PREFIX}.LastAuthUser`]: 'bob',
      [`${KEY_PREFIX}.bob.accessToken`]: makeJwt({ sub: 'sub-1', iat: now, exp: now + 10 }),
      [`${KEY_PREFIX}.bob.idToken`]: makeJwt({ sub: 'sub-1', 'cognito:username': 'bob', iat: now, exp: now + 10 }),
      [`${KEY_PREFIX}.bob.refreshToken`]: 'refresh-1',
      [`${KEY_PREFIX}.bob.signInDetails`]: '{"loginId":"bob","authFlowType":"USER_AUTH"}',
    });
    mockFetch({ GetTokensFromRefreshToken: () => ({ AuthenticationResult: { AccessToken: makeJwt({ sub: 'sub-1', iat: now, exp: now + 3600 }) } }) });
    const auth = new CognitoAuth({ ...CONFIG, tokenStorage: store }, undefined, false);

    await auth.fetchAuthSession();

    expect(store.data.get(`${KEY_PREFIX}.LastAuthUser`)).toBe('bob');
    expect(store.data.get(`${KEY_PREFIX}.bob.signInDetails`)).toBe('{"loginId":"bob","authFlowType":"USER_AUTH"}');
    expect((await auth.getCurrentUser()).signInDetails).toEqual({ loginId: 'bob', authFlowType: 'USER_AUTH' });
  });
});

describe('CognitoAuth configuration', () => {
  afterEach(() => { jest.restoreAllMocks(); });

  test('the fetch option carries every request, and the global fetch is never called', async () => {
    const globalFetch = mockFetch({});
    const targets: string[] = [];
    const customFetch = jest.fn(async (_url: string, init: RequestInit) => {
      const target = (init.headers as Record<string, string>)['X-Amz-Target'].split('.')[1];
      targets.push(target);
      const json = target === 'InitiateAuth' ? { AuthenticationResult: sessionTokens() }
        : target === 'GetUser' ? { Username: 'bob', UserAttributes: [{ Name: 'email', Value: 'b@x.com' }] }
          : {};
      return fakeResponse(200, json);
    });
    const auth = new CognitoAuth({ ...CONFIG, endpoint: 'https://api.example.com/cognito', fetch: customFetch }, memStore(), false);

    await auth.signIn({ username: 'bob', password: 'pw', options: { authFlowType: 'USER_PASSWORD_AUTH' } });
    await auth.fetchUserAttributes();
    await auth.updateMFAPreference({ totp: 'ENABLED' });
    await auth.signOut();

    expect(targets).toEqual(['InitiateAuth', 'GetUser', 'SetUserMFAPreference', 'RevokeToken']);
    expect(customFetch.mock.calls.map((call) => call[0])).toEqual(Array(4).fill('https://api.example.com/cognito'));
    expect(globalFetch).not.toHaveBeenCalled();
  });

  test.each([
    ['eu-west-2_abc', undefined, 'https://cognito-idp.eu-west-2.amazonaws.com'],
    ['eu-west-2_abc', 'us-east-1', 'https://cognito-idp.us-east-1.amazonaws.com'],
  ])('user pool %s with region %p sends requests to %s', async (userPoolId, region, url) => {
    const fetchMock = mockFetch({ ForgotPassword: () => ({}) });
    await new CognitoAuth({ userPoolId, clientId: 'c', region }, keyedStore(), false).resetPassword({ username: 'bob' });
    expect(sentBodies(fetchMock)[0].url).toBe(url);
  });

  test.each(['nounderscore', '_abc'])('a user pool ID like %p is rejected', (userPoolId) => {
    expect(() => new CognitoAuth({ userPoolId, clientId: 'c' })).toThrow(InvalidUserPoolIdException);
  });

  test.each([
    ['a missing client ID', 'AuthUserPoolException', 'Pass both userPoolId and clientId', () => new CognitoAuth({ ...CONFIG, clientId: '' }, memStore())],
    ['a user pool ID without a region', 'InvalidUserPoolId', 'region prefix', () => new CognitoAuth({ userPoolId: 'nounderscore', clientId: 'c' }, memStore())],
    ['a client secret in the browser config', 'ConfigurationException', 'createCognitoServerAuth', () => new CognitoAuth({ ...CONFIG, clientSecret: 's' } as CognitoAuthConfig, memStore())],
    ['a plain HTTP endpoint', 'ConfigurationException', 'Use an https:// URL', () => new CognitoAuth({ ...CONFIG, endpoint: 'http://example.com' }, memStore())],
    ['a fetch option that is not a function', 'ConfigurationException', 'same signature as fetch', () => new CognitoAuth({ ...CONFIG, fetch: 'include' } as unknown as CognitoAuthConfig, memStore())],
    ['a string endpoint with mrrConfig', 'ConfigurationException', 'Pass endpoint as a function', () => new CognitoAuth({ ...CONFIG, endpoint: 'https://proxy.example.com', mrrConfig: { operations: [], failoverRegion: () => 'us-west-2' } }, memStore())],
    ['confirmSignIn before signIn', 'SignInException', 'Call signIn first', () => new CognitoAuth(CONFIG, memStore(), false).confirmSignIn({ challengeResponse: '123456' })],
    ['an SRP sign-in without a password', 'EmptySignInPassword', "preferredChallenge such as 'EMAIL_OTP'", () => new CognitoAuth(CONFIG, memStore(), false).signIn({ username: 'bob' })],
    ['fetchUserAttributes while signed out', 'UserUnAuthenticatedException', 'Sign in before calling this API again.', () => new CognitoAuth(CONFIG, memStore(), false).fetchUserAttributes()],
    ['decodeJWT of a string that is not a JWT', 'InvalidTokenException', 'tokens.accessToken.toString()', () => decodeJWT('not-a-jwt')],
    ['MFA setup with no method that can be set up during sign-in', 'SignInException', 'Allow TOTP or email MFA', () => {
      (global as unknown as { fetch: unknown }).fetch = jest.fn(async () => new Response(JSON.stringify({ ChallengeName: 'MFA_SETUP', Session: 's', ChallengeParameters: { USERNAME: 'bob', MFAS_CAN_SETUP: '["SMS_MFA"]' } }), { status: 200 }));
      return new CognitoAuth(CONFIG, memStore(), false).signIn({ username: 'bob', password: 'pw', options: { authFlowType: 'USER_PASSWORD_AUTH' } });
    }],
  ])('%s throws a CognitoAuthError named %s that says how to fix it', async (_label, name, suggestion, run: () => unknown) => {
    const error = await Promise.resolve().then(run).then(() => undefined, (err: unknown) => err);
    expect(error).toBeInstanceOf(CognitoAuthError);
    expect(error).toMatchObject({ name, recoverySuggestion: expect.stringContaining(suggestion) });
  });
});

describe('CognitoAuth sign-in steps from Cognito errors', () => {
  const SRP_CHALLENGE = { ChallengeName: 'PASSWORD_VERIFIER', ChallengeParameters: { USERNAME: 'bob', SRP_B: 'abc123def456', SALT: 'deadbeef', SECRET_BLOCK: 'c2VjcmV0' } };

  // Answers each operation with its handler's body, or with a Cognito 400 when the handler returns an error type string.
  function cognito(handlers: Record<string, () => unknown>) {
    (global as unknown as { fetch: unknown }).fetch = jest.fn(async (_url: string, init: RequestInit) => {
      const target = (init.headers as Record<string, string>)['X-Amz-Target'].split('.')[1];
      const out = handlers[target]();
      return typeof out === 'string' ? fakeResponse(400, { __type: out, message: 'from Cognito' }) : fakeResponse(200, out);
    });
  }

  test.each([
    ['UserNotConfirmedException', 'CONFIRM_SIGN_UP', 'SRP', 'RespondToAuthChallenge'],
    ['PasswordResetRequiredException', 'RESET_PASSWORD', 'SRP', 'RespondToAuthChallenge'],
    ['UserNotConfirmedException', 'CONFIRM_SIGN_UP', 'USER_PASSWORD_AUTH', 'InitiateAuth'],
    ['PasswordResetRequiredException', 'RESET_PASSWORD', 'USER_PASSWORD_AUTH', 'InitiateAuth'],
  ] as const)('signIn turns %s into the %s step (%s, failing at %s)', async (errorType, signInStep, flow, failingOperation) => {
    cognito({
      InitiateAuth: () => (failingOperation === 'InitiateAuth' ? errorType : SRP_CHALLENGE),
      RespondToAuthChallenge: () => errorType,
    });
    const store = memStore();
    const auth = new CognitoAuth(CONFIG, store, false);

    const out = await auth.signIn({
      username: 'bob',
      password: 'myPassword',
      ...(flow === 'USER_PASSWORD_AUTH' ? { options: { authFlowType: 'USER_PASSWORD_AUTH' } } : {}),
    });

    expect(out).toEqual({ isSignedIn: false, nextStep: { signInStep } });
    expect(await store.getItem('accessToken')).toBeNull();
    await expect(auth.confirmSignIn({ challengeResponse: 'anything' })).rejects.toThrow('No pending sign-in challenge');
  });

  test.each([
    ['UserNotConfirmedException', 'CONFIRM_SIGN_UP'],
    ['PasswordResetRequiredException', 'RESET_PASSWORD'],
  ] as const)('confirmSignIn turns %s into the %s step and ends the pending sign-in', async (errorType, signInStep) => {
    cognito({
      InitiateAuth: () => ({ ChallengeName: 'CUSTOM_CHALLENGE', Session: 'session-1', ChallengeParameters: { USERNAME: 'bob' } }),
      RespondToAuthChallenge: () => errorType,
    });
    const auth = new CognitoAuth(CONFIG, memStore(), false);
    await auth.signIn({ username: 'bob', options: { authFlowType: 'CUSTOM_WITHOUT_SRP' } });

    await expect(auth.confirmSignIn({ challengeResponse: 'answer' })).resolves.toEqual({ isSignedIn: false, nextStep: { signInStep } });
    await expect(auth.confirmSignIn({ challengeResponse: 'answer' })).rejects.toThrow('No pending sign-in challenge');
  });

  test('other sign-in errors are still thrown', async () => {
    cognito({ InitiateAuth: () => SRP_CHALLENGE, RespondToAuthChallenge: () => 'NotAuthorizedException' });
    const auth = new CognitoAuth(CONFIG, memStore(), false);
    await expect(auth.signIn({ username: 'bob', password: 'wrong' })).rejects.toMatchObject({ name: 'NotAuthorizedException' });
  });
});
