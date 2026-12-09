import { CookieStorageAdapter, createCognitoServerAuth } from '../src/server/index';
import { randomBytes } from 'node:crypto';
import { integEnv } from './support/env';

const env = integEnv();
const base = { userPoolId: env.userPoolId, region: env.region };

if (!env.secretClientId || !env.clientSecret) {
  throw new Error(
    'E2E_SECRET_CLIENT and E2E_SECRET are required. The server entry supports both '
    + 'public and confidential clients, and skipping the confidential half would hide '
    + 'the secret hash path entirely.',
  );
}

const publicConfig = { ...base, clientId: env.clientId };
const secretConfig = { ...base, clientId: env.secretClientId, clientSecret: env.clientSecret };

const cookieHeader = (storage: CookieStorageAdapter): string =>
  storage.getSetCookieHeaders().map((header) => header.split(';')[0]).join('; ');

const names = (storage: CookieStorageAdapter): string[] =>
  storage.getSetCookieHeaders().map((header) => header.split('=')[0]);

describe('the server entry against a real user pool', () => {
  test('a public client signs in and writes its session to cookies', async () => {
    const storage = new CookieStorageAdapter(env.clientId);
    const auth = createCognitoServerAuth(publicConfig).forRequest(storage);

    const out = await auth.signIn({ username: env.username, password: env.password });
    expect(out.isSignedIn).toBe(true);

    expect(names(storage)).toEqual(expect.arrayContaining([
      `CognitoAuth.${env.clientId}.accessToken`,
      `CognitoAuth.${env.clientId}.idToken`,
      `CognitoAuth.${env.clientId}.refreshToken`,
    ]));
    for (const header of storage.getSetCookieHeaders()) {
      expect(header).toContain('HttpOnly');
      expect(header).toContain('Secure');
      expect(header).toContain('SameSite=Lax');
    }
  });

  test('a later request reads the session back out of those cookies', async () => {
    const first = new CookieStorageAdapter(env.clientId);
    const shared = createCognitoServerAuth(publicConfig);
    await shared.forRequest(first).signIn({ username: env.username, password: env.password });

    // A second request carrying only what the browser would send back.
    const second = new CookieStorageAdapter(env.clientId);
    second.loadFromRequest(cookieHeader(first));

    const { tokens } = await shared.forRequest(second).fetchAuthSession();
    expect(tokens).toBeDefined();
    const user = await shared.forRequest(second).getCurrentUser();
    expect(user.username).toBe(env.username);
  });

  test('real tokens fit in one cookie each, so chunking stays a safety net', async () => {
    const storage = new CookieStorageAdapter(env.clientId);
    await createCognitoServerAuth(publicConfig).forRequest(storage).signIn({
      username: env.username,
      password: env.password,
    });

    // Documents the real sizes against the 4096 byte per-cookie browser limit.
    // A pool with many groups or custom claims can exceed it, which is what the
    // chunking in CookieStorageAdapter exists for.
    for (const header of storage.getSetCookieHeaders()) {
      expect(header.split(';')[0].length).toBeLessThan(4096);
      expect(header.split('=')[0]).not.toMatch(/\.\d+$/);
    }
  });

  test('a confidential client signs in with the secret hash', async () => {
    const storage = new CookieStorageAdapter(env.secretClientId!);
    const auth = createCognitoServerAuth(secretConfig).forRequest(storage);

    const out = await auth.signIn({ username: env.username, password: env.password });

    expect(out.isSignedIn).toBe(true);
    expect(await storage.getItem('refreshToken')).toBeTruthy();
  });

  test('a confidential client refreshes with the client secret', async () => {
    const storage = new CookieStorageAdapter(env.secretClientId!);
    const shared = createCognitoServerAuth({ ...secretConfig, tokenRefreshThreshold: 86400 });
    await shared.forRequest(storage).signIn({ username: env.username, password: env.password });

    const before = await storage.getItem('accessToken');
    const { tokens } = await shared.forRequest(storage).fetchAuthSession();

    expect(tokens!.accessToken.toString()).not.toBe(before);
    // Cognito rejects a refresh without the right client secret, so a new token
    // that GetUser accepts is the proof the secret was sent.
    await expect(shared.forRequest(storage).fetchUserAttributes()).resolves.toBeDefined();
  });

  test('a confidential client can take its secret from a function', async () => {
    const storage = new CookieStorageAdapter(env.secretClientId!);
    let calls = 0;
    const shared = createCognitoServerAuth({
      ...secretConfig,
      clientSecret: async () => { calls += 1; return env.clientSecret!; },
    });
    await shared.forRequest(storage).signIn({ username: env.username, password: env.password });
    const before = await storage.getItem('accessToken');

    const { tokens } = await shared.forRequest(storage).fetchAuthSession({ forceRefresh: true });

    expect(tokens!.accessToken.toString()).not.toBe(before);
    expect(calls).toBeGreaterThanOrEqual(2);
  });

  test('a shared instance refuses to act until forRequest gives it storage', async () => {
    const shared = createCognitoServerAuth(publicConfig);

    await expect(shared.signIn({ username: env.username, password: env.password }))
      .rejects.toThrow('forRequest');
    await expect(shared.fetchAuthSession()).rejects.toThrow('forRequest');
  });

  test('two requests on one shared instance do not see each other', async () => {
    const shared = createCognitoServerAuth(publicConfig);
    const signedIn = new CookieStorageAdapter(env.clientId);
    const anonymous = new CookieStorageAdapter(env.clientId);

    await shared.forRequest(signedIn).signIn({ username: env.username, password: env.password });

    expect(await signedIn.getItem('accessToken')).toBeTruthy();
    const other = await shared.forRequest(anonymous).fetchAuthSession();
    expect(other.tokens).toBeUndefined();
  });

  test('a tampered access token cookie reads as no session', async () => {
    const storage = new CookieStorageAdapter(env.clientId);
    await createCognitoServerAuth(publicConfig).forRequest(storage).signIn({ username: env.username, password: env.password });

    const issued = await storage.getItem('accessToken');
    const [header, payload, signature] = issued!.split('.');

    const forged = new CookieStorageAdapter(env.clientId);
    await forged.setItem('idToken', (await storage.getItem('idToken'))!);
    await forged.setItem('accessToken', `${header}.${payload}.${signature.slice(0, -4)}AAAA`);

    const { tokens } = await createCognitoServerAuth(publicConfig).forRequest(forged).fetchAuthSession();
    expect(tokens).toBeUndefined();
  });

  test('the server ignores a forged clock drift and judges expiry by its own clock', async () => {
    const signedIn = new CookieStorageAdapter(env.clientId);
    await createCognitoServerAuth(publicConfig).forRequest(signedIn).signIn({ username: env.username, password: env.password });
    const issued = await signedIn.getItem('accessToken');

    const next = new CookieStorageAdapter(env.clientId);
    next.loadFromRequest(`${cookieHeader(signedIn)}; CognitoAuth.${env.clientId}.clockDrift=86400000; CognitoAuth.${env.clientId}.clockDriftUnit=ms`);
    const { tokens } = await createCognitoServerAuth(publicConfig).forRequest(next).fetchAuthSession();

    expect(tokens?.accessToken.toString()).toBe(issued);
  });

  test('a confidential client revokes its refresh token on sign-out', async () => {
    const storage = new CookieStorageAdapter(env.secretClientId!);
    const shared = createCognitoServerAuth(secretConfig);
    await shared.forRequest(storage).signIn({ username: env.username, password: env.password });

    const tokens = {
      idToken: await storage.getItem('idToken'),
      accessToken: await storage.getItem('accessToken'),
      refreshToken: await storage.getItem('refreshToken'),
    };
    await shared.forRequest(storage).signOut();

    const replay = new CookieStorageAdapter(env.secretClientId!);
    await replay.setItem('idToken', tokens.idToken!);
    await replay.setItem('accessToken', tokens.accessToken!);
    await replay.setItem('refreshToken', tokens.refreshToken!);

    const revoked = createCognitoServerAuth({ ...secretConfig, refreshStrategy: 'strict', tokenRefreshThreshold: 86400 }).forRequest(replay);
    const failures: (string | undefined)[] = [];
    revoked.listen((e) => { if (e.event === 'tokenRefresh_failure') failures.push(e.data.error?.name); });
    await expect(revoked.fetchAuthSession()).resolves.toEqual({ tokens: undefined });
    expect(failures).toEqual(['NotAuthorizedException']);
    expect(await replay.getItem('refreshToken')).toBeNull();
  });

  test('signing out expires every cookie the browser holds', async () => {
    const storage = new CookieStorageAdapter(env.clientId);
    const shared = createCognitoServerAuth(publicConfig);
    await shared.forRequest(storage).signIn({ username: env.username, password: env.password });

    const next = new CookieStorageAdapter(env.clientId);
    next.loadFromRequest(cookieHeader(storage));
    await shared.forRequest(next).signOut();

    const expiring = next.getSetCookieHeaders();
    expect(expiring.length).toBeGreaterThan(0);
    for (const header of expiring) expect(header).toContain('Max-Age=0');
    expect(await next.getItem('accessToken')).toBeNull();
  });

  test('a wrong client secret fails the refresh but keeps the session for the right one', async () => {
    const storage = new CookieStorageAdapter(env.secretClientId!);
    await createCognitoServerAuth(secretConfig).forRequest(storage).signIn({ username: env.username, password: env.password });
    const refreshToken = await storage.getItem('refreshToken');

    const misconfigured = createCognitoServerAuth({ ...secretConfig, clientSecret: 'not-the-client-secret' }).forRequest(storage);
    await expect(misconfigured.fetchAuthSession({ forceRefresh: true })).rejects.toThrow(/Unable to verify secret hash/);

    expect(await storage.getItem('refreshToken')).toBe(refreshToken);
    const { tokens } = await createCognitoServerAuth(secretConfig).forRequest(storage).fetchAuthSession({ forceRefresh: true });
    expect(tokens?.accessToken.payload['username']).toBe(env.username);
  });

  test('auto sign-in with USER_AUTH finishes in a later request without the password', async () => {
    const jar = new Map<string, string>();
    const request = (): CookieStorageAdapter => {
      const storage = new CookieStorageAdapter(env.clientId);
      storage.loadFromRequest([...jar].map(([name, value]) => `${name}=${value}`).join('; '));
      return storage;
    };
    const respond = (storage: CookieStorageAdapter): void => {
      for (const header of storage.getSetCookieHeaders()) {
        const pair = header.split(';')[0];
        const name = pair.slice(0, pair.indexOf('='));
        if (header.includes('Max-Age=0')) jar.delete(name);
        else jar.set(name, pair.slice(name.length + 1));
      }
    };
    const shared = createCognitoServerAuth(publicConfig);
    const username = `v10-sdk-integ-srvauto-${randomBytes(4).toString('hex')}`;
    const password = `Integ_${randomBytes(12).toString('base64url')}_1aA`;

    const first = request();
    const signUp = await shared.forRequest(first).signUp({
      username,
      password,
      options: { userAttributes: { email: `${username}@example.com` }, autoSignIn: { authFlowType: 'USER_AUTH' } },
    });
    respond(first);
    expect(signUp.nextStep.signUpStep).toBe('COMPLETE_AUTO_SIGN_IN');
    expect([...jar.values()].map(decodeURIComponent).join(' ')).not.toContain(password);

    const second = request();
    const signedIn = await shared.forRequest(second).autoSignIn();
    respond(second);
    expect(signedIn).toEqual({ isSignedIn: true, nextStep: { signInStep: 'DONE' } });

    const third = request();
    expect((await shared.forRequest(third).getCurrentUser()).username).toBe(username);
    await shared.forRequest(third).deleteUser();
  }, 60000);
});
