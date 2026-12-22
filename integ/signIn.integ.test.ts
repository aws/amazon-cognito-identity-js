import { jest } from '@jest/globals';
import { CognitoAuth } from '../src/auth';
import { NotAuthorizedException, UserAlreadyAuthenticatedException } from '../src/types';
import { integEnv, memStore } from './support/env';
import { createTestUser } from './support/users';

const env = integEnv();
const config = { userPoolId: env.userPoolId, clientId: env.clientId, region: env.region };

describe('sign-in against a real user pool', () => {
  test('SRP sign-in completes and issues a usable session', async () => {
    const storage = memStore();
    const auth = new CognitoAuth(config, storage);

    const out = await auth.signIn({ username: env.username, password: env.password });
    expect(out.isSignedIn).toBe(true);
    expect(out.nextStep.signInStep).toBe('DONE');

    const { tokens } = await auth.fetchAuthSession();
    expect(tokens).toBeDefined();
    expect(tokens!.accessToken.toString()).toMatch(/^[\w-]+\.[\w-]+\.[\w-]+$/);
    expect((await storage.getItem('refreshToken'))?.length).toBeGreaterThan(0);
    expect(tokens!.accessToken.payload.exp! * 1000).toBeGreaterThan(Date.now());
  });

  test('Cognito accepts the threat protection data the SDK attaches to sign-in', async () => {
    const getData = jest.fn(() => Buffer.from('integ-context-data').toString('base64'));
    (globalThis as { window?: unknown }).window = { AmazonCognitoAdvancedSecurityData: { getData } };
    try {
      const auth = new CognitoAuth(config, memStore(), false);

      const out = await auth.signIn({ username: env.username, password: env.password, options: { authFlowType: 'USER_PASSWORD_AUTH' } });

      expect(out).toEqual({ isSignedIn: true, nextStep: { signInStep: 'DONE' } });
      expect(getData).toHaveBeenCalledWith(env.username, env.userPoolId, env.clientId);
    } finally {
      delete (globalThis as { window?: unknown }).window;
    }
  });

  test('sign-in works through the fetch option', async () => {
    const operations: string[] = [];
    const auth = new CognitoAuth({
      ...config,
      fetch: (url, init) => {
        operations.push((init.headers as Record<string, string>)['X-Amz-Target'].split('.')[1]);
        return fetch(url, init);
      },
    }, memStore(), false);

    const out = await auth.signIn({ username: env.username, password: env.password });

    expect(out).toEqual({ isSignedIn: true, nextStep: { signInStep: 'DONE' } });
    expect(operations).toEqual(['InitiateAuth', 'RespondToAuthChallenge']);
  });

  test('the access token is issued for this pool and client', async () => {
    const auth = new CognitoAuth(config, memStore());
    await auth.signIn({ username: env.username, password: env.password });

    const { tokens } = await auth.fetchAuthSession();
    const access = tokens!.accessToken.payload;

    expect(access['client_id']).toBe(env.clientId);
    expect(access['token_use']).toBe('access');
    expect(String(access['iss'])).toContain(env.userPoolId);
    expect(tokens!.idToken!.payload['token_use']).toBe('id');
  });

  test('USER_PASSWORD_AUTH reaches the same result as SRP', async () => {
    const auth = new CognitoAuth(config, memStore());

    const out = await auth.signIn({
      username: env.username,
      password: env.password,
      options: { authFlowType: 'USER_PASSWORD_AUTH' },
    });

    expect(out.isSignedIn).toBe(true);
  });

  test('getCurrentUser reports the signed-in user', async () => {
    const auth = new CognitoAuth(config, memStore());
    await auth.signIn({ username: env.username, password: env.password });

    const user = await auth.getCurrentUser();
    expect(user.username).toBe(env.username);
    expect(user.userId).toBeTruthy();
  });

  test('a refresh issues a new access token that the service still accepts', async () => {
    // A threshold this large makes every fetchAuthSession refresh, which is the
    // only way to exercise the refresh path without waiting an hour.
    const auth = new CognitoAuth({ ...config, tokenRefreshThreshold: 86400 }, memStore());
    await auth.signIn({ username: env.username, password: env.password });

    const first = await auth.fetchAuthSession();
    const second = await auth.fetchAuthSession();

    expect(second.tokens!.accessToken.toString()).not.toBe(first.tokens!.accessToken.toString());
    // Proof the refreshed token works rather than merely parsing: this call is
    // rejected by Cognito if the token is not valid.
    await expect(auth.fetchUserAttributes()).resolves.toBeDefined();
  });

  test('with tokenStorage and no region, the session lands under the v6 and Amplify keys', async () => {
    const backing = memStore();
    const auth = new CognitoAuth({ userPoolId: env.userPoolId, clientId: env.clientId, tokenStorage: backing });
    await auth.signIn({ username: env.username, password: env.password });

    const prefix = `CognitoIdentityServiceProvider.${env.clientId}`;
    const lastAuthUser = await backing.getItem(`${prefix}.LastAuthUser`);
    expect(lastAuthUser).toBe(env.username);
    expect(await backing.getItem(`${prefix}.${lastAuthUser}.accessToken`)).toMatch(/^[\w-]+\.[\w-]+\.[\w-]+$/);
    expect((await backing.getItem(`${prefix}.${lastAuthUser}.refreshToken`))?.length).toBeGreaterThan(0);
    expect(JSON.parse((await backing.getItem(`${prefix}.${lastAuthUser}.signInDetails`))!)).toEqual({ loginId: env.username, authFlowType: 'USER_SRP_AUTH' });

    const reopened = new CognitoAuth({ userPoolId: env.userPoolId, clientId: env.clientId, tokenStorage: backing });
    expect((await reopened.getCurrentUser()).username).toBe(env.username);
    await reopened.signOut();
    expect(await backing.getItem(`${prefix}.LastAuthUser`)).toBeNull();
    expect(await backing.getItem(`${prefix}.${lastAuthUser}.accessToken`)).toBeNull();
  });

  test('a session carried over from v6 with its seconds-based clock drift refreshes once and then keeps the new drift', async () => {
    const storage = memStore();
    await new CognitoAuth(config, storage).signIn({ username: env.username, password: env.password });
    const before = await storage.getItem('accessToken');
    await storage.setItem('clockDrift', '-3600');
    await storage.removeItem('clockDriftUnit');

    const upgraded = new CognitoAuth(config, storage);
    const first = await upgraded.fetchAuthSession();
    const second = await upgraded.fetchAuthSession();

    expect(first.tokens!.accessToken.toString()).not.toBe(before);
    expect(second.tokens!.accessToken.toString()).toBe(first.tokens!.accessToken.toString());
    expect(await storage.getItem('clockDriftUnit')).toBe('ms');
    expect(Math.abs(Number(await storage.getItem('clockDrift')))).toBeLessThan(60_000);
    await expect(upgraded.fetchUserAttributes()).resolves.toBeDefined();
  });

  test('forceRefresh issues new tokens for a session that is still valid', async () => {
    const auth = new CognitoAuth(config, memStore());
    await auth.signIn({ username: env.username, password: env.password });

    const first = await auth.fetchAuthSession();
    const kept = await auth.fetchAuthSession();
    const forced = await auth.fetchAuthSession({ forceRefresh: true });

    expect(kept.tokens!.accessToken.toString()).toBe(first.tokens!.accessToken.toString());
    expect(forced.tokens!.accessToken.toString()).not.toBe(first.tokens!.accessToken.toString());
    await expect(auth.fetchUserAttributes()).resolves.toBeDefined();
  });

  test('signIn while already signed in throws UserAlreadyAuthenticatedException and keeps the session', async () => {
    const auth = new CognitoAuth(config, memStore());
    await auth.signIn({ username: env.username, password: env.password });

    await expect(auth.signIn({ username: env.username, password: env.password }))
      .rejects.toBeInstanceOf(UserAlreadyAuthenticatedException);
    expect((await auth.getCurrentUser()).username).toBe(env.username);
  });

  test('a wrong password is rejected and signs nobody in', async () => {
    const auth = new CognitoAuth(config, memStore());

    await expect(auth.signIn({ username: env.username, password: 'definitely-not-the-password' }))
      .rejects.toBeInstanceOf(NotAuthorizedException);

    const { tokens } = await auth.fetchAuthSession();
    expect(tokens).toBeUndefined();
  });

  test('an unknown user is rejected', async () => {
    const auth = new CognitoAuth(config, memStore());

    await expect(auth.signIn({ username: `nobody-${Date.now()}`, password: 'whatever_123' }))
      .rejects.toThrow();
  });

  test('signOut clears the stored session', async () => {
    const storage = memStore();
    const auth = new CognitoAuth(config, storage);
    await auth.signIn({ username: env.username, password: env.password });

    await auth.signOut();

    expect(await storage.getItem('accessToken')).toBeNull();
    expect(await storage.getItem('refreshToken')).toBeNull();
    const { tokens } = await auth.fetchAuthSession();
    expect(tokens).toBeUndefined();
  });

  test('without TextDecoder, as on React Native, the session reads back and refreshes after sign-in', async () => {
    const user = await createTestUser(config, { prefix: 'rn' });
    const realTextDecoder = globalThis.TextDecoder;
    const realFetch = globalThis.fetch;
    globalThis.fetch = (async (input: string, init: RequestInit) => {
      globalThis.TextDecoder = realTextDecoder;
      try {
        const response = await realFetch(input, init);
        const text = await response.text();
        return { ok: response.ok, status: response.status, headers: response.headers, json: async () => JSON.parse(text) };
      } finally {
        delete (globalThis as { TextDecoder?: unknown }).TextDecoder;
      }
    }) as unknown as typeof fetch;
    delete (globalThis as { TextDecoder?: unknown }).TextDecoder;
    try {
      const auth = new CognitoAuth({ ...config, tokenStorage: memStore() }, undefined, false);

      await auth.signIn({ username: user.username, password: user.password });

      expect((await auth.getCurrentUser()).username).toBe(user.username);
      const { tokens } = await auth.fetchAuthSession({ forceRefresh: true });
      expect(tokens?.accessToken.payload.username).toBe(user.username);
    } finally {
      globalThis.TextDecoder = realTextDecoder;
      globalThis.fetch = realFetch;
      await user.delete();
    }
  });
});
