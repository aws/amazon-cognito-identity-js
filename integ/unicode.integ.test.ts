import { CognitoAuth } from '../src/auth';
import { CookieStorageAdapter, createCognitoServerAuth } from '../src/server/index';
import { integEnv, memStore } from './support/env';
import { createTestUser } from './support/users';
import type { TestUser } from './support/users';

const env = integEnv();
const config = { userPoolId: env.userPoolId, clientId: env.clientId, region: env.region };

describe('non-ASCII identities', () => {
  let user: TestUser;

  beforeAll(async () => {
    user = await createTestUser(config, {
      prefix: 'josé-ß-日本',
      attributes: { nickname: 'Ωmega 🙂', given_name: 'José' },
    });
  }, 60000);

  afterAll(async () => {
    await user?.delete();
  }, 60000);

  test('the username survives a round trip through the access token', async () => {
    const auth = new CognitoAuth(config, memStore());

    await auth.signIn({ username: user.username, password: user.password });
    const current = await auth.getCurrentUser();

    expect(current.username).toBe(user.username);
    expect(current.username).toContain('é');
  });

  test('non-ASCII attributes come back byte for byte', async () => {
    const auth = new CognitoAuth(config, memStore());
    await auth.signIn({ username: user.username, password: user.password });

    // This reads GetUser's JSON rather than a token, so it covers the transport
    // path rather than the claim decoder. Kept because it is the only check that
    // UTF-8 survives a response body.
    const attributes = await auth.fetchUserAttributes();
    expect(attributes['nickname']).toBe('Ωmega 🙂');
    expect(attributes['given_name']).toBe('José');
  });

  test('a confidential client refresh keeps working for a non-ASCII username', async () => {
    if (!env.secretClientId || !env.clientSecret) {
      throw new Error('E2E_SECRET_CLIENT and E2E_SECRET are required to cover the confidential client path');
    }
    const storage = new CookieStorageAdapter(env.secretClientId);
    const shared = createCognitoServerAuth({
      userPoolId: env.userPoolId,
      clientId: env.secretClientId,
      region: env.region,
      clientSecret: env.clientSecret,
      tokenRefreshThreshold: 86400,
    });

    await shared.forRequest(storage).signIn({ username: user.username, password: user.password });
    const before = await storage.getItem('accessToken');

    const { tokens } = await shared.forRequest(storage).fetchAuthSession();

    expect(tokens!.accessToken.toString()).not.toBe(before);
    await expect(shared.forRequest(storage).fetchUserAttributes()).resolves.toBeDefined();
  });

  test('cookies carrying non-ASCII claims round trip through a request header', async () => {
    const first = new CookieStorageAdapter(env.clientId);
    const shared = createCognitoServerAuth(config);
    await shared.forRequest(first).signIn({ username: user.username, password: user.password });

    const header = first.getSetCookieHeaders().map((h) => h.split(';')[0]).join('; ');
    const second = new CookieStorageAdapter(env.clientId);
    second.loadFromRequest(header);

    const current = await shared.forRequest(second).getCurrentUser();
    expect(current.username).toBe(user.username);
  });
});
