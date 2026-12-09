import { CognitoAuth } from '../src/auth';
import { integEnv, memStore } from './support/env';
import { createTestUser } from './support/users';

const env = integEnv();
const config = { userPoolId: env.userPoolId, clientId: env.clientId, region: env.region };

describe('account operations against a real user pool', () => {
  test('updatePassword changes the password and the old one stops working', async () => {
    const user = await createTestUser(config, { prefix: 'pw' });
    const nextPassword = `${user.password}_2`;

    const auth = new CognitoAuth(config, memStore());
    await auth.signIn({ username: user.username, password: user.password });
    await auth.updatePassword({ oldPassword: user.password, newPassword: nextPassword });

    await expect(new CognitoAuth(config, memStore()).signIn({ username: user.username, password: user.password }))
      .rejects.toThrow();

    const after = new CognitoAuth(config, memStore());
    const out = await after.signIn({ username: user.username, password: nextPassword });
    expect(out.isSignedIn).toBe(true);

    await after.deleteUser();
  }, 120000);

  test('signOut({ global: true }) makes the issued refresh token unusable', async () => {
    const user = await createTestUser(config, { prefix: 'gso' });
    const store = memStore();

    const auth = new CognitoAuth({ ...config, refreshStrategy: 'strict' }, store);
    await auth.signIn({ username: user.username, password: user.password });

    const tokens = {
      idToken: await store.getItem('idToken'),
      accessToken: await store.getItem('accessToken'),
      refreshToken: await store.getItem('refreshToken'),
    };

    await auth.signOut({ global: true });

    const replay = memStore();
    await replay.setItem('idToken', tokens.idToken!);
    await replay.setItem('accessToken', tokens.accessToken!);
    await replay.setItem('refreshToken', tokens.refreshToken!);

    const revoked = new CognitoAuth(
      { ...config, refreshStrategy: 'strict', tokenRefreshThreshold: 86400 },
      replay,
    );
    const events: string[] = [];
    revoked.listen((e) => { events.push(e.event === 'tokenRefresh_failure' ? `${e.event}:${e.data.error?.name}` : e.event); });
    await expect(revoked.fetchAuthSession()).resolves.toEqual({ tokens: undefined });
    expect(events).toEqual(['tokenRefresh_failure:NotAuthorizedException']);
    expect(await replay.getItem('refreshToken')).toBeNull();

    await user.delete();
  }, 120000);

  test('signOut revokes the refresh token it held', async () => {
    const user = await createTestUser(config, { prefix: 'revoke' });
    const store = memStore();

    const auth = new CognitoAuth(config, store);
    await auth.signIn({ username: user.username, password: user.password });

    const tokens = {
      idToken: await store.getItem('idToken'),
      accessToken: await store.getItem('accessToken'),
      refreshToken: await store.getItem('refreshToken'),
    };

    await auth.signOut();

    const replay = memStore();
    await replay.setItem('idToken', tokens.idToken!);
    await replay.setItem('accessToken', tokens.accessToken!);
    await replay.setItem('refreshToken', tokens.refreshToken!);

    const revoked = new CognitoAuth(
      { ...config, refreshStrategy: 'strict', tokenRefreshThreshold: 86400 },
      replay,
    );
    await expect(revoked.fetchAuthSession()).resolves.toEqual({ tokens: undefined });
    expect(await replay.getItem('refreshToken')).toBeNull();

    await user.delete();
  }, 120000);

  test('resetPassword asks for a code and says where it was sent', async () => {
    const user = await createTestUser(config, { prefix: 'reset' });

    const out = await new CognitoAuth(config, memStore()).resetPassword({ username: user.username });

    expect(out.nextStep.resetPasswordStep).toBe('CONFIRM_RESET_PASSWORD_WITH_CODE');
    expect(out.nextStep.codeDeliveryDetails?.deliveryMedium).toBe('EMAIL');
    expect(out.nextStep.codeDeliveryDetails?.attributeName).toBe('email');

    await user.delete();
  }, 120000);

  test('a fresh user has no passkeys registered', async () => {
    const user = await createTestUser(config, { prefix: 'wa' });

    const auth = new CognitoAuth(config, memStore());
    await auth.signIn({ username: user.username, password: user.password });

    expect((await auth.listWebAuthnCredentials()).credentials).toEqual([]);

    await auth.deleteUser();
  }, 120000);
});
