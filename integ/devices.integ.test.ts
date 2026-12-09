import { CognitoAuth } from '../src/auth';
import { cognitoFetch, resolveEndpoint } from '../src/transport';
import type { StorageAdapter } from '../src/types';
import { devicesEnv } from './support/env';
import { createTestUser } from './support/users';
import type { TestUser } from './support/users';
import { codeMinter } from './support/totp';

const env = devicesEnv();
const config = { userPoolId: env.userPoolId, clientId: env.clientId, region: env.region };

function keyedStore(): StorageAdapter & { data: Map<string, string> } {
  const data = new Map<string, string>();
  return {
    data,
    getItem: async (key) => data.get(key) ?? null,
    setItem: async (key, value) => { data.set(key, value); },
    removeItem: async (key) => { data.delete(key); },
  };
}

describe('remembered devices against a real user pool', () => {
  let user: TestUser;
  let nextCode: () => Promise<string>;
  let deleted = false;
  const store = keyedStore();
  const auth = new CognitoAuth({ ...config, tokenStorage: store }, undefined, false);
  const deviceKeyName = (): string => `CognitoIdentityServiceProvider.${env.clientId}.${user.username}.deviceKey`;

  beforeAll(async () => {
    user = await createTestUser(config, { prefix: 'devices' });
  });

  afterAll(async () => {
    if (!user || deleted || !nextCode) return;
    const cleanup = new CognitoAuth(config, keyedStore(), false);
    const out = await cleanup.signIn({ username: user.username, password: user.password });
    if (out.nextStep.signInStep === 'CONFIRM_SIGN_IN_WITH_TOTP_CODE') await cleanup.confirmSignIn({ challengeResponse: await nextCode() });
    await cleanup.deleteUser();
  }, 120000);

  test('a device Cognito has forgotten is dropped, the sign-in continues, and deleteUser removes the new device', async () => {
    const setup = await auth.signIn({ username: user.username, password: user.password });
    expect(setup.nextStep).toEqual({ signInStep: 'CONTINUE_SIGN_IN_WITH_MFA_SETUP_SELECTION', allowedMFATypes: ['TOTP'] });
    const totp = await auth.confirmSignIn({ challengeResponse: 'TOTP' });
    if (totp.nextStep.signInStep !== 'CONTINUE_SIGN_IN_WITH_TOTP_SETUP') throw new Error(`unexpected step ${totp.nextStep.signInStep}`);
    nextCode = codeMinter(totp.nextStep.totpSetupDetails.sharedSecret);
    expect(await auth.confirmSignIn({ challengeResponse: await nextCode() })).toEqual({ isSignedIn: true, nextStep: { signInStep: 'DONE' } });

    const forgotten = store.data.get(deviceKeyName());
    expect(forgotten).toMatch(new RegExp(`^${env.region}_`));
    const { tokens } = await auth.fetchAuthSession();
    await cognitoFetch(resolveEndpoint(env.region), {
      operation: 'ForgetDevice',
      body: { AccessToken: tokens!.accessToken.toString(), DeviceKey: forgotten },
    });
    await auth.signOut();

    const again = await auth.signIn({ username: user.username, password: user.password });
    expect(again.nextStep.signInStep).toBe('CONFIRM_SIGN_IN_WITH_TOTP_CODE');
    expect(await auth.confirmSignIn({ challengeResponse: await nextCode() })).toEqual({ isSignedIn: true, nextStep: { signInStep: 'DONE' } });
    const remembered = store.data.get(deviceKeyName());
    expect(remembered).toMatch(new RegExp(`^${env.region}_`));
    expect(remembered).not.toBe(forgotten);

    await auth.deleteUser();
    deleted = true;

    expect([...store.data.keys()].filter((key) => key.includes('device'))).toEqual([]);
  }, 120000);
});
