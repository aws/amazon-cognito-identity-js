import { CognitoAuth } from '../src/auth';
import { integEnv, memStore } from './support/env';
import { createTestUser } from './support/users';
import type { TestUser } from './support/users';
import { codeMinter } from './support/totp';

const env = integEnv();
const config = { userPoolId: env.userPoolId, clientId: env.clientId, region: env.region };

describe('TOTP against a real user pool', () => {
  let user: TestUser;
  let sharedSecret: string;
  let setupUri: URL;
  let nextCode: () => Promise<string>;

  beforeAll(async () => {
    user = await createTestUser(config, { prefix: 'totp' });

    const auth = new CognitoAuth(config, memStore());
    await auth.signIn({ username: user.username, password: user.password });

    const details = await auth.setUpTOTP();
    sharedSecret = details.sharedSecret;
    setupUri = details.getSetupUri('v10-integ', user.username);
    nextCode = codeMinter(sharedSecret);

    await auth.verifyTOTPSetup({ code: await nextCode(), options: { friendlyDeviceName: 'integ' } });
    await auth.updateMFAPreference({ totp: 'PREFERRED' });
  }, 120000);

  const signInWithTotp = async (): Promise<CognitoAuth> => {
    const auth = new CognitoAuth(config, memStore());
    const out = await auth.signIn({ username: user.username, password: user.password });
    if (out.nextStep.signInStep === 'CONFIRM_SIGN_IN_WITH_TOTP_CODE') {
      await auth.confirmSignIn({ challengeResponse: await nextCode() });
    }
    return auth;
  };

  afterAll(async () => {
    if (!user) return;
    await (await signInWithTotp()).deleteUser();
  }, 120000);

  test('setUpTOTP returns a base32 secret', () => {
    expect(sharedSecret).toMatch(/^[A-Z2-7]+$/);
  });

  test('getSetupUri returns an otpauth URL carrying the secret', () => {
    expect(setupUri).toBeInstanceOf(URL);
    expect(setupUri.protocol).toBe('otpauth:');
    expect(setupUri.searchParams.get('secret')).toBe(sharedSecret);
  });

  test('an enrolled user is challenged for a TOTP code and completes with a fresh one', async () => {
    const auth = new CognitoAuth(config, memStore());

    const out = await auth.signIn({ username: user.username, password: user.password });
    expect(out.isSignedIn).toBe(false);
    expect(out.nextStep.signInStep).toBe('CONFIRM_SIGN_IN_WITH_TOTP_CODE');

    const confirmed = await auth.confirmSignIn({ challengeResponse: await nextCode() });
    expect(confirmed.isSignedIn).toBe(true);
    expect((await auth.getCurrentUser()).username).toBe(user.username);

    const preference = await auth.fetchMFAPreference();
    expect(preference.enabled).toContain('TOTP');
    expect(preference.preferred).toBe('TOTP');
  }, 120000);

  test('a wrong code leaves the user signed out', async () => {
    const auth = new CognitoAuth(config, memStore());
    await auth.signIn({ username: user.username, password: user.password });

    await expect(auth.confirmSignIn({ challengeResponse: '000000' })).rejects.toThrow();
    expect((await auth.fetchAuthSession()).tokens).toBeUndefined();
  }, 120000);

  test('disabling TOTP lets a later password sign-in complete on its own', async () => {
    await (await signInWithTotp()).updateMFAPreference({ totp: 'DISABLED' });

    const auth = new CognitoAuth(config, memStore());
    const out = await auth.signIn({ username: user.username, password: user.password });

    expect(out.isSignedIn).toBe(true);
    expect((await auth.fetchMFAPreference()).enabled ?? []).not.toContain('TOTP');
  }, 120000);
});
