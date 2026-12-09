import { randomBytes } from 'node:crypto';
import { CognitoAuth } from '../src/auth';
import { codesEnv, memStore } from './support/env';
import { openMailbox } from './support/mailbox';
import type { Mailbox } from './support/mailbox';
import { cleanupCodesUsers, createConfirmedUser, passwordFor, settingsFor, signUpUnconfirmed } from './support/codesUser';

const env = codesEnv();
const settings = settingsFor(env);

const byName = async (auth: CognitoAuth): Promise<Partial<Record<string, string>>> => auth.fetchUserAttributes();

let mailbox: Mailbox;

beforeAll(async () => { mailbox = await openMailbox(env); }, 60000);

afterEach(async () => { await cleanupCodesUsers(env, mailbox); }, 120000);

describe('sign-up confirmation with a real code', () => {
  test('an unconfirmed user is asked to confirm sign-up instead of being signed in', async () => {
    const { username, password } = await signUpUnconfirmed(env, 'confirm');
    await expect(new CognitoAuth(settings, memStore()).signIn({ username, password }))
      .resolves.toEqual({ isSignedIn: false, nextStep: { signInStep: 'CONFIRM_SIGN_UP' } });
  }, 120000);

  test('confirmSignUp with the emailed code lets the user sign in', async () => {
    const { username, password, at } = await signUpUnconfirmed(env, 'confirm');

    const code = await mailbox.waitForCode(username, { trigger: 'CustomEmailSender_SignUp', after: at });
    expect(code).toMatch(/^\d{6}$/);

    const auth = new CognitoAuth(settings, memStore());
    const confirmed = await auth.confirmSignUp({ username, confirmationCode: code });
    expect(confirmed.isSignUpComplete).toBe(true);

    const session = new CognitoAuth(settings, memStore());
    expect((await session.signIn({ username, password })).isSignedIn).toBe(true);
    await session.deleteUser();
  }, 120000);

  test('resendSignUpCode issues a code that also confirms the user', async () => {
    const { username, password } = await signUpUnconfirmed(env, 'resend');

    const auth = new CognitoAuth(settings, memStore());
    const resentAt = Date.now();
    const delivery = await auth.resendSignUpCode({ username });
    expect(delivery.deliveryMedium).toBe('EMAIL');

    const code = await mailbox.waitForCode(username, { trigger: 'CustomEmailSender_ResendCode', after: resentAt });
    await auth.confirmSignUp({ username, confirmationCode: code });

    const session = new CognitoAuth(settings, memStore());
    await session.signIn({ username, password });
    await session.deleteUser();
  }, 120000);
});

describe('password reset with a real code', () => {
  test('confirmResetPassword sets a password the user can sign in with', async () => {
    const user = await createConfirmedUser(env, mailbox, 'reset');
    const nextPassword = passwordFor();

    const auth = new CognitoAuth(settings, memStore());
    const requestedAt = Date.now();
    const started = await auth.resetPassword({ username: user.username });
    expect(started.nextStep.resetPasswordStep).toBe('CONFIRM_RESET_PASSWORD_WITH_CODE');

    const code = await mailbox.waitForCode(user.username, {
      trigger: 'CustomEmailSender_ForgotPassword',
      after: requestedAt,
    });

    await auth.confirmResetPassword({
      username: user.username,
      confirmationCode: code,
      newPassword: nextPassword,
    });

    await expect(new CognitoAuth(settings, memStore()).signIn({
      username: user.username,
      password: user.password,
    })).rejects.toThrow();

    const session = new CognitoAuth(settings, memStore());
    expect((await session.signIn({ username: user.username, password: nextPassword })).isSignedIn).toBe(true);
    await session.deleteUser();
  }, 120000);
});

describe('attribute verification with a real code', () => {
  test('confirmUserAttribute verifies a changed email address', async () => {
    const user = await createConfirmedUser(env, mailbox, 'attrverify');

    const auth = new CognitoAuth(settings, memStore());
    await auth.signIn({ username: user.username, password: user.password });
    expect((await byName(auth))['email_verified']).toBe('true');

    const changed = `v10-sdk-integ-changed-${randomBytes(4).toString('hex')}@example.com`;
    await auth.updateUserAttribute({ userAttribute: { attributeKey: 'email', value: changed } });

    const afterChange = await byName(auth);
    expect(afterChange['email']).toBe(changed);
    expect(afterChange['email_verified']).toBe('false');

    const requestedAt = Date.now();
    const delivery = await auth.sendUserAttributeVerificationCode({ userAttributeKey: 'email' });
    expect(delivery.deliveryMedium).toBe('EMAIL');

    const code = await mailbox.waitForCode(user.username, {
      trigger: 'CustomEmailSender_VerifyUserAttribute',
      after: requestedAt,
    });
    await auth.confirmUserAttribute({ userAttributeKey: 'email', confirmationCode: code });

    expect((await byName(auth))['email_verified']).toBe('true');
    await auth.deleteUser();
  }, 120000);
});

describe('email OTP sign-in', () => {
  test('a user signs in with an emailed code and no password', async () => {
    const user = await createConfirmedUser(env, mailbox, 'emailotp');

    const auth = new CognitoAuth(settings, memStore());
    const startedAt = Date.now();

    const out = await auth.signIn({
      username: user.username,
      options: { authFlowType: 'USER_AUTH', preferredChallenge: 'EMAIL_OTP' },
    });

    expect(out.isSignedIn).toBe(false);
    expect(out.nextStep.signInStep).toBe('CONFIRM_SIGN_IN_WITH_EMAIL_CODE');

    const code = await mailbox.waitForCode(user.username, {
      trigger: 'CustomEmailSender_Authentication',
      after: startedAt,
    });

    const confirmed = await auth.confirmSignIn({ challengeResponse: code });
    expect(confirmed.isSignedIn).toBe(true);
    expect((await auth.getCurrentUser()).username).toBe(user.username);

    await auth.deleteUser();
  }, 120000);
});

describe('custom authentication challenge', () => {
  const ANSWER = 'v10-integ-answer';

  test('the right answer signs the user in', async () => {
    const user = await createConfirmedUser(env, mailbox, 'customauth');

    const auth = new CognitoAuth(settings, memStore());
    const out = await auth.signIn({
      username: user.username,
      options: { authFlowType: 'CUSTOM_WITHOUT_SRP' },
    });

    expect(out.isSignedIn).toBe(false);
    expect(out.nextStep.signInStep).toBe('CONFIRM_SIGN_IN_WITH_CUSTOM_CHALLENGE');

    const confirmed = await auth.confirmSignIn({ challengeResponse: ANSWER });
    expect(confirmed.isSignedIn).toBe(true);
    expect((await auth.getCurrentUser()).username).toBe(user.username);

    await auth.deleteUser();
  }, 120000);

  test('a wrong answer does not sign the user in', async () => {
    const user = await createConfirmedUser(env, mailbox, 'customauth');

    const auth = new CognitoAuth(settings, memStore());
    await auth.signIn({ username: user.username, options: { authFlowType: 'CUSTOM_WITHOUT_SRP' } });

    await expect(auth.confirmSignIn({ challengeResponse: 'wrong' })).rejects.toThrow();
    expect((await auth.fetchAuthSession()).tokens).toBeUndefined();

    await user.delete();
  }, 120000);

  test('a user the custom challenge test did not create cannot sign in with it', async () => {
    const auth = new CognitoAuth(settings, memStore());

    await expect(auth.signIn({ username: env.mailboxUser, options: { authFlowType: 'CUSTOM_WITHOUT_SRP' } }))
      .rejects.toMatchObject({ name: 'NotAuthorizedException' });
    expect((await auth.fetchAuthSession()).tokens).toBeUndefined();
  }, 120000);
});
